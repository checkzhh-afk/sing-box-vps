"""Scoped host-firewall rules; never flush a ruleset or change its policy."""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile


class FirewallError(Exception):
    pass


def firewall_run(*args, query=False, data=None):
    result = subprocess.run([str(arg) for arg in args], input=data, text=True,
                            capture_output=True, timeout=30,
                            env=dict(os.environ, LC_ALL='C'))
    if result.returncode and not query:
        detail = (result.stderr or result.stdout).strip()[:400]
        raise FirewallError(f'{args[0]} 防火墙操作失败（{result.returncode}）：{detail}')
    return result


def firewall_tag(transport, port):
    return f'sing-box-vps:{transport}:{port}'


def tagged_port(tag):
    match = re.fullmatch(r'sing-box-vps:(tcp|udp):([0-9]{1,5})', tag)
    if match and 0 < int(match[2]) < 65536:
        return match[1], int(match[2])
    return None


class HostFirewall:
    def __init__(self, state_path):
        self.path = Path(state_path)
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {}
        if not isinstance(self.state, dict) or not isinstance(self.state.get('firewalld', []), list):
            raise FirewallError('防火墙归属记录损坏，请保留文件并检查。')
        self.state.setdefault('firewalld', [])

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                os.chmod(temporary, 0o600)
                file.write((json.dumps(self.state, indent=2) + '\n').encode())
                file.flush()
                os.fsync(file.fileno())
                file.close()
                temporary.replace(self.path)
            finally:
                temporary.unlink(missing_ok=True)

    def ufw(self, wanted):
        added = firewall_run('ufw', 'show', 'added').stdout
        existing, owned = set(), []
        for line in added.splitlines():
            parts = shlex.split(line)
            if not parts or parts[0] != 'ufw':
                continue
            rule, comment = parts[1:], ''
            if 'comment' in rule:
                index = rule.index('comment')
                comment = rule[index + 1] if len(rule) == index + 2 else ''
                rule = rule[:index]
            if len(rule) != 2 or rule[0] != 'allow':
                continue
            match = re.fullmatch(r'([0-9]{1,5})/(tcp|udp)', rule[1])
            if not match:
                continue
            port = match[2], int(match[1])
            existing.add(port)
            if tagged_port(comment) == port:
                owned.append((port, rule, comment))
        # UFW updates comments on duplicate rules. Do not adopt a user's existing allow.
        for transport, port in sorted(wanted - existing):
            firewall_run('ufw', 'prepend', 'allow', f'{port}/{transport}',
                         'comment', firewall_tag(transport, port))
        for port, rule, comment in owned:
            if port not in wanted:
                firewall_run('ufw', '--force', 'delete', *rule, 'comment', comment)

    def firewalld(self, wanted, active):
        owned = self.state['firewalld']
        if not active:
            if owned:
                raise FirewallError('firewalld 已停止，无法清理已保存规则；启动 firewalld 后重试。')
            return
        zones = set(firewall_run('firewall-cmd', '--get-default-zone').stdout.split())
        zones.update(line.split()[0] for line in firewall_run('firewall-cmd', '--get-active-zones').stdout.splitlines()
                     if line and not line[0].isspace())
        desired = {(zone, permanent, transport, port) for zone in zones
                   for permanent in (False, True) for transport, port in wanted}
        # Save intent before mutation so an interrupted command can be retried safely.
        for zone, permanent, transport, port in sorted(desired):
            args = ['firewall-cmd', *(['--permanent'] if permanent else []), f'--zone={zone}']
            value = f'{port}/{transport}'
            result = firewall_run(*args, f'--query-port={value}', query=True)
            if result.returncode not in (0, 1):
                raise FirewallError(f'firewalld 无法查询 {zone} 的端口规则（{result.returncode}）。')
            if result.returncode == 1:
                entry = [zone, permanent, transport, port]
                if entry not in owned:
                    owned.append(entry)
                    self.save()
                firewall_run(*args, f'--add-port={value}')
        for entry in list(owned):
            if tuple(entry) in desired:
                continue
            zone, permanent, transport, port = entry
            args = ['firewall-cmd', *(['--permanent'] if permanent else []), f'--zone={zone}']
            value = f'{port}/{transport}'
            result = firewall_run(*args, f'--query-port={value}', query=True)
            if result.returncode not in (0, 1):
                raise FirewallError(f'firewalld 无法查询旧规则：{zone} {value}。')
            if result.returncode == 0:
                firewall_run(*args, f'--remove-port={value}')
            owned.remove(entry)
            self.save()

    @staticmethod
    def iptables_rule(transport, port):
        return ['-p', transport, '-m', transport, '--dport', str(port),
                '-m', 'comment', '--comment', firewall_tag(transport, port), '-j', 'ACCEPT']

    def iptables(self, binary, wanted):
        rules = [shlex.split(line)[2:] for line in firewall_run(binary, '-w', '5', '-S', 'INPUT').stdout.splitlines()
                 if line.startswith('-A INPUT ')]
        for transport, port in sorted(wanted):
            rule = self.iptables_rule(transport, port)
            if rule not in rules:
                firewall_run(binary, '-w', '5', '-I', 'INPUT', '1', *rule)
        for rule in rules:
            if '--comment' not in rule:
                continue
            index = rule.index('--comment')
            port = tagged_port(rule[index + 1]) if index + 1 < len(rule) else None
            if port and port not in wanted and rule == self.iptables_rule(*port):
                firewall_run(binary, '-w', '5', '-D', 'INPUT', *rule)

    @staticmethod
    def nft_expression(transport, port):
        return [{'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': transport}},
                {'match': {'op': '==', 'left': {'payload': {'protocol': transport, 'field': 'dport'}},
                           'right': port}}, {'accept': None}]

    def nft(self, wanted, compatibility):
        objects = json.loads(firewall_run('nft', '-j', 'list', 'ruleset').stdout)['nftables']
        chains = [(item['chain']['family'], item['chain']['table'], item['chain']['name']) for item in objects
                  if 'chain' in item and item['chain'].get('hook') == 'input'
                  and item['chain'].get('type') == 'filter' and item['chain']['family'] in ('ip', 'ip6', 'inet')]
        commands = []
        for family, table, chain in chains:
            if (family, table, chain) in compatibility:
                continue
            target = {'family': family, 'table': table, 'chain': chain}
            owned = [item['rule'] for item in objects if 'rule' in item
                     and all(item['rule'].get(key) == value for key, value in target.items())
                     and tagged_port(item['rule'].get('comment', ''))]
            present = set()
            for rule in owned:
                port = tagged_port(rule['comment'])
                # Do not delete a manually altered rule with a borrowed comment.
                expected = self.nft_expression(*port)
                # nft omits redundant l4proto checks when listing a typed payload match.
                if rule.get('expr') not in (expected, expected[1:]):
                    raise FirewallError('发现被修改的 sing-box-vps nftables 规则，请检查后重试。')
                present.add(port)
                if port not in wanted:
                    commands.append({'delete': {'rule': dict(target, handle=rule['handle'])}})
            for transport, port in sorted(wanted - present):
                commands.append({'insert': {'rule': dict(target, expr=self.nft_expression(transport, port),
                                                         comment=firewall_tag(transport, port))}})
        if commands:
            firewall_run('nft', '-j', '-f', '-', data=json.dumps({'nftables': commands}))
        return bool(set(chains) - compatibility)

    def sync(self, ports):
        wanted = set(ports)
        if any(transport not in ('tcp', 'udp') or not isinstance(port, int) or not 0 < port < 65536
               for transport, port in wanted):
            raise FirewallError('防火墙端口无效。')
        ufw_exists = bool(shutil.which('ufw'))
        ufw_active = False
        if ufw_exists:
            status = firewall_run('ufw', 'status').stdout
            if not re.search(r'^Status: (active|inactive)$', status, re.M):
                raise FirewallError('无法识别 UFW 状态。')
            ufw_active = bool(re.search(r'^Status: active$', status, re.M))
        firewalld_active = False
        if shutil.which('firewall-cmd'):
            status = firewall_run('firewall-cmd', '--state', query=True)
            if status.returncode not in (0, 252):
                raise FirewallError('无法识别 firewalld 状态。')
            firewalld_active = status.returncode == 0
        if ufw_active and firewalld_active:
            raise FirewallError('UFW 与 firewalld 同时启用，请先确定要使用的防火墙。')
        previous = set(self.state.get('backends', []))
        backends, compatibility = [], set()
        # Remove our old raw rules if the host switched to a managed firewall.
        managed = ufw_active or firewalld_active
        for binary, family in (('iptables', 'ip'), ('ip6tables', 'ip6')):
            available = bool(shutil.which(binary))
            if binary == 'ip6tables' and not Path('/proc/net/if_inet6').exists():
                available = False
            if not available:
                if binary in previous:
                    raise FirewallError(f'{binary} 不可用，无法核对旧规则。')
                continue
            if 'nf_tables' in firewall_run(binary, '--version').stdout:
                compatibility.add((family, 'filter', 'INPUT'))
            if not managed or binary in previous:
                # Track before adding, including partial failures.
                if not managed and binary not in previous:
                    previous.add(binary)
                    self.state['backends'] = sorted(previous)
                    self.save()
                self.iptables(binary, set() if managed else wanted)
                if not managed:
                    backends.append(binary)
        if shutil.which('nft') and (not managed or 'nftables' in previous):
            if not managed:
                previous.add('nftables')
                self.state['backends'] = sorted(previous)
                self.save()
            if self.nft(set() if managed else wanted, compatibility) and not managed:
                backends.append('nftables')
        elif 'nftables' in previous:
            raise FirewallError('nft 不可用，无法核对旧规则。')
        if ufw_exists:
            if ufw_active and 'ufw' not in previous:
                previous.add('ufw')
                self.state['backends'] = sorted(previous)
                self.save()
            self.ufw(wanted if ufw_active else set())
        elif 'ufw' in previous:
            raise FirewallError('ufw 不可用，无法核对旧规则。')
        if ufw_active:
            backends.append('ufw')
        self.firewalld(wanted if firewalld_active else set(), firewalld_active)
        if firewalld_active:
            backends.append('firewalld')
        self.state['backends'] = backends
        self.save()
        return backends


def sync_host_firewall(ports, state_path):
    return HostFirewall(state_path).sync(ports)
