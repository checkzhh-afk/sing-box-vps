"""Real firewall and TCP/UDP checks. Run ONLY inside a fresh mount/network namespace."""
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import firewall


def run(*args, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check, timeout=30)


def main(mode):
    assert os.geteuid() == 0
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'requires isolated network namespace'
    assert os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'requires isolated mount namespace'
    with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
        root = Path(directory)
        run('ip', 'link', 'set', 'lo', 'up')
        peer = subprocess.Popen(['unshare', '--net', 'sleep', '300'])
        stack.callback(peer.wait)
        stack.callback(peer.terminate)
        for _ in range(100):
            if os.readlink(f'/proc/{peer.pid}/ns/net') != os.readlink('/proc/self/ns/net'):
                break
            time.sleep(.02)
        else:
            raise AssertionError('peer namespace did not start')
        run('ip', 'link', 'add', 'sbvh', 'type', 'veth', 'peer', 'name', 'sbvp')
        run('ip', 'link', 'set', 'sbvp', 'netns', str(peer.pid))
        def peer_run(*args):
            return run('nsenter', '-t', str(peer.pid), '-n', *args)
        run('ip', 'addr', 'add', '198.18.0.1/24', 'dev', 'sbvh')
        run('ip', '-6', 'addr', 'add', 'fd00:50::1/64', 'dev', 'sbvh', 'nodad')
        run('ip', 'link', 'set', 'sbvh', 'up')
        peer_run('ip', 'addr', 'add', '198.18.0.2/24', 'dev', 'sbvp')
        peer_run('ip', '-6', 'addr', 'add', 'fd00:50::2/64', 'dev', 'sbvp', 'nodad')
        peer_run('ip', 'link', 'set', 'lo', 'up')
        peer_run('ip', 'link', 'set', 'sbvp', 'up')
        available = {'iptables', 'ip6tables', 'nft'}
        if mode in ('raw', 'nft', 'legacy'):
            if mode == 'nft':
                available = {'nft'}
            if mode == 'legacy':
                original_run = firewall.firewall_run
                def legacy_run(*args, **kwargs):
                    binary = args[0] + '-legacy' if args[0] in ('iptables', 'ip6tables') else args[0]
                    return original_run(binary, *args[1:], **kwargs)
                stack.enter_context(patch.object(firewall, 'firewall_run', side_effect=legacy_run))
            if mode != 'nft':
                for binary in ('iptables', 'ip6tables'):
                    if mode == 'legacy':
                        binary += '-legacy'
                    run(binary, '-P', 'INPUT', 'DROP')
                    run(binary, '-A', 'INPUT', '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT')
                    if binary.startswith('ip6'):
                        run(binary, '-A', 'INPUT', '-p', 'ipv6-icmp', '-j', 'ACCEPT')
                    for port in ('2222', '24146'):
                        run(binary, '-A', 'INPUT', '-p', 'tcp', '--dport', port, '-j', 'ACCEPT')
            # Both base chains must accept a packet; an accept in only one does not bypass the second.
            run('nft', '-f', '-', data='''table inet sbvtest {
                chain first { type filter hook input priority 0; policy drop;
                    ct state established,related accept
                    meta l4proto ipv6-icmp accept
                    tcp dport { 2222, 24146 } accept
                }
                chain second { type filter hook input priority 10; policy drop;
                    ct state established,related accept
                    meta l4proto ipv6-icmp accept
                    tcp dport { 2222, 24146 } accept
                }
            }''')
        elif mode == 'ufw':
            available = {'ufw', 'iptables', 'ip6tables', 'nft'}
            shutil.copytree('/etc/ufw', root / 'ufw')
            run('mount', '--bind', str(root / 'ufw'), '/etc/ufw')
            run('ufw', '--force', 'reset')
            run('ufw', 'default', 'deny', 'incoming')
            run('ufw', 'allow', '2222/tcp', 'comment', 'keep-ssh')
            run('ufw', 'allow', '24146/tcp', 'comment', 'preexisting')
            run('ufw', '--force', 'enable')
        elif mode == 'firewalld':
            available = {'firewall-cmd', 'iptables', 'ip6tables', 'nft'}
            shutil.copytree('/etc/firewalld', root / 'firewalld')
            run('mount', '--bind', str(root / 'firewalld'), '/etc/firewalld')
            address = 'unix:path=' + str(root / 'bus')
            os.environ['DBUS_SYSTEM_BUS_ADDRESS'] = address
            bus = subprocess.Popen(['dbus-daemon', '--system', '--nofork', '--nopidfile', '--address=' + address],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(bus.wait)
            stack.callback(bus.terminate)
            for _ in range(100):
                if (root / 'bus').exists():
                    break
                time.sleep(.02)
            log = stack.enter_context(open(root / 'firewalld.log', 'w+'))
            daemon = subprocess.Popen(['firewalld', '--nofork', '--nopid', '--log-target=console'], stdout=log, stderr=log)
            stack.callback(daemon.wait)
            stack.callback(daemon.terminate)
            for _ in range(100):
                if run('firewall-cmd', '--state', check=False).returncode == 0:
                    break
                if daemon.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read())
                time.sleep(.1)
            else:
                raise AssertionError('firewalld did not start')
            run('firewall-cmd', '--set-default-zone=public')
            run('firewall-cmd', '--zone=public', '--add-interface=sbvh')
            for permanent in ([], ['--permanent']):
                for port in ('2222/tcp', '24146/tcp'):
                    run('firewall-cmd', *permanent, '--zone=public', '--add-port=' + port)
        else:
            raise ValueError(mode)
        which = shutil.which
        stack.enter_context(patch.object(firewall.shutil, 'which', side_effect=lambda name: which(name) if name in available else None))
        sockets = []
        def serve(sock, udp):
            while True:
                try:
                    if udp:
                        data, address = sock.recvfrom(1024)
                        sock.sendto(data, address)
                    else:
                        client, _ = sock.accept()
                        with client:
                            client.sendall(b'checked')
                except OSError:
                    return
        for family in (socket.AF_INET, socket.AF_INET6):
            for port, udp in ((2222, False), (24143, False), (24144, True), (24145, False), (24146, False)):
                sock = socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', port))
                if not udp:
                    sock.listen()
                sockets.append(sock)
                stack.callback(sock.close)
                threading.Thread(target=serve, args=(sock, udp), daemon=True).start()
        def reachable(port, udp=False, expected=True):
            for address in ('198.18.0.1', 'fd00:50::1'):
                code = '''import socket,sys
s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM if sys.argv[3]=='1' else socket.SOCK_STREAM)
s.settimeout(.6)
try:
 s.connect((sys.argv[1],int(sys.argv[2])))
 if sys.argv[3]=='1': s.send(b'checked')
 print(s.recv(1024).decode())
except OSError: print('blocked')
'''
                outcome = peer_run('python3', '-c', code, address, str(port), '1' if udp else '0').stdout.strip()
                assert (outcome == 'checked') == expected, (mode, address, port, outcome, expected)
        reachable(2222)
        reachable(24146)
        reachable(24143, expected=False)
        reachable(24144, udp=True, expected=False)
        state = root / 'firewall.json'
        wanted = {('tcp', 24143), ('udp', 24144), ('tcp', 24146)}
        assert firewall.sync_host_firewall(wanted, state)
        snapshot = run('nft', '-j', 'list', 'ruleset').stdout
        try:
            firewall.sync_host_firewall(wanted, state)
        except firewall.FirewallError:
            for item in json.loads(snapshot)['nftables']:
                if 'rule' in item and item['rule'].get('comment', '').startswith('sing-box-vps:'):
                    print('[DEBUG-nft-roundtrip] ' + json.dumps(item), flush=True)
            raise
        # Compare comments, not packet counters or rule handles across reloads.
        assert snapshot.count('sing-box-vps:') == run('nft', '-j', 'list', 'ruleset').stdout.count('sing-box-vps:')
        reachable(24143)
        reachable(24144, udp=True)
        if mode == 'ufw':
            run('ufw', 'reload')
        elif mode == 'firewalld':
            run('firewall-cmd', '--reload')
        else:
            # Simulate loss of runtime rules at boot while preserving the on-disk ownership record.
            saved = state.read_bytes()
            firewall.sync_host_firewall(set(), state)
            reachable(24143, expected=False)
            state.write_bytes(saved)
            firewall.sync_host_firewall(wanted, state)
        reachable(24143)
        reachable(24144, udp=True)
        firewall.sync_host_firewall({('tcp', 24145)}, state)
        reachable(24145)
        reachable(24143, expected=False)
        reachable(24144, udp=True, expected=False)
        firewall.sync_host_firewall(set(), state)
        reachable(24145, expected=False)
        reachable(2222)
        reachable(24146)
        if mode == 'ufw':
            assert 'preexisting' in run('ufw', 'show', 'added').stdout
            # Also remove owned persistent rules after UFW has been disabled.
            firewall.sync_host_firewall(wanted, state)
            run('ufw', 'disable')
            firewall.sync_host_firewall(set(), state)
            assert 'sing-box-vps:' not in run('ufw', 'show', 'added').stdout
        print(mode + ': IPv4/IPv6 TCP/UDP, repeat, reload/replay, port change and cleanup verified')


if __name__ == '__main__':
    main(sys.argv[1])
