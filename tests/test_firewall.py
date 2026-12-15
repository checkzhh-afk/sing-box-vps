import contextlib
import dataclasses
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import firewall
import manager


def result(stdout='', code=0):
    return subprocess.CompletedProcess([], code, stdout, '')


class FirewallChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fw = firewall.HostFirewall(self.root / 'firewall.json')

    def test_ports_use_enabled_protocols_and_custom_subscription(self):
        settings = Mock(ports={'reality': 24443, 'tuic': 24446}, subscription_port=18443)
        self.assertEqual(manager.firewall_ports(settings), {('tcp', 24443), ('udp', 24446), ('tcp', 18443)})

    def test_ufw_preserves_existing_rule_and_removes_only_owned_stale_port(self):
        added = ("Added user rules (see 'ufw status' for running firewall):\n"
                 "ufw allow 14443/tcp comment 'my existing allow'\n"
                 "ufw allow 14445/tcp comment 'sing-box-vps:tcp:14445'\n"
                 "ufw allow 22/tcp comment 'SSH'\n")
        with patch.object(firewall, 'firewall_run', return_value=result(added)) as run:
            self.fw.ufw({('tcp', 14443), ('udp', 14446)})
        self.assertEqual(run.call_args_list[1].args,
                         ('ufw', 'prepend', 'allow', '14446/udp', 'comment', 'sing-box-vps:udp:14446'))
        self.assertEqual(run.call_args_list[2].args,
                         ('ufw', '--force', 'delete', 'allow', '14445/tcp', 'comment', 'sing-box-vps:tcp:14445'))
        self.assertEqual(run.call_count, 3)

    def test_ufw_repeated_sync_is_read_only(self):
        with patch.object(firewall, 'firewall_run', return_value=result(
                "ufw allow 14443/tcp comment 'sing-box-vps:tcp:14443'\n")) as run:
            self.fw.ufw({('tcp', 14443)})
        self.assertEqual(run.call_count, 1)

    def firewalld_runner(self, rules, fail_add=False):
        def run(*args, **kwargs):
            if '--get-default-zone' in args:
                return result('public\n')
            if '--get-active-zones' in args:
                return result('public (default)\n  interfaces: eth0\n')
            zone = next(arg.split('=', 1)[1] for arg in args if arg.startswith('--zone='))
            operation, value = args[-1].split('=', 1)
            entry = (zone, '--permanent' in args, value)
            if operation == '--query-port':
                return result('yes' if entry in rules else 'no', 0 if entry in rules else 1)
            if operation == '--add-port':
                if fail_add:
                    raise firewall.FirewallError('simulated interrupted add')
                rules.add(entry)
            elif operation == '--remove-port':
                rules.discard(entry)
            else:
                self.fail(str(args))
            return result()
        return run

    def test_firewalld_preserves_unowned_runtime_and_permanent_rules(self):
        existing = {('public', False, '14443/tcp'), ('public', True, '22/tcp')}
        rules = existing.copy()
        with patch.object(firewall, 'firewall_run', side_effect=self.firewalld_runner(rules)) as run:
            self.fw.firewalld({('tcp', 14443), ('udp', 14444)}, True)
            self.assertEqual(len(self.fw.state['firewalld']), 3)
            self.fw.firewalld({('tcp', 14443), ('udp', 14444)}, True)
            self.assertEqual(sum('--add-port=' in call.args[-1] for call in run.call_args_list), 3)
            self.fw.firewalld(set(), True)
        self.assertEqual(rules, existing)
        self.assertEqual(self.fw.state['firewalld'], [])

    def test_firewalld_saves_ownership_before_interrupted_add(self):
        with patch.object(firewall, 'firewall_run', side_effect=self.firewalld_runner(set(), fail_add=True)):
            with self.assertRaisesRegex(firewall.FirewallError, 'interrupted'):
                self.fw.firewalld({('tcp', 14443)}, True)
        restored = firewall.HostFirewall(self.fw.path)
        self.assertEqual(restored.state['firewalld'], [['public', False, 'tcp', 14443]])
        with patch.object(firewall, 'firewall_run', side_effect=self.firewalld_runner(set())):
            restored.firewalld(set(), True)
        self.assertEqual(restored.state['firewalld'], [])

    def test_stopped_firewalld_does_not_discard_ownership(self):
        self.fw.state['firewalld'] = [['public', True, 'tcp', 14443]]
        with self.assertRaisesRegex(firewall.FirewallError, '已停止'):
            self.fw.firewalld(set(), False)
        self.assertEqual(len(self.fw.state['firewalld']), 1)

    def test_firewalld_query_errors_are_not_treated_as_missing_rules(self):
        def run(*args, **kwargs):
            return result('public' if '--query-port=' not in args[-1] else '',
                          0 if '--query-port=' not in args[-1] else 13)
        with patch.object(firewall, 'firewall_run', side_effect=run) as run:
            with self.assertRaises(firewall.FirewallError):
                self.fw.firewalld({('tcp', 14443)}, True)
        self.assertFalse(any('--add-port=' in call.args[-1] for call in run.call_args_list))

    def test_iptables_idempotent_removal_preserves_ssh_and_policy(self):
        desired = self.fw.iptables_rule('tcp', 14443)
        stale = self.fw.iptables_rule('udp', 14444)
        rules = '-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n'
        rules += ''.join('-A INPUT ' + shlex.join(rule) + '\n' for rule in (desired, stale))
        with patch.object(firewall, 'firewall_run', return_value=result(rules)) as run:
            self.fw.iptables('iptables', {('tcp', 14443)})
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args.args, ('iptables', '-w', '5', '-D', 'INPUT', *stale))

    def test_nft_updates_every_input_chain_and_skips_compatibility_chain(self):
        objects = [{'chain': {'family': 'inet', 'table': 'custom', 'name': name,
                              'type': 'filter', 'hook': 'input', 'policy': 'drop'}} for name in ('first', 'second')]
        objects.append({'chain': {'family': 'ip', 'table': 'filter', 'name': 'INPUT',
                                  'type': 'filter', 'hook': 'input'}})
        objects.append({'rule': {'family': 'inet', 'table': 'custom', 'chain': 'first', 'handle': 7,
                                 'comment': 'sing-box-vps:tcp:14445', 'expr': self.fw.nft_expression('tcp', 14445)}})
        with patch.object(firewall, 'firewall_run', return_value=result(json.dumps({'nftables': objects}))) as run:
            self.fw.nft({('tcp', 14443)}, {('ip', 'filter', 'INPUT')})
        commands = json.loads(run.call_args.kwargs['data'])['nftables']
        self.assertEqual(len(commands), 3)
        self.assertEqual(commands[0]['delete']['rule']['handle'], 7)
        self.assertEqual({cmd['insert']['rule']['chain'] for cmd in commands if 'insert' in cmd}, {'first', 'second'})
        self.assertFalse(any('flush' in command for command in commands))

    def test_nft_accepts_kernel_roundtrip_and_preserves_modified_rules(self):
        # Captured nft -j output omits the redundant meta l4proto match.
        expression = [{'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                 'right': 14443}}, {'accept': None}]
        target = {'family': 'inet', 'table': 'custom', 'chain': 'input'}
        chain = {'chain': {'family': 'inet', 'table': 'custom', 'name': 'input',
                           'type': 'filter', 'hook': 'input', 'policy': 'drop'}}
        rule = dict(target, handle=42, comment='sing-box-vps:tcp:14443', expr=expression)
        objects = [chain, {'rule': rule}]
        with patch.object(firewall, 'firewall_run', return_value=result(json.dumps({'nftables': objects}))) as run:
            self.fw.nft({('tcp', 14443)}, set())
            self.assertEqual(run.call_count, 1)
            self.fw.nft(set(), set())
            commands = json.loads(run.call_args.kwargs['data'])['nftables']
            self.assertEqual(commands, [{'delete': {'rule': dict(target, handle=42)}}])
        for altered in (expression[:-1] + [{'drop': None}],
                        [{'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                    'right': 22}}, {'accept': None}],
                        expression[:-1] + [{'counter': {'packets': 0, 'bytes': 0}}, {'accept': None}]):
            with self.subTest(expression=altered):
                rule['expr'] = altered
                with patch.object(firewall, 'firewall_run', return_value=result(json.dumps({'nftables': objects}))) as run:
                    with self.assertRaisesRegex(firewall.FirewallError, '被修改'):
                        self.fw.nft(set(), set())
                    self.assertEqual(run.call_count, 1)

    def test_no_available_backend_does_not_claim_rules_were_added(self):
        with patch.object(firewall.shutil, 'which', return_value=None):
            self.assertEqual(self.fw.sync({('tcp', 443)}), [])

    def test_missing_previous_backend_preserves_state(self):
        self.fw.state['backends'] = ['iptables']
        with patch.object(firewall.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(firewall.FirewallError, 'iptables 不可用'):
                self.fw.sync(set())
        self.assertEqual(self.fw.state['backends'], ['iptables'])

    def test_conflicting_managers_are_reported_before_changes(self):
        with patch.object(firewall.shutil, 'which', return_value='/bin/tool'), patch.object(
                firewall, 'firewall_run', side_effect=[result('Status: active\n'), result('running')]) as run:
            with self.assertRaisesRegex(firewall.FirewallError, '同时启用'):
                self.fw.sync({('tcp', 443)})
        self.assertEqual(run.call_count, 2)

    def test_persistence_unit_runs_after_firewalls_before_node_services(self):
        unit = manager.firewall_service_file()
        self.assertIn('After=ufw.service firewalld.service nftables.service netfilter-persistent.service', unit)
        self.assertIn('Before=sing-box-vps.service sing-box-vps-subscription.service', unit)
        self.assertIn(f'ExecStart={manager.COMMAND} firewall --boot', unit)
        self.assertNotIn('Wants=ufw', unit)

    def test_failed_sync_warns_and_explicit_command_fails(self):
        settings = Mock(ports={'reality': 14443}, subscription_port=443)
        with patch.object(manager, 'sync_host_firewall', side_effect=firewall.FirewallError('failed')):
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                self.assertFalse(manager.configure_firewall(settings, persist=False))
            self.assertIn('自动放行未完成', output.getvalue())
            with self.assertRaises(manager.DeployError):
                manager.configure_firewall(settings, strict=True, persist=False)

    def test_uninstall_failure_retains_state_manager_and_services(self):
        options = manager.parser_for_commands().parse_args(['uninstall', '--yes'])
        with patch.object(manager, 'backup'), patch.object(manager, 'sync_host_firewall',
                side_effect=firewall.FirewallError('cannot delete')), patch.object(manager, 'run') as run, patch.object(
                    manager.shutil, 'rmtree') as remove:
            with self.assertRaisesRegex(manager.DeployError, '已保留安装和归属记录'):
                manager.uninstall(Mock(), options)
        run.assert_not_called()
        remove.assert_not_called()

    def test_boot_command_does_not_reconfigure_its_systemd_unit(self):
        settings = Mock()
        options = manager.parser_for_commands().parse_args(['firewall', '--boot'])
        with patch.object(manager, 'current_settings', return_value=settings), patch.object(
                manager, 'configure_firewall') as sync:
            self.assertEqual(manager.dispatch(options, 'installer.sh'), 0)
        sync.assert_called_once_with(settings, strict=True, persist=False)

    def test_explicit_firewall_command_repairs_persistence_as_well_as_rules(self):
        settings = Mock()
        options = manager.parser_for_commands().parse_args(['firewall'])
        with patch.object(manager, 'current_settings', return_value=settings), patch.object(
                manager, 'configure_firewall') as sync:
            self.assertEqual(manager.dispatch(options, 'installer.sh'), 0)
        sync.assert_called_once_with(settings, strict=True, persist=True)

    def test_managed_firewall_does_not_add_bypass_rules(self):
        def run(*args, **kwargs):
            if args == ('ufw', 'status'):
                return result('Status: active\n')
            if args[-1] == '--version':
                return result('iptables v1.8.10 (nf_tables)')
            if args == ('ufw', 'show', 'added'):
                return result('')
            if args[:3] == ('ufw', 'prepend', 'allow'):
                return result('Rule added')
            self.fail('unexpected bypass command: ' + str(args))
        with patch.object(firewall.shutil, 'which', side_effect=lambda name: name if name != 'firewall-cmd' else None), patch.object(
                firewall, 'firewall_run', side_effect=run):
            self.assertEqual(self.fw.sync({('tcp', 14443)}), ['ufw'])

    def test_unchanged_reinstall_configure_and_upgrade_still_sync_rules(self):
        parser = manager.parser_for_commands()
        settings = Mock(ports={'reality': 14443}, subscription_port=443, publication='http')
        for arguments in (['install', '--non-interactive', '--no-bbr'], ['configure'], ['upgrade']):
            with self.subTest(arguments=arguments), contextlib.ExitStack() as stack:
                for name in ('prepare', 'install_manager', 'upgrade', 'show', 'verify_deployment'):
                    stack.enter_context(patch.object(manager, name))
                stack.enter_context(patch.object(manager, 'CURRENT'))
                stack.enter_context(patch.object(manager, 'ROOT', self.root))
                stack.enter_context(patch.object(manager, 'current_settings', return_value=settings))
                stack.enter_context(patch.object(manager, 'options_to_settings', return_value=settings))
                stack.enter_context(patch.object(manager, 'outdated_generation', return_value=False))
                stack.enter_context(patch.object(manager, 'is_active', return_value=True))
                stack.enter_context(patch.object(manager, 'binary_matches_pinned', return_value=True))
                apply = stack.enter_context(patch.object(manager, 'apply'))
                sync = stack.enter_context(patch.object(manager, 'configure_firewall'))
                manager.dispatch(parser.parse_args(arguments), 'installer.sh')
                sync.assert_called_once_with(settings)
                apply.assert_not_called()


if __name__ == '__main__':
    unittest.main()
