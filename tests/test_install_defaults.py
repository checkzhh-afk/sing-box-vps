import contextlib
import dataclasses
import errno
import io
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import manager


class InstallDefaultsChecks(unittest.TestCase):
    def setUp(self):
        self.parser = manager.parser_for_commands()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.credentials = {
            'token': 'a' * 64, 'credential': '11111111-1111-4111-8111-111111111111',
            'hy2_password': 'h' * 43, 'anytls_password': 'a' * 43,
            'reality_private': 'r' * 43, 'reality_public': 'p' * 43,
            'reality_short_id': 'b' * 16,
            'certificate': ssl.DER_cert_to_PEM_cert(b'test certificate placeholder'),
            'certificate_key': 'test key placeholder',
            'tuic_uuid': '22222222-2222-4222-8222-222222222222', 'tuic_password': 't' * 43,
        }

    def fresh_settings(self, arguments=()):
        options = self.parser.parse_args(['install', '--non-interactive', '--host', '127.0.0.1', '--http', *arguments])
        with patch.object(manager, 'ROOT', self.root), patch.object(manager, 'make_credentials', return_value=self.credentials):
            return manager.options_to_settings(options)

    def test_subscription_only_update_and_rollback(self):
        settings = self.fresh_settings()
        public = self.root / 'public'
        public.mkdir()
        path = public / 'clash.yaml'
        path.write_bytes(b'old')
        original = manager.atomic_write

        def local_write(path, data, mode=0o600, gid=None):
            original(path, data, mode)

        def reply(settings):
            return Mock(returncode=0, stdout=path.read_text(encoding='utf-8'))

        with patch.object(manager, 'CURRENT', self.root), patch.object(manager, 'atomic_write', local_write), \
                patch.object(manager, 'response', side_effect=reply), patch.object(manager, 'current_settings', return_value=settings), \
                patch.object(manager, 'restart_services') as restart, contextlib.redirect_stdout(io.StringIO()):
            def sub(action):
                manager.dispatch(self.parser.parse_args(['sub', action]), 'test')

            with self.assertRaises(manager.DeployError):
                sub('check')
            sub('update')
            sub('check')
            sub('update')
            self.assertEqual((self.root / 'subscription.previous').read_bytes(), b'old')
            self.assertEqual(list(public.iterdir()), [path])
            sub('rollback')
            self.assertEqual(path.read_bytes(), b'old')
            with patch.object(manager, 'response', side_effect=[reply(settings), Mock(returncode=1), reply(settings)]):
                with self.assertRaises(manager.DeployError):
                    sub('update')
            self.assertEqual(path.read_bytes(), b'old')
            restart.assert_not_called()

    def test_listeners_follow_kernel_support_on_all_five_ports(self):
        settings = dataclasses.replace(self.fresh_settings(), publication='https', subscription_port=443)
        for ipv6 in (False, True):
            with self.subTest(ipv6=ipv6):
                calls, binds = [], []

                def create(family, kind):
                    calls.append(family)
                    if family == socket.AF_INET6 and not ipv6:
                        raise OSError(errno.EAFNOSUPPORT, 'IPv6 disabled')
                    listener = Mock(family=family)
                    listener.bind.side_effect = lambda addr: binds.append((family, kind, *addr))
                    return contextlib.nullcontext(listener)

                with patch.object(socket, 'has_ipv6', True), patch.object(socket, 'socket', create):
                    manager.check_ports(settings, None)
                    inbounds = manager.sing_box_config(settings, self.root)['inbounds']
                family, host = (socket.AF_INET6, '::') if ipv6 else (socket.AF_INET, '0.0.0.0')
                self.assertEqual(calls, [socket.AF_INET6] + [family] * 5 + [socket.AF_INET6])
                self.assertCountEqual([entry for entry in binds if entry[-1]], [
                    (family, socket.SOCK_STREAM, host, port) for port in (443, 14443, 14445)
                ] + [(family, socket.SOCK_DGRAM, host, port) for port in (14444, 14446)])
                self.assertEqual([item['listen'] for item in inbounds], [host] * 4)

    def test_ipv6_probe_does_not_hide_resource_errors(self):
        with patch.object(socket, 'has_ipv6', True), patch.object(
                socket, 'socket', side_effect=OSError(errno.EMFILE, 'too many files')):
            with self.assertRaisesRegex(manager.DeployError, 'too many files'):
                manager.listener_address()

    def test_ipv4_port_in_use_is_still_rejected(self):
        settings = self.fresh_settings()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            other.bind(('0.0.0.0', 0))
            other.listen()
            port = other.getsockname()[1]
            with patch.object(socket, 'has_ipv6', False), self.assertRaisesRegex(
                    manager.DeployError, f'TCP {port} 无法监听'):
                manager.check_ports(dataclasses.replace(settings, subscription_port=port), None)

    def test_noninteractive_install_enables_all_four_protocols(self):
        settings = self.fresh_settings()
        self.assertEqual(settings.ports, {'reality': 14443, 'hysteria2': 14444, 'anytls': 14445, 'tuic': 14446})
        self.assertEqual([inbound['type'] for inbound in manager.sing_box_config(settings, self.root)['inbounds']],
                         ['vless', 'hysteria2', 'anytls', 'tuic'])

    def test_default_node_name_is_short_and_uses_hostname_prefix(self):
        with patch.object(manager.socket, 'gethostname', return_value='my-vps-123456789.example.net'):
            self.assertEqual(manager.default_node_name(), 'my-vps-12345')
            self.assertEqual(self.fresh_settings().name, 'my-vps-12345')
        with patch.object(manager.socket, 'gethostname', return_value='服务器.example.net'):
            self.assertEqual(manager.default_node_name(), 'VPS')

    def test_interactive_install_allows_editing_default_node_name(self):
        options, _ = self.prompt(['', 'my-sg', '', '', ''])
        self.assertEqual(options.name, 'my-sg')

    def test_explicit_protocol_subset_is_respected(self):
        self.assertEqual(self.fresh_settings(['--protocols', 'hysteria2,tuic']).ports,
                         {'hysteria2': 14444, 'tuic': 14446})

    def test_reinstall_preserves_existing_subset_and_subscription(self):
        old = dataclasses.replace(self.fresh_settings(), ports={'reality': 25443, 'anytls': 25445})
        updated = manager.options_to_settings(self.parser.parse_args(['install', '--non-interactive']), old)
        self.assertEqual(updated, old)
        self.assertEqual(manager.subscription_url(updated), manager.subscription_url(old))

    def prompt(self, replies, arguments=()):
        options = self.parser.parse_args(['install', *arguments])
        output = io.StringIO()
        with patch('builtins.input', side_effect=replies), contextlib.redirect_stdout(output):
            manager.prompt_install(options)
        return options, output.getvalue()

    def test_enter_keeps_all_protocols_and_enables_bbr(self):
        options, output = self.prompt(['', '', '', '', ''])
        self.assertEqual(options.protocols, 'reality,hysteria2,anytls,tuic')
        self.assertTrue(options.bbr)
        self.assertEqual(options.publication, 'https')
        for label in ('1. REALITY', '2. Hysteria2', '3. AnyTLS', '4. TUIC v5'):
            self.assertIn(label, output)

    def test_protocol_exclusions_accept_spaces_and_commas(self):
        for selection in ('3 4', '3,4', '3，4', '3, 4', '3 3 4'):
            with self.subTest(selection=selection):
                options, _ = self.prompt([selection, '', '', '', ''])
                self.assertEqual(options.protocols, 'reality,hysteria2')

    def test_each_protocol_can_be_excluded_by_number(self):
        for number, excluded in enumerate(manager.PROTOCOLS, 1):
            with self.subTest(number=number):
                options, _ = self.prompt([str(number), '', '', '', ''])
                self.assertEqual(options.protocols.split(','), [p for p in manager.PROTOCOLS if p != excluded])

    def test_invalid_and_empty_protocol_selections_are_reprompted(self):
        options, output = self.prompt(['9', 'abc', '1 2 3 4', '1 2 3', '', '', '', ''])
        self.assertEqual(options.protocols, 'tuic')
        self.assertIn('序号无效', output)
        self.assertIn('至少保留一个协议', output)

    def test_bbr_prompt_can_opt_out_and_reprompts_invalid_input(self):
        options, output = self.prompt(['', '', '', '', 'maybe', 'n'])
        self.assertFalse(options.bbr)
        self.assertIn('请输入 y 或 n', output)

    def test_explicit_flags_skip_corresponding_prompts(self):
        for flag, enabled in (('--bbr', True), ('--no-bbr', False)):
            with self.subTest(flag=flag):
                options, _ = self.prompt(['short'], ['--protocols', 'tuic', '--subscription-host', 'sub.example.com', '--https', flag])
                self.assertEqual(options.protocols, 'tuic')
                self.assertIs(options.bbr, enabled)

    def dispatch_install(self, arguments=(), bbr_error=None, firewall_ok=True, ready=True):
        settings = self.fresh_settings()
        current = Mock(spec=Path)
        current.is_symlink.return_value = False
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(manager, 'CURRENT', current))
            stack.enter_context(patch.object(manager, 'prepare', return_value=1000))
            stack.enter_context(patch.object(manager, 'options_to_settings', return_value=settings))
            apply = stack.enter_context(patch.object(manager, 'apply'))
            stack.enter_context(patch.object(manager, 'install_manager'))
            stack.enter_context(patch.object(manager, 'configure_firewall', return_value=firewall_ok))
            stack.enter_context(patch.object(manager, 'verify_deployment', return_value=ready))
            show = stack.enter_context(patch.object(manager, 'show'))
            bbr = stack.enter_context(patch.object(manager, 'set_bbr', side_effect=bbr_error))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            result = manager.dispatch(self.parser.parse_args(['install', '--non-interactive', *arguments]), 'installer.sh')
        self.assertEqual(result, 0 if firewall_ok and ready else 2)
        apply.assert_called_once()
        show.assert_called_once_with(settings)
        return bbr

    def test_partial_installation_reports_failure(self):
        self.dispatch_install(firewall_ok=False)
        self.dispatch_install(ready=False)

    def test_local_verification_checks_contents_and_listeners(self):
        settings = self.fresh_settings()
        (self.root / 'public').mkdir()
        body = manager.clash_config(settings)
        (self.root / 'public/clash.yaml').write_text(body, encoding='utf-8')
        (self.root / 'server.json').write_text(json.dumps(manager.sing_box_config(settings, self.root)))
        lines = [f'{transport} LISTEN 0 0 *:{port} *:*' for port, transport in manager.listener_map(settings)]
        with patch.object(manager, 'CURRENT', self.root), patch.object(manager, 'is_active', return_value=True), \
                patch.object(manager, 'run', return_value=Mock(returncode=0, stdout='\n'.join(lines))) as ports, \
                patch.object(manager, 'response') as response, patch.object(manager.time, 'sleep'), \
                contextlib.redirect_stdout(io.StringIO()):
            response.side_effect = [Mock(returncode=1), Mock(returncode=0, stdout=body)]
            self.assertTrue(manager.verify_deployment(settings, 2))
            response.side_effect = None
            response.return_value = Mock(returncode=0, stdout='old')
            self.assertFalse(manager.verify_deployment(settings))
            response.return_value.stdout = body
            ports.return_value.stdout = '\n'.join(lines[:-1])
            self.assertFalse(manager.verify_deployment(settings))
            ports.return_value.stdout = '\n'.join(lines)
            (self.root / 'server.json').write_text('{}')
            self.assertFalse(manager.verify_deployment(settings))

    def test_address_selection(self):
        with patch.object(manager, 'run', side_effect=[Mock(returncode=0, stdout=x) for x in
                                                     ['1.2.3.4', '2606:4700:4700::1111']]):
            found = manager.discover_addresses()
        self.assertEqual(set(found), {4, 6})
        opts = self.parser.parse_args(['install', '--dual-stack'])
        with patch.object(manager, 'discover_addresses', return_value={4: found[4]}):
            with self.assertRaises(manager.DeployError):
                manager.choose_endpoints(opts, False)
        with patch.object(manager, 'discover_addresses', return_value=found):
            manager.choose_endpoints(opts, False)
            self.assertEqual((opts.host, opts.secondary_host), (found[4], found[6]))
            opts = self.parser.parse_args(['install'])
            with patch('builtins.input', return_value='6'):
                manager.choose_endpoints(opts, True)
            self.assertEqual(opts.host, found[6])
            self.assertIsNone(opts.secondary_host)

    def test_templates_keep_identity_and_legacy_default(self):
        settings = self.fresh_settings()
        self.assertEqual(settings.template, 'enhanced')
        saved = dataclasses.asdict(settings)
        del saved['template']
        old = manager.Settings(**saved).validate()
        self.assertEqual(old.template, 'basic')
        opts = self.parser.parse_args(['configure', '--template', 'enhanced'])
        self.assertEqual(manager.options_to_settings(opts, old), settings)

    def test_noninteractive_install_attempts_bbr_by_default(self):
        self.dispatch_install().assert_called_once_with('on')

    def test_no_bbr_flag_preserves_system_settings(self):
        self.dispatch_install(['--no-bbr']).assert_not_called()

    def test_unsupported_bbr_does_not_fail_node_installation(self):
        self.dispatch_install(bbr_error=manager.DeployError('VPS 内核未提供可用的 BBR。')).assert_called_once_with('on')

    def test_legacy_manager_gains_short_command_on_upgrade(self):
        command = self.root / 'sing-box-vps'
        command.write_bytes(b'#!/usr/bin/env bash\n')
        short = Mock(spec=Path)
        short.is_symlink.return_value = False
        short.exists.return_value = False
        with patch.object(manager, 'COMMAND', command), patch.object(manager, 'SHORT_COMMAND', short):
            manager.install_manager(command)
        short.symlink_to.assert_called_once_with(command)

    def test_short_command_install_is_repeatable(self):
        command = self.root / 'sing-box-vps'
        short = Mock(spec=Path)
        short.is_symlink.return_value = True
        short.resolve.return_value = command.resolve()
        with patch.object(manager, 'COMMAND', command), patch.object(manager, 'SHORT_COMMAND', short):
            manager.install_manager(command)
        short.symlink_to.assert_not_called()

    def test_unrelated_short_command_is_not_overwritten(self):
        command = self.root / 'sing-box-vps'
        short = Mock(spec=Path)
        short.is_symlink.return_value = False
        short.exists.return_value = True
        with patch.object(manager, 'COMMAND', command), patch.object(manager, 'SHORT_COMMAND', short):
            with self.assertRaisesRegex(manager.DeployError, '不属于本脚本'):
                manager.install_manager(command)
        short.symlink_to.assert_not_called()

    def test_secondary_host_generates_dual_stack_clash_nodes_and_can_be_cleared(self):
        old = self.fresh_settings(['--name', '测试 "VPS"', '--host', '1.2.3.4', '--secondary-host', '2001:db8::1'])
        self.assertEqual(old.secondary_host, '2001:db8::1')
        self.assertEqual(manager.sing_box_config(old, self.root)['inbounds'][-1]['congestion_control'], 'bbr')
        rendered = manager.clash_config(old)
        parsed = {line.split(':', 1)[0]: json.loads(line.split(':', 1)[1])
                  for line in rendered.splitlines() if not line.startswith(('#', '  - ')) and line.split(':', 1)[1].strip()}
        self.assertTrue(parsed['unified-delay'])
        self.assertTrue(parsed['ipv6'])
        proxies = [json.loads(line.strip()[2:]) for line in rendered.split('proxies:\n', 1)[1].split('proxy-groups:\n', 1)[0].splitlines()]
        self.assertEqual([p['name'] for p in proxies], [
            '测试 "VPS"-4-REAL', '测试 "VPS"-4-HY2', '测试 "VPS"-4-AT', '测试 "VPS"-4-TUIC',
            '测试 "VPS"-6-REAL', '测试 "VPS"-6-HY2', '测试 "VPS"-6-AT', '测试 "VPS"-6-TUIC',
        ])
        self.assertEqual(proxies[3]['congestion-controller'], 'bbr')
        self.assertNotIn('ip-version', proxies[0])
        self.assertEqual(proxies[4]['ip-version'], 'ipv6')
        cleared = manager.options_to_settings(self.parser.parse_args(['configure', '--secondary-host', '-']), old)
        self.assertEqual(cleared.secondary_host, '')
        with self.assertRaisesRegex(manager.DeployError, '不能与主节点地址相同'):
            manager.options_to_settings(self.parser.parse_args(['configure', '--secondary-host', '1.2.3.4']), cleared)

    def test_legacy_backup_without_secondary_host_migrates_cleanly(self):
        legacy_data = dataclasses.asdict(self.fresh_settings(['--host', '1.2.3.4']))
        legacy_data.pop('secondary_host')
        restored = manager.Settings(**legacy_data).validate()
        self.assertEqual(restored.secondary_host, '')
        ip_dual = dataclasses.replace(restored, secondary_host='2001:db8::1')
        with patch.object(manager, 'discover_address', return_value='9.9.9.9'):
            migrated = manager.options_to_settings(self.parser.parse_args(['install', '--non-interactive']), ip_dual, migrating=True)
        self.assertEqual(migrated.host, '9.9.9.9')
        self.assertEqual(migrated.secondary_host, '')
        domain_dual = dataclasses.replace(restored, secondary_host='v6.example.com')
        with patch.object(manager, 'discover_address', return_value='9.9.9.9'):
            migrated_domain = manager.options_to_settings(self.parser.parse_args(['install', '--non-interactive']), domain_dual, migrating=True)
        self.assertEqual(migrated_domain.secondary_host, 'v6.example.com')

    def test_menu_configure_updates_subscription_host_secondary_host_and_reality_server(self):
        old = self.fresh_settings(['--host', '1.2.3.4'])
        old = dataclasses.replace(old, subscription_host='1.2.3.4', publication='https', subscription_port=443)
        replies = [
            '3',                  # 修改节点
            'reality,tuic',       # 启用协议
            'jp1',                # 节点名称前缀
            'jp1.example.com',    # 节点地址
            '2001:db8::1',        # 第二节点地址
            '',                   # 订阅域名或 IP（默认跟随新的 jp1.example.com）
            'http',               # 订阅方式
            '18080',              # HTTP 订阅端口
            'sw.example.com',     # REALITY 伪装域名
            '24443',              # REALITY 端口
            '24446',              # TUIC v5 端口
        ]
        captured = {}
        def fake_dispatch(options, source):
            captured['options'] = options
            return 0
        with patch.object(manager, 'current_settings', return_value=old), patch.object(
                manager, 'dispatch', side_effect=fake_dispatch), patch('builtins.input', side_effect=replies), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(manager.menu(self.parser, 'installer.sh'), 0)
        updated = manager.options_to_settings(captured['options'], old)
        self.assertEqual(updated.name, 'jp1')
        self.assertEqual(updated.host, 'jp1.example.com')
        self.assertEqual(updated.secondary_host, '2001:db8::1')
        self.assertEqual(updated.subscription_host, 'jp1.example.com')
        self.assertEqual(updated.publication, 'http')
        self.assertEqual(updated.subscription_port, 18080)
        self.assertEqual(updated.reality_server, 'sw.example.com')
        self.assertEqual(updated.ports, {'reality': 24443, 'tuic': 24446})

    def test_menu_configure_keeps_separate_subscription_host_and_clears_secondary(self):
        old = dataclasses.replace(self.fresh_settings(['--host', '1.2.3.4', '--secondary-host', '2001:db8::1']),
                                  subscription_host='sub.example.com', publication='https', subscription_port=443)
        replies = ['3', 'tuic', '', '5.6.7.8', '-', '', '', '24446']
        captured = {}
        with patch.object(manager, 'current_settings', return_value=old), patch.object(
                manager, 'dispatch', side_effect=lambda opts, src: captured.setdefault('options', opts) and 0), patch(
                    'builtins.input', side_effect=replies), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(manager.menu(self.parser, 'installer.sh'), 0)
        updated = manager.options_to_settings(captured['options'], old)
        self.assertEqual(updated.host, '5.6.7.8')
        self.assertEqual(updated.secondary_host, '')
        self.assertEqual(updated.subscription_host, 'sub.example.com')
        self.assertEqual(updated.publication, 'https')
        self.assertEqual(updated.subscription_port, 443)
        self.assertEqual(updated.ports, {'tuic': 24446})

    def test_binary_version_matching_and_install_upgrade_sync(self):
        fake_bin = self.root / 'bin'
        fake_bin.mkdir()
        (fake_bin / 'sing-box').write_text('bin')
        (fake_bin / 'caddy').write_text('bin')
        sing_box_version = manager.VERSIONS['sing-box'][1]
        caddy_version = manager.VERSIONS['caddy'][1]
        with patch.object(manager, 'BIN', fake_bin):
            with patch.object(manager, 'run', return_value=subprocess.CompletedProcess([], 0, f'sing-box version {sing_box_version}\n', '')):
                self.assertTrue(manager.binary_matches_pinned('sing-box'))
            with patch.object(manager, 'run', return_value=subprocess.CompletedProcess([], 0, f'sing-box version {sing_box_version}-rc.1\n', '')):
                self.assertFalse(manager.binary_matches_pinned('sing-box'))
            with patch.object(manager, 'run', return_value=subprocess.CompletedProcess([], 0, f'v{caddy_version} h1:abc\n', '')):
                self.assertTrue(manager.binary_matches_pinned('caddy'))
        settings = self.fresh_settings()
        current = Mock(spec=Path)
        current.is_symlink.return_value = True
        current.resolve.return_value = self.root / 'current'
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(manager, 'CURRENT', current))
            stack.enter_context(patch.object(manager, 'current_settings', return_value=settings))
            stack.enter_context(patch.object(manager, 'prepare', return_value=1000))
            stack.enter_context(patch.object(manager, 'options_to_settings', return_value=settings))
            stack.enter_context(patch.object(manager, 'outdated_generation', return_value=False))
            stack.enter_context(patch.object(manager, 'is_active', return_value=True))
            stack.enter_context(patch.object(manager, 'binary_matches_pinned', return_value=False))
            upgrade = stack.enter_context(patch.object(manager, 'upgrade'))
            stack.enter_context(patch.object(manager, 'install_manager'))
            stack.enter_context(patch.object(manager, 'verify_deployment', return_value=True))
            stack.enter_context(patch.object(manager, 'configure_firewall'))
            stack.enter_context(patch.object(manager, 'set_bbr'))
            stack.enter_context(patch.object(manager, 'show'))
            manager.dispatch(self.parser.parse_args(['install', '--non-interactive']), 'installer.sh')
        upgrade.assert_called_once_with()

    def test_upgrade_command_syncs_units_via_prepare_before_replacing_binaries(self):
        settings = self.fresh_settings()
        order = []
        current = Mock(spec=Path)
        current.resolve.return_value = self.root / 'current'
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(manager, 'CURRENT', current))
            stack.enter_context(patch.object(manager, 'ROOT', self.root))
            stack.enter_context(patch.object(manager, 'current_settings', return_value=settings))
            stack.enter_context(patch.object(manager, 'prepare', side_effect=lambda: order.append('prepare') or 1000))
            stack.enter_context(patch.object(manager, 'upgrade', side_effect=lambda: order.append('upgrade')))
            stack.enter_context(patch.object(manager, 'outdated_generation', return_value=False))
            stack.enter_context(patch.object(manager, 'install_manager'))
            stack.enter_context(patch.object(manager, 'configure_firewall'))
            with contextlib.redirect_stdout(io.StringIO()):
                manager.dispatch(self.parser.parse_args(['upgrade']), 'installer.sh')
        self.assertEqual(order, ['prepare', 'upgrade'])


if __name__ == '__main__':
    unittest.main()
