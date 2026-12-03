import contextlib
import dataclasses
import io
from pathlib import Path
import ssl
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

    def test_noninteractive_install_enables_all_four_protocols(self):
        settings = self.fresh_settings()
        self.assertEqual(settings.ports, {'reality': 14443, 'hysteria2': 14444, 'anytls': 14445, 'tuic': 14446})
        self.assertEqual([inbound['type'] for inbound in manager.sing_box_config(settings, self.root)['inbounds']],
                         ['vless', 'hysteria2', 'anytls', 'tuic'])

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
        options, output = self.prompt(['', '', '', ''])
        self.assertEqual(options.protocols, 'reality,hysteria2,anytls,tuic')
        self.assertTrue(options.bbr)
        self.assertEqual(options.publication, 'https')
        for label in ('1. REALITY', '2. Hysteria2', '3. AnyTLS', '4. TUIC v5'):
            self.assertIn(label, output)

    def test_protocol_exclusions_accept_spaces_and_commas(self):
        for selection in ('3 4', '3,4', '3，4', '3, 4', '3 3 4'):
            with self.subTest(selection=selection):
                options, _ = self.prompt([selection, '', '', ''])
                self.assertEqual(options.protocols, 'reality,hysteria2')

    def test_each_protocol_can_be_excluded_by_number(self):
        for number, excluded in enumerate(manager.PROTOCOLS, 1):
            with self.subTest(number=number):
                options, _ = self.prompt([str(number), '', '', ''])
                self.assertEqual(options.protocols.split(','), [p for p in manager.PROTOCOLS if p != excluded])

    def test_invalid_and_empty_protocol_selections_are_reprompted(self):
        options, output = self.prompt(['9', 'abc', '1 2 3 4', '1 2 3', '', '', ''])
        self.assertEqual(options.protocols, 'tuic')
        self.assertIn('序号无效', output)
        self.assertIn('至少保留一个协议', output)

    def test_bbr_prompt_can_opt_out_and_reprompts_invalid_input(self):
        options, output = self.prompt(['', '', '', 'maybe', 'n'])
        self.assertFalse(options.bbr)
        self.assertIn('请输入 y 或 n', output)

    def test_explicit_flags_skip_corresponding_prompts(self):
        for flag, enabled in (('--bbr', True), ('--no-bbr', False)):
            with self.subTest(flag=flag):
                options, _ = self.prompt([], ['--protocols', 'tuic', '--subscription-host', 'sub.example.com', '--https', flag])
                self.assertEqual(options.protocols, 'tuic')
                self.assertIs(options.bbr, enabled)

    def dispatch_install(self, arguments=(), bbr_error=None):
        settings = self.fresh_settings()
        current = Mock(spec=Path)
        current.is_symlink.return_value = False
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(manager, 'CURRENT', current))
            stack.enter_context(patch.object(manager, 'prepare', return_value=1000))
            stack.enter_context(patch.object(manager, 'options_to_settings', return_value=settings))
            apply = stack.enter_context(patch.object(manager, 'apply'))
            stack.enter_context(patch.object(manager, 'install_manager'))
            stack.enter_context(patch.object(manager, 'configure_firewall'))
            show = stack.enter_context(patch.object(manager, 'show'))
            bbr = stack.enter_context(patch.object(manager, 'set_bbr', side_effect=bbr_error))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            result = manager.dispatch(self.parser.parse_args(['install', '--non-interactive', *arguments]), 'installer.sh')
        self.assertEqual(result, 0)
        apply.assert_called_once()
        show.assert_called_once_with(settings)
        return bbr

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


if __name__ == '__main__':
    unittest.main()
