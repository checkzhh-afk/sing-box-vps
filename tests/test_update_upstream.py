import contextlib
import hashlib
from http.client import IncompleteRead
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.github' / 'scripts'))
import update_upstream as updater


OLD_AMD64 = '1' * 64
OLD_ARM64 = '2' * 64
NEW_AMD64 = 'a' * 64
NEW_ARM64 = 'b' * 64
SOURCE = f'''# unrelated: 1.9.0 {OLD_AMD64}
VERSIONS = {{
    "sing-box": ("SagerNet/sing-box", '1.9.0', "sing-box-{{version}}-linux-{{arch}}.tar.gz", {{
        "amd64": "{OLD_AMD64}",
        "arm64": '{OLD_ARM64}',
    }}),
    'caddy': ('caddyserver/caddy', '2.10.0', 'caddy_{{version}}_linux_{{arch}}.tar.gz', {{
        'amd64': '{OLD_AMD64}',
        'arm64': '{OLD_ARM64}',
    }}),
}}
OTHER = '1.9.0'
'''.replace('\n', '\r\n').encode('utf-8')


def release(tag, assets=(), draft=False, prerelease=False):
    return {'tag_name': tag, 'draft': draft, 'prerelease': prerelease, 'assets': list(assets)}


def asset(name, url, digest=None):
    return {'name': name, 'browser_download_url': f'{url}/{name}', 'digest': digest}


class UpdateUpstreamChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manager = self.root / 'manager.py'
        self.manager.write_bytes(SOURCE)
        self.report = self.root / 'pr.md'
        self.sing_box_url = 'https://github.com/SagerNet/sing-box/releases/download/v1.10.0'
        self.caddy_url = 'https://github.com/caddyserver/caddy/releases/download/v2.11.0'
        self.sing_box_assets = [asset(f'sing-box-1.10.0-linux-{arch}.tar.gz', self.sing_box_url, 'sha256:' + digest)
                                for arch, digest in zip(updater.ARCHITECTURES, (NEW_AMD64, NEW_ARM64))]
        self.caddy_assets = [asset(f'caddy_2.11.0_linux_{arch}.tar.gz', self.caddy_url, 'sha256:' + digest)
                             for arch, digest in zip(updater.ARCHITECTURES, (NEW_AMD64, NEW_ARM64))]
        self.manifest = asset('caddy_2.11.0_checksums.txt', self.caddy_url)
        self.sing_box_releases = [release('v1.10.0', self.sing_box_assets)]
        self.caddy_releases = [release('v2.11.0', [*self.caddy_assets, self.manifest])]
        self.checksums = (f'{NEW_AMD64}  {self.caddy_assets[0]["name"]}\r\n'
                          f'{NEW_ARM64.upper()} *{self.caddy_assets[1]["name"]}\r\n').encode()

    def download(self, url):
        first_page = f'?per_page={updater.PAGE_SIZE}&page=1'
        queries = {
            f'{updater.API}/repos/SagerNet/sing-box/releases{first_page}': json.dumps(self.sing_box_releases).encode(),
            f'{updater.API}/repos/caddyserver/caddy/releases{first_page}': json.dumps(self.caddy_releases).encode(),
            self.manifest['browser_download_url']: self.checksums,
        }
        return queries[url]

    def test_selects_highest_semver_and_filters_drafts_and_prereleases(self):
        self.sing_box_releases += [release('v1.9.100'), release('v3.0.0', draft=True),
                                   release('v4.0.0', prerelease=True), release('v9.0.0-alpha.1'),
                                   release('v9.0.0-beta.2'), release('v9.0.0-rc.3'), release('v09.0.0')]
        selected = updater.latest_stable('SagerNet/sing-box', self.download)
        self.assertEqual(selected['tag_name'], 'v1.10.0')
        self.assertGreater(updater.stable_version('1.10.0'), updater.stable_version('1.9.100'))

    def test_considers_earlier_pages_before_choosing_highest_version(self):
        download = Mock(side_effect=[json.dumps([release('v1.9.100')] * updater.PAGE_SIZE),
                                     json.dumps([release('v1.10.0')])])
        self.assertEqual(updater.latest_stable('SagerNet/sing-box', download)['tag_name'], 'v1.10.0')
        self.assertTrue(download.call_args.args[0].endswith('&page=2'))

    def test_retries_truncated_release_json_on_the_same_page(self):
        download = Mock(side_effect=[b'[{"tag_name":"v1.', json.dumps(self.sing_box_releases).encode()])
        with patch.object(updater.time, 'sleep') as sleep:
            selected = updater.latest_stable('SagerNet/sing-box', download)
        self.assertEqual(selected['tag_name'], 'v1.10.0')
        self.assertEqual(download.call_count, 2)
        self.assertEqual(download.call_args_list[0], download.call_args_list[1])
        sleep.assert_called_once_with(1)

    def test_persistent_truncated_json_identifies_page_and_does_not_write(self):
        download = Mock(side_effect=lambda url: b'[{"tag_name":"v2.' if 'caddyserver' in url else self.download(url))
        with patch.object(updater.time, 'sleep'), self.assertRaisesRegex(updater.UpdateError, r'invalid JSON.*caddyserver/caddy/releases\?.*page=1'):
            updater.update(self.manager, download, report=self.report)
        self.assertEqual(download.call_count, 4)
        self.assertEqual(self.manager.read_bytes(), SOURCE)
        self.assertFalse(self.report.exists())

    def test_parses_official_manifest_and_rejects_duplicate_or_malformed_lines(self):
        filenames = [item['name'] for item in self.caddy_assets]
        self.assertEqual(updater.parse_checksums(self.checksums, filenames), dict(zip(filenames, (NEW_AMD64, NEW_ARM64))))
        with self.assertRaisesRegex(updater.UpdateError, 'Malformed'):
            updater.parse_checksums(self.checksums + b'invalid asset.tar.gz\n', filenames)
        with self.assertRaisesRegex(updater.UpdateError, 'Duplicate'):
            updater.parse_checksums(self.checksums + self.checksums, filenames)

    def test_caddy_sha512_manifest_is_verified_before_deriving_sha256(self):
        archives = {item['browser_download_url']: item['name'].encode() for item in self.caddy_assets}
        self.checksums = ''.join(f'{hashlib.sha512(archives[item["browser_download_url"]]).hexdigest()}  {item["name"]}\n'
                                for item in self.caddy_assets).encode()
        self.manifest['digest'] = 'sha256:' + hashlib.sha256(self.checksums).hexdigest()
        for item in self.caddy_assets:
            item['digest'] = 'sha256:' + hashlib.sha256(archives[item['browser_download_url']]).hexdigest()

        def download(url):
            return archives[url] if url in archives else self.download(url)

        pin = updater.read_pins(SOURCE)['caddy']
        detected = updater.release_checksums('caddy', pin, self.caddy_releases[0], download)
        self.assertEqual(detected, dict(zip(updater.ARCHITECTURES, (item['digest'][7:] for item in self.caddy_assets))))
        archives[self.caddy_assets[1]['browser_download_url']] = b'invalid archive'
        with self.assertRaisesRegex(updater.UpdateError, 'SHA-512 mismatch.*arm64'):
            updater.update(self.manager, download, report=self.report)
        self.assertEqual(self.manager.read_bytes(), SOURCE)
        self.assertFalse(self.report.exists())

    def test_missing_caddy_arm64_checksum_does_not_write_either_pin(self):
        self.checksums = self.checksums.splitlines()[0]
        with self.assertRaisesRegex(updater.UpdateError, 'Missing official checksums.*arm64'):
            updater.update(self.manager, self.download, report=self.report)
        self.assertEqual(self.manager.read_bytes(), SOURCE)
        self.assertFalse(self.report.exists())

    def test_missing_or_renamed_sing_box_asset_is_rejected(self):
        self.sing_box_assets[1]['name'] = 'sing-box-1.10.0-linux-arm64.zip'
        with self.assertRaisesRegex(updater.UpdateError, 'invalid upstream asset.*arm64.tar.gz'):
            updater.update(self.manager, self.download)
        self.assertEqual(self.manager.read_bytes(), SOURCE)

    def test_rejects_missing_sing_box_digest_or_conflicting_caddy_checksum(self):
        self.sing_box_assets[1]['digest'] = None
        with self.assertRaisesRegex(updater.UpdateError, 'invalid official SHA-256.*arm64'):
            updater.update(self.manager, self.download)
        self.sing_box_assets[1]['digest'] = 'sha256:' + NEW_ARM64
        self.caddy_assets[1]['digest'] = 'sha256:' + OLD_ARM64
        with self.assertRaisesRegex(updater.UpdateError, 'disagree.*arm64'):
            updater.update(self.manager, self.download)
        self.assertEqual(self.manager.read_bytes(), SOURCE)

    def test_only_replaces_pin_literals_and_repeated_run_does_not_write(self):
        with contextlib.redirect_stdout(io.StringIO()):
            updater.update(self.manager, self.download, report=self.report)
        actual = self.manager.read_bytes()
        expected_lines = SOURCE.splitlines(keepends=True)
        expected_lines[2] = expected_lines[2].replace(b'1.9.0', b'1.10.0')
        expected_lines[6] = expected_lines[6].replace(b'2.10.0', b'2.11.0')
        for index, old, new in ((3, OLD_AMD64, NEW_AMD64), (4, OLD_ARM64, NEW_ARM64),
                                (7, OLD_AMD64, NEW_AMD64), (8, OLD_ARM64, NEW_ARM64)):
            expected_lines[index] = expected_lines[index].replace(old.encode(), new.encode())
        self.assertEqual(actual, b''.join(expected_lines))
        report = self.report.read_text(encoding='utf-8')
        for snippet in ('1.9.0', '1.10.0', '2.10.0', '2.11.0', OLD_AMD64, NEW_ARM64,
                        'amd64', 'arm64', '/releases/tag/v1.10.0', '`linux` and `firewall`'):
            self.assertIn(snippet, report)
        with patch.object(updater, 'atomic_replace') as replace, contextlib.redirect_stdout(io.StringIO()):
            updater.update(self.manager, self.download, report=self.report)
        replace.assert_not_called()
        self.assertEqual(self.manager.read_bytes(), actual)

    def test_dry_run_prints_the_plan_and_creates_no_files(self):
        output = io.StringIO()
        with patch.object(updater, 'ROOT', self.root), patch.object(updater, 'fetch', side_effect=lambda url, token: self.download(url)), contextlib.redirect_stdout(output):
            self.assertEqual(updater.main(['--dry-run', '--report', str(self.report)]), 0)
        self.assertIn('v1.10.0', output.getvalue())
        self.assertEqual(list(self.root.iterdir()), [self.manager])
        self.assertEqual(self.manager.read_bytes(), SOURCE)

    def test_never_downgrades_or_fetches_hashes_for_older_releases(self):
        self.sing_box_releases = [release('v1.8.9')]
        self.caddy_releases = [release('v2.9.9')]
        download = Mock(side_effect=self.download)
        with contextlib.redirect_stdout(io.StringIO()):
            updater.update(self.manager, download, report=self.report)
        self.assertEqual(download.call_count, 2)
        self.assertEqual(self.manager.read_bytes(), SOURCE)
        self.assertFalse(self.report.exists())

    def test_fetch_retries_and_sends_token_only_to_api(self):
        response = Mock()
        response.read.return_value = b'[]'
        context = contextlib.nullcontext(response)
        url = updater.API + '/repos/SagerNet/sing-box/releases'
        retryable = HTTPError(url, 503, 'Unavailable', {}, None)
        with patch.object(updater, 'urlopen', side_effect=[retryable, context, context]) as urlopen, patch.object(updater.time, 'sleep') as sleep:
            self.assertEqual(updater.fetch(url, 'test-token'), b'[]')
            self.assertEqual(urlopen.call_args.args[0].get_header('Authorization'), 'Bearer test-token')
            self.assertEqual(urlopen.call_args.kwargs['timeout'], 15)
            self.assertEqual(updater.fetch(self.manifest['browser_download_url'], 'test-token'), b'[]')
            self.assertIsNone(urlopen.call_args.args[0].get_header('Authorization'))
        sleep.assert_called_once_with(1)

    def test_fetch_retries_incomplete_http_body(self):
        response = Mock()
        response.read.side_effect = [IncompleteRead(b'[{', 5), b'[]']
        with patch.object(updater, 'urlopen', side_effect=lambda *args, **kwargs: contextlib.nullcontext(response)) as urlopen, patch.object(updater.time, 'sleep') as sleep:
            self.assertEqual(updater.fetch(updater.API + '/repos/SagerNet/sing-box/releases'), b'[]')
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(1)

    def test_cli_passes_github_token_from_environment(self):
        with patch.dict(os.environ, {'GITHUB_TOKEN': 'test-token'}), patch.object(updater, 'ROOT', self.root), patch.object(
                updater, 'fetch', side_effect=lambda url, token: self.download(url)) as fetch, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(updater.main(['--dry-run']), 0)
        self.assertTrue(all(call.kwargs['token'] == 'test-token' for call in fetch.call_args_list))


if __name__ == '__main__':
    unittest.main()
