import dataclasses
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener
import os


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import manager


def option_list(settings, **changes):
    return dataclasses.replace(settings, **changes).validate()


class ClashPolicyChecks(unittest.TestCase):
    def test_policy_groups_and_ai_isolation(self):
        nodes = [{'name': f'Test {protocol}', 'server': 'primary'} for protocol in manager.PROTOCOLS]
        names = [node['name'] for node in nodes]
        nodes.append({'name': 'Backup', 'server': 'secondary'})
        groups, rules = manager.clash_policy(nodes, 'primary')
        by_name = {group['name']: group for group in groups}
        self.assertEqual(len(by_name), 11)
        self.assertEqual(by_name[manager.SELECT]['proxies'][0], manager.AUTO)
        self.assertEqual(by_name[manager.AUTO]['type'], 'url-test')
        self.assertIn('Backup', by_name[manager.FAILOVER]['proxies'])
        self.assertEqual(by_name[manager.DOMESTIC_GROUP]['proxies'][0], 'DIRECT')
        self.assertEqual(by_name[manager.AI]['type'], 'fallback')
        self.assertEqual(by_name[manager.AI]['proxies'], names)
        self.assertEqual(len({by_name[n]['url'] for n in (manager.AUTO, manager.FAILOVER, manager.AI)}), 3)
        for group, interval in [(manager.AUTO, 180), (manager.FAILOVER, 120), (manager.AI, 180)]:
            self.assertEqual(by_name[group]['interval'], interval)
            self.assertEqual(by_name[group]['expected-status'], 200 if group == manager.AI else 204)
        destinations = set(by_name) | set(names) | {'Backup', 'DIRECT'}
        for group in groups:
            self.assertLessEqual(set(group['proxies']), destinations - {group['name']})
        groups, _ = manager.clash_policy(nodes, 'missing')
        ai = next(g for g in groups if g['name'] == manager.AI)
        self.assertEqual(ai, {'name': manager.AI, 'type': 'select', 'proxies': ['REJECT']})

    def test_domestic_app_rules_after_ads_before_cn_provider(self):
        for template in ('basic', 'enhanced'):
            _, rules = manager.clash_policy([{'name': 'A', 'server': 'primary'}], 'primary', template)
            ads = rules.index('RULE-SET,ads_domain,REJECT')
            cn = rules.index('RULE-SET,cn_domain,' + manager.DOMESTIC_GROUP)
            for domain in ('servicewechat.com', 'tenpay.com', 'qqmail.com', 'biliapi.com',
                           'biliapi.net', 'biliimg.com', 'bilivideo.net', 'b23.tv', 'acgvideo.com',
                           'taobao.net', 'taobaocdn.com', 'tbcache.com', 'alipayobjects.com',
                           'alipaydns.com', 'antgroup.com', 'antfin.com', '360buy.com',
                           '360buyimg.com', 'baitiao.com', 'toutiaocdn.com', 'toutiaoimg.com',
                           'toutiaostatic.com', 'toutiaoapi.com', 'xhscdn.net', 'xhsrcdn.com', 'xhslink.com'):
                with self.subTest(template=template, domain=domain):
                    rule = f'DOMAIN-SUFFIX,{domain},' + manager.DOMESTIC_GROUP
                    self.assertEqual(rules.count(rule), 1)
                    self.assertLess(ads, rules.index(rule))
                    self.assertLess(rules.index(rule), cn)

    def test_enhanced_rules_and_order(self):
        groups, rules = manager.clash_policy([{'name': 'A', 'server': 'primary'}], 'primary', 'enhanced')
        providers = manager.rule_providers('enhanced')
        self.assertEqual(len(providers), 15)
        self.assertEqual(len(manager.rule_providers('basic')), 3)
        self.assertEqual({r.split(',')[1] for r in rules if r.startswith('RULE-SET,')}, set(providers))
        self.assertEqual(len({g['name'] for g in groups}), 13)
        self.assertIn('RULE-SET,telegram_ip,📲 Telegram,no-resolve', rules)
        self.assertIn('DOMAIN,accounts.google.com,' + manager.AI, rules)
        self.assertLess(rules.index('DOMAIN,release-assets.githubusercontent.com,' + manager.DOWNLOAD),
                        rules.index('RULE-SET,github,' + manager.GITHUB))
        self.assertLess(rules.index('RULE-SET,apple_cn,' + manager.DOMESTIC_GROUP),
                        rules.index('RULE-SET,apple,' + manager.SELECT))
        dns = manager.clash_dns(True)
        self.assertEqual(len(dns['direct-nameserver']), 2)
        self.assertEqual(dns['nameserver-policy']['+.cn'], dns['direct-nameserver'])

    def test_ai_rules_precede_ads_and_domestic(self):
        _, rules = manager.clash_policy([{'name': 'Test', 'server': 'one'}], 'one')
        ads = rules.index('RULE-SET,ads_domain,REJECT')
        for domain in ('claude.ai', 'anthropic.com', 'chatgpt.com', 'gemini.google.com',
                       'meta.ai', 'muse.ai', 'cursor.com', 'claudeusercontent.com'):
            self.assertIn(f'DOMAIN-SUFFIX,{domain},{manager.AI}', rules[:ads])
        self.assertIn(f'DOMAIN,geminiweb-pa.clients.google.com,{manager.AI}', rules[:ads])
        self.assertIn('DOMAIN-SUFFIX,deepseek.com,DIRECT', rules[:ads])
        self.assertIn('DOMAIN-SUFFIX,googlevideo.com,📺 YouTube', rules)
        self.assertIn('IP-CIDR,149.154.160.0/20,📲 Telegram,no-resolve', rules)
        self.assertIn('DOMAIN-SUFFIX,weibo.com,🎯 国内站点', rules)
        self.assertEqual(rules[-3:], ['RULE-SET,cn_domain,🎯 国内站点',
                                     'RULE-SET,cn_ip,🎯 国内站点,no-resolve', 'MATCH,🐟 漏网之鱼'])
        self.assertTrue(manager.RULE_PROVIDERS['cn_domain']['url'].endswith('/geolocation-cn.mrs'))

    def test_dns_groups_and_bootstrap(self):
        dns = manager.clash_dns(True)
        self.assertIn('fake-ip-range6', dns)
        self.assertNotIn('fake-ip-range6', manager.clash_dns(False))
        self.assertEqual(dns['fallback'], [])
        self.assertTrue(all(x.endswith('#' + manager.FAILOVER) for x in dns['nameserver']))
        self.assertTrue(all(x.startswith('https://') and '#' not in x for x in dns['proxy-server-nameserver']))
        for name in ['+.anthropic.com', 'geminiweb-pa.clients.google.com', '+.meta.ai']:
            self.assertTrue(all(x.endswith('#' + manager.AI) for x in dns['nameserver-policy'][name]))


class SubscriptionChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        supplied = os.getenv('SB_VPS_TEST_TOOLS')
        if supplied:
            tools = Path(supplied)
            suffix = '.exe' if os.name == 'nt' else ''
            cls.tools = {name: tools / (name + suffix) for name in ('sing-box', 'caddy', 'mihomo')}
        else:
            raise unittest.SkipTest('SB_VPS_TEST_TOOLS points to the three official test binaries')
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name)
        cls.env = dict(os.environ, XDG_DATA_HOME=str(cls.base / 'caddy-data'), XDG_CONFIG_HOME=str(cls.base / 'caddy-config'))
        credentials = manager.make_credentials(cls.tools['sing-box'], cls.base)
        cls.settings = manager.Settings('测试 "VPS"', '127.0.0.1', '127.0.0.1', 'http', 18080,
                                        {p: data[1] for p, data in manager.PROTOCOLS.items()},
                                        'addons.mozilla.org', **credentials).validate()
        cls.http = build_opener(ProxyHandler({}))

    def cli(self, engine, *args):
        return subprocess.run([str(self.tools[engine]), *map(str, args)], encoding='utf-8', errors='replace',
                              text=True, capture_output=True, timeout=25, check=True, env=self.env).stdout

    def test_legacy_settings_gain_a_stable_tuic_identity(self):
        state = dataclasses.asdict(self.settings)
        state.pop('tuic_uuid')
        state.pop('tuic_password')
        del state['ports']['tuic']
        old = manager.Settings(**state).validate()
        options = manager.parser_for_commands().parse_args(['configure', '--protocols', 'reality,hysteria2,anytls,tuic'])
        updated = manager.options_to_settings(options, old)
        self.assertEqual(updated.ports['tuic'], 14446)
        self.assertEqual(manager.options_to_settings(options, updated), updated)
        self.assertEqual(manager.subscription_url(old), manager.subscription_url(updated))
        self.assertEqual(updated.hy2_password, old.hy2_password)
        self.assertEqual(updated.credential, old.credential)

    def test_existing_yaml_is_regenerated_at_the_same_address(self):
        directory = self.base / 'regenerate'
        directory.mkdir()
        manager.write_generation(self.settings, directory, None)
        url = manager.subscription_url(self.settings)
        self.assertFalse(manager.outdated_generation(self.settings, directory))
        manager.atomic_write(directory / 'public' / 'clash.yaml', 'rules: ["MATCH,节点选择"]\n')
        self.assertTrue(manager.outdated_generation(self.settings, directory))
        manager.write_generation(self.settings, directory, None)
        self.assertFalse(manager.outdated_generation(self.settings, directory))
        self.assertEqual(manager.subscription_url(self.settings), url)

    def test_engines_can_load_all_protocols(self):
        directory = self.base / 'engines'
        directory.mkdir()
        geosite = self.tools['mihomo'].with_name('GeoSite.dat')
        if geosite.is_file():
            shutil.copyfile(geosite, directory / geosite.name)
        rulesets = self.tools['mihomo'].parent / 'ruleset'
        if rulesets.is_dir():
            shutil.copytree(rulesets, directory / rulesets.name)
        manager.write_generation(self.settings, directory, None)
        self.cli('sing-box', 'check', '-c', directory / 'server.json')
        self.cli('mihomo', '-d', directory, '-t', '-f', directory / 'public' / 'clash.yaml')
        self.cli('caddy', 'validate', '--config', directory / 'Caddyfile', '--adapter', 'caddyfile')
        dual = option_list(self.settings, secondary_host='2001:db8::1', template='enhanced')
        dual_clash = directory / 'dual.yaml'
        dual_clash.write_text(manager.clash_config(dual), encoding='utf-8')
        self.cli('mihomo', '-d', directory, '-t', '-f', dual_clash)

    def test_ip_and_domain_https_have_the_right_issuers(self):
        for host in ('1.1.1.1', '2001:4860::1', 'sub.example.com'):
            with self.subTest(host=host):
                settings = option_list(self.settings, subscription_host=host, publication='https', subscription_port=443)
                path = self.base / 'Caddyfile.https'
                path.write_text(manager.caddy_config(settings, self.base), encoding='utf-8')
                config = json.loads(self.cli('caddy', 'adapt', '--config', path, '--adapter', 'caddyfile'))
                policies = config['apps']['tls']['automation']['policies']
                issuer = next(item for policy in policies for item in policy.get('issuers', []) if item['module'] == 'acme')
                self.assertEqual(issuer['ca'], manager.ACME)
                self.assertEqual(issuer.get('profile'), 'shortlived' if manager.is_ip(host) else None)
                self.assertTrue(issuer['challenges']['http']['disabled'])
                if ':' in host:
                    self.assertIn(f'https://[{host}]/', manager.subscription_url(settings))

    def test_http_serves_current_yaml_and_only_the_current_token(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        before = option_list(self.settings, subscription_port=port)
        after = option_list(before, name='改过节点名', ports={'reality': 25000, 'anytls': 25001})
        self.assertEqual(manager.subscription_url(before), manager.subscription_url(after))
        directory = self.base / 'live'
        directory.mkdir()
        manager.write_generation(before, directory, None)
        with self.start_caddy(directory):
            url = manager.subscription_url(before)
            with self.http.open(url, timeout=2) as reply:
                self.assertIn('application/yaml', reply.headers['Content-Type'])
                self.assertEqual(reply.read().decode(), manager.clash_config(before))
            manager.atomic_write(directory / 'public' / 'clash.yaml', manager.clash_config(after))
            with self.http.open(url, timeout=2) as reply:
                self.assertEqual(reply.read().decode(), manager.clash_config(after))
            legacy = manager.subscription_origin(before) + manager.legacy_subscription_path(before)
            with self.http.open(legacy, timeout=2) as reply:
                self.assertEqual(reply.read().decode(), manager.clash_config(after))
            self.assert_missing(url.replace(before.token, '0' * 64))
            self.assert_missing(url.replace('flag=meta', 'flag=invalid'))
            self.assert_missing(url.split('?', 1)[0])
            self.assert_missing(f'http://127.0.0.1:{port}/clash.yaml')
        rotated = option_list(after, token='1' * 64)
        manager.write_generation(rotated, directory, None)
        with self.start_caddy(directory):
            self.assert_missing(url)
            self.assert_missing(legacy)
            with self.http.open(manager.subscription_url(rotated), timeout=2) as reply:
                self.assertEqual(reply.read().decode(), manager.clash_config(after))

    def assert_missing(self, url):
        with self.assertRaises(HTTPError) as error:
            self.http.open(url, timeout=2)
        error.exception.close()
        self.assertEqual(error.exception.code, 404)

    @manager.contextmanager
    def start_caddy(self, directory):
        process = subprocess.Popen([str(self.tools['caddy']), 'run', '--config', str(directory / 'Caddyfile'),
                                    '--adapter', 'caddyfile'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env=self.env)
        try:
            settings = manager.Settings(**json.loads((directory / 'state.json').read_text(encoding='utf-8')))
            for _ in range(50):
                if process.poll() is not None:
                    self.fail('Caddy exited')
                try:
                    with socket.create_connection(('127.0.0.1', settings.subscription_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                self.fail('Caddy did not start')
            yield
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
