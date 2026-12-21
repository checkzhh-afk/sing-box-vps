"""Install and manage a sing-box VPS and its Mihomo subscription."""

import argparse
from contextlib import contextmanager
import dataclasses
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from firewall import FirewallError, sync_host_firewall


ROOT = Path('/var/lib/sing-box-vps')
BIN = Path('/usr/local/lib/sing-box-vps')
COMMAND = Path('/usr/local/sbin/sing-box-vps')
SHORT_COMMAND = Path('/usr/local/sbin/sbv')
UNIT_DIR = Path('/etc/systemd/system')
CURRENT = ROOT / 'current'
PREVIOUS = ROOT / 'previous'
USER = 'sing-box-vps'
SERVICES = ['sing-box-vps.service', 'sing-box-vps-subscription.service']
FIREWALL_SERVICE = 'sing-box-vps-firewall.service'
PROTOCOLS = {'reality': ('REALITY', 14443, 'tcp'),
             'hysteria2': ('Hysteria2', 14444, 'udp'),
             'anytls': ('AnyTLS', 14445, 'tcp'),
             'tuic': ('TUIC v5', 14446, 'udp')}
META_SUBSCRIBE = '/api/v1/client/subscribe'
ACME = 'https://acme-v02.api.letsencrypt.org/directory'
VERSIONS = {
    'sing-box': ('SagerNet/sing-box', '1.14.7', 'sing-box-{version}-linux-{arch}.tar.gz', {
        'amd64': 'f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a',
        'arm64': '281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a',
    }),
    'caddy': ('caddyserver/caddy', '2.11.9', 'caddy_{version}_linux_{arch}.tar.gz', {
        'amd64': '5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb',
        'arm64': '5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165',
    }),
}


class DeployError(Exception):
    pass


def run(*args, capture=False, allow_failure=False, timeout=60, env=None, quiet=False):
    result = subprocess.run([str(arg) for arg in args], text=True, encoding='utf-8',
                            errors='replace', capture_output=capture, check=False,
                            timeout=timeout, env=env,
                            stdout=subprocess.DEVNULL if quiet else None,
                            stderr=subprocess.DEVNULL if quiet else None)
    if result.returncode and not allow_failure:
        # Some diagnostics include configuration values, so keep failures to the command name.
        raise DeployError(f'{Path(args[0]).name} 执行失败，退出码 {result.returncode}。')
    return result


def atomic_write(path, data, mode=0o600, gid=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            os.chmod(temporary, mode)
            if gid is not None:
                os.chown(temporary, 0, gid)
            file.write(data.encode('utf-8') if isinstance(data, str) else data)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def point(link, target):
    if target is None:
        link.unlink(missing_ok=True)
        return
    temporary = link.with_name(f'.{link.name}-{secrets.token_hex(6)}')
    try:
        temporary.symlink_to(target, target_is_directory=True)
        temporary.replace(link)
    finally:
        temporary.unlink(missing_ok=True)


def check_host(value):
    if not isinstance(value, str):
        raise DeployError('请输入 IP 或域名。')
    try:
        address = ipaddress.ip_address(value)
        if '%' in value or address.is_unspecified or address.is_multicast:
            raise DeployError('请输入可用于连接的公网 IP 或域名。')
        return address.compressed
    except ValueError:
        name = value.rstrip('.').lower()
        labels = name.split('.')
        label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
        if len(name) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(
                re.fullmatch(label, part) for part in labels):
            raise DeployError('请输入有效的 IP 或 ASCII 域名。') from None
        return name


def host_literal(host):
    return f'[{host}]' if ':' in host else host


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_ipv6(host):
    try:
        return bool(host) and ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def discover_addresses():
    found = {}
    for family, url in ((4, 'https://api.ipify.org'), (6, 'https://api64.ipify.org')):
        reply = run('curl', f'-{family}', '--noproxy', '*', '-fsS', '--max-time', '6',
                    url, capture=True, allow_failure=True)
        if reply.returncode:
            continue
        try:
            address = ipaddress.ip_address(reply.stdout.strip())
        except ValueError:
            continue
        if address.version == family and address.is_global and not address.is_multicast:
            found[family] = address.compressed
    return found


def discover_address():
    found = discover_addresses()
    if not found:
        raise DeployError('未能识别公网 IP，请用 --host 指定节点地址。')
    return next(iter(found.values()))


def choose_endpoints(options, interactive):
    if options.host or options.secondary_host is not None:
        if options.dual_stack:
            raise DeployError('--dual-stack 自动检测两个地址，不能同时指定手动入口。')
        return
    if not interactive and not options.dual_stack:
        return
    found = discover_addresses()
    if options.dual_stack:
        if len(found) != 2:
            raise DeployError('没有同时检测到公网 IPv4 和 IPv6。可显式指定两个入口或选择单入口。')
        options.host, options.secondary_host = found[4], found[6]
        return
    for family, address in found.items():
        print(f'检测到 IPv{family} 出口 {address}，请确认它也能作为公网入口。')
    choices = {str(n): (addr, None) for n, addr in found.items()}
    if len(found) == 2:
        choices['46'] = (found[4], found[6])
    if choices:
        while True:
            value = ask('入口选择（' + ' / '.join(choices) + '，46 为双栈，m 手动输入）', next(iter(choices)))
            if value in choices:
                options.host, options.secondary_host = choices[value]
                return
            if value.lower() == 'm':
                break
    options.host = check_host(input('主入口 IP 或域名 ').strip())
    options.secondary_host = input('第二入口 IP 或域名，回车跳过 ').strip() or None


@dataclasses.dataclass
class Settings:
    name: str
    host: str
    subscription_host: str
    publication: str
    subscription_port: int
    ports: dict
    reality_server: str
    token: str
    credential: str
    hy2_password: str
    anytls_password: str
    reality_private: str
    reality_public: str
    reality_short_id: str
    certificate: str
    certificate_key: str
    tuic_uuid: str = ''
    tuic_password: str = ''
    secondary_host: str = ''
    template: str = 'basic'  # Existing deployments without an explicit choice.

    def validate(self):
        if not isinstance(self.name, str) or not self.name.strip() or len(self.name) > 60 or any(
                ord(char) < 32 or ord(char) == 127 for char in self.name):
            raise DeployError('节点名称须为 1 至 60 个可显示字符。')
        if self.template not in ('basic', 'enhanced'):
            raise DeployError('订阅模板须为 basic 或 enhanced。')
        self.host = check_host(self.host)
        if not isinstance(self.secondary_host, str):
            raise DeployError('第二节点地址格式无效。')
        if self.secondary_host:
            self.secondary_host = check_host(self.secondary_host)
            if self.secondary_host == self.host:
                raise DeployError('第二节点地址不能与主节点地址相同。')
        self.subscription_host = check_host(self.subscription_host)
        self.reality_server = check_host(self.reality_server)
        if self.publication not in ('http', 'https'):
            raise DeployError('订阅服务类型无效。')
        if not isinstance(self.ports, dict) or not self.ports or self.ports.keys() - PROTOCOLS.keys():
            raise DeployError('请选择 reality、hysteria2、anytls 或 tuic 中至少一个协议。')
        all_ports = [self.subscription_port, *self.ports.values()]
        if any(type(port) is not int or not 1 <= port <= 65535 for port in all_ports):
            raise DeployError('端口须在 1 至 65535 之间。')
        listeners = [(self.subscription_port, 'tcp')]
        listeners.extend((port, PROTOCOLS[protocol][2]) for protocol, port in self.ports.items())
        if len(set(listeners)) != len(listeners):
            raise DeployError('同一传输协议的监听端口不能重复。')
        if self.publication == 'https':
            if self.subscription_port != 443:
                raise DeployError('自动 HTTPS 使用 TCP 443 验证证书。')
            try:
                address = ipaddress.ip_address(self.subscription_host)
            except ValueError:
                address = None
            if address is not None and not address.is_global:
                raise DeployError('IP 证书需要公网 IP，请指定订阅域名或使用 --http。')
        patterns = {'token': '[0-9a-f]{64}', 'credential': '[0-9a-f-]{36}',
                    'hy2_password': '[A-Za-z0-9_-]{43}', 'anytls_password': '[A-Za-z0-9_-]{43}',
                    'reality_private': '[A-Za-z0-9_-]{43}', 'reality_public': '[A-Za-z0-9_-]{43}',
                    'reality_short_id': '[0-9a-f]{16}'}
        for field, pattern in patterns.items():
            value = getattr(self, field)
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise DeployError(f'配置里的 {field} 格式无效。')
        if 'tuic' in self.ports or self.tuic_uuid or self.tuic_password:
            try:
                valid_tuic_uuid = str(uuid.UUID(self.tuic_uuid)) == self.tuic_uuid
            except (ValueError, TypeError, AttributeError):
                valid_tuic_uuid = False
            if not valid_tuic_uuid or not isinstance(self.tuic_password, str) or not re.fullmatch(
                    r'[A-Za-z0-9_-]{43}', self.tuic_password):
                raise DeployError('配置里的 TUIC UUID 或密码格式无效。')
        if not all(isinstance(pem, str) for pem in (self.certificate, self.certificate_key)):
            raise DeployError('节点证书格式无效。')
        try:
            ssl.PEM_cert_to_DER_cert(self.certificate)
        except ValueError as error:
            raise DeployError('节点证书格式无效。') from error
        return self


def make_credentials(binary, directory):
    output = run(binary, 'generate', 'reality-keypair', capture=True).stdout
    keys = dict((key.lower().replace(' ', ''), value.strip()) for key, value in
                (line.split(':', 1) for line in output.splitlines() if ':' in line))
    if not {'privatekey', 'publickey'} <= keys.keys():
        raise DeployError('无法读取 sing-box 生成的 REALITY 密钥。')
    certificate, key = directory / 'cert.pem', directory / 'key.pem'
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-sha256', '-days', '1825', '-nodes', '-subj', '/CN=node.internal',
        '-addext', 'subjectAltName=DNS:node.internal', '-out', certificate, '-keyout', key,
        capture=True)
    return {'token': secrets.token_hex(32), 'credential': str(uuid.uuid4()),
            'hy2_password': secrets.token_urlsafe(32), 'anytls_password': secrets.token_urlsafe(32),
            'reality_private': keys['privatekey'], 'reality_public': keys['publickey'],
            'reality_short_id': secrets.token_hex(8), 'certificate': certificate.read_text(),
            'certificate_key': key.read_text(), **new_tuic_credentials()}


def new_tuic_credentials():
    return {'tuic_uuid': str(uuid.uuid4()), 'tuic_password': secrets.token_urlsafe(32)}


def default_node_name():
    """Return a short, readable node prefix derived from the server hostname."""
    hostname = socket.gethostname().split('.', 1)[0]
    name = re.sub(r'[^A-Za-z0-9_-]+', '-', hostname).strip('-_')[:12]
    return name or 'VPS'


def legacy_subscription_path(settings):
    return f'/s/{settings.token}/clash.yaml'


def subscription_origin(settings):
    default_port = 443 if settings.publication == 'https' else 80
    port = f':{settings.subscription_port}' if settings.subscription_port != default_port else ''
    return f'{settings.publication}://{host_literal(settings.subscription_host)}{port}'


def subscription_url(settings):
    return f'{subscription_origin(settings)}{META_SUBSCRIBE}?token={settings.token}&flag=meta'


def enabled_protocols(settings):
    return [protocol for protocol in PROTOCOLS if protocol in settings.ports]


def listener_address():
    # Python can be built with IPv6 even when the running kernel disables it.
    if socket.has_ipv6:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                probe.bind(('::', 0))
            return socket.AF_INET6, '::'
        except OSError as error:
            if error.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
                                   errno.ENOPROTOOPT, errno.EADDRNOTAVAIL):
                raise DeployError(f'IPv6 监听检测失败：{error}') from error
    return socket.AF_INET, '0.0.0.0'


def sing_box_config(settings, config_dir):
    _, address = listener_address()
    inbounds = []
    for protocol in enabled_protocols(settings):
        base = {'tag': protocol, 'listen': address, 'listen_port': settings.ports[protocol]}
        tls = {'enabled': True, 'server_name': 'node.internal',
               'certificate_path': (config_dir / 'cert.pem').as_posix(),
               'key_path': (config_dir / 'key.pem').as_posix()}
        if protocol == 'reality':
            base.update(type='vless', users=[{'uuid': settings.credential, 'flow': 'xtls-rprx-vision'}],
                        tls={'enabled': True, 'server_name': settings.reality_server,
                             'reality': {'enabled': True, 'private_key': settings.reality_private,
                                         'short_id': [settings.reality_short_id],
                                         'handshake': {'server': settings.reality_server, 'server_port': 443}}})
        elif protocol == 'hysteria2':
            base.update(type=protocol, users=[{'password': settings.hy2_password}], tls=tls)
        elif protocol == 'anytls':
            base.update(type=protocol, users=[{'password': settings.anytls_password}], tls=tls)
        elif protocol == 'tuic':
            tls['alpn'] = ['h3']
            base.update(type=protocol, users=[{'uuid': settings.tuic_uuid, 'password': settings.tuic_password}],
                        congestion_control='bbr', tls=tls)
        inbounds.append(base)
    return {'log': {'level': 'warn', 'timestamp': True}, 'inbounds': inbounds,
            'outbounds': [{'type': 'direct', 'tag': 'direct'}], 'route': {'final': 'direct'}}


# Domain suffixes are bundled with the profile so the proxy groups work on first import.
SUBSCRIPTION_VERSION = '0.8.1'
SHORT_PROTOCOL = {'reality': 'REAL', 'hysteria2': 'HY2', 'anytls': 'AT', 'tuic': 'TUIC'}
SELECT, AUTO, FAILOVER = '🚀 节点选择', '⚡ 自动测速', '🔄 故障转移'
AI, DOMESTIC_GROUP, OTHER = '🤖 AI 服务', '🎯 国内站点', '🐟 漏网之鱼'
# Keep service-specific hosts narrow on shared CDN and cloud platforms.
AI_DOMAINS = (
    'ant.dev', 'anthropic.com', 'anthropic.team', 'antspace.dev', 'chatbotclaude.com', 'clau.de',
    'claude.ai', 'claude.app', 'claude.com', 'claude.dev', 'claude.new', 'claude.site',
    'claudeacademy.com', 'claudemcpclient.com', 'claudemcpcontent.com', 'claudepages.dev',
    'claudestudio.com', 'claudeusercontent.com', 'chat.com', 'chatgpt.com', 'chatgpt.site', 'crixet.com',
    'oaistatic.com', 'oaistatsig.com', 'oaiusercontent.com', 'openai.com', 'openai.org',
    'openaimerge.com', 'searchgpt.com', 'sora.com', 'openai.com.cdn.cloudflare.net',
    'chatgpt.livekit.cloud', 'deepmind.com', 'deepmind.google', 'geller-pa.googleapis.com',
    'generativelanguage.googleapis.com', 'proactivebackend-pa.googleapis.com',
    'robinfrontend-pa.googleapis.com', 'ai.google.dev', 'generativeai.google', 'makersuite.google.com',
    'ai.studio', 'aistudio.google.com', 'bard.google.com', 'gemini.google', 'gemini.google.com',
    'gemini.gstatic.com', 'labstailwind.pa.googleapis.com', 'notebook.google', 'notebook.google.com',
    'notebooklm.google', 'notebooklm.google.com', 'jules.google', 'jules.google.com', 'labs.google',
    'labs.google.com', 'flow.google', 'flow.google.com', 'aisandbox-pa.googleapis.com',
    'aicode.googleapis.com', 'aida.googleapis.com', 'opal.google', 'opal.google.com',
    'antigravity.google', 'antigravity.google.com', 'antigravity-unleash.goog', 'stitch.withgoogle.com',
    'gemma.ai', 'githubcopilot.com', 'cursor-cdn.com', 'cursor.com', 'cursor.sh', 'cursorapi.com',
    'cursorvm.com', 'codeium.com', 'codeiumdata.com', 'windsurf.build', 'windsurf.com', 'perplexity.ai',
    'perplexity.com', 'pplx.ai', 'grok.com', 'grok.x.com', 'grokbot.com', 'grokipedia.com', 'x.ai',
    'copilot.microsoft.com', 'copilot.cloud.microsoft', 'api.githubcopilot.com', 'mistral.ai',
    'cohere.com', 'poe.com', 'replicate.com', 'z.ai', 'meta.ai', 'ai.meta.com', 'meta.com', 'llama.com',
    'muse.ai', 'metaaiusercontent.com', 'metaaivm.com', 'vibes.ai', 'cohere.ai', 'poecdn.net', 'ai.com',
    'openrouter.ai', 'midjourney.com', 'midjourney.net', 'huggingface.co', 'hf.co', 'hf.space',
    'groq.com', 'cerebras.ai', 'replicate.delivery', 'manus.im', 'manuscdn.com', 'kiro.dev', 'cline.bot',
    'devin.ai', 'opencode.ai', 'coderabbit.ai', 'jetbrains.ai', 'grazie.ai', 'deepwiki.com',
    'deepwiki.org', 'duck.ai', 'arena.ai', 'lmstudio.ai', 'ollama.com', 'novelai.net', 'jasper.ai',
    'runwayml.com', 'suno.com', 'suno.ai', 'elevenlabs.io', 'stability.ai', 'character.ai', 'you.com',
    'copilot.com', 'copilot-stg.com', 'copilot.microsoft365.com', 'gateway.ai.cloudflare.com',
    'hcaptcha.com',
)
AI_HOSTS = (
    'accounts.google.com', 'accounts.gstatic.com', 'oauth2.googleapis.com',
    'servd-anthropic-website.b-cdn.net', 'openaiapi-site.azureedge.net',
    'openaiassets.blob.core.windows.net', 'openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net',
    'openaicom.imgix.net', 'openaicomproductionae4b.blob.core.windows.net',
    'production-openaicom-storage.azureedge.net', 'alkalicore-pa.clients.google.com',
    'alkalicore-pa.clients6.google.com', 'alkalimakersuite-pa.clients.google.com',
    'alkalimakersuite-pa.clients6.google.com', 'webchannel-alkalimakersuite-pa.clients.google.com',
    'webchannel-alkalimakersuite-pa.clients6.google.com', 'geminiweb-pa.clients.google.com',
    'geminiweb-pa.clients6.google.com', 'appsgenaiserver-pa.clients.google.com',
    'appsgenaiserver-pa.clients6.google.com', 'appsgenaiserver-pa.googleapis.com',
    'cloudaicompanion.googleapis.com', 'cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
    'notebooklm-pa.googleapis.com', 'notebooklm.googleapis.com', 'aicode.clients.google.com',
    'aicode.clients6.google.com', 'antigravity-pa.googleapis.com', 'antigravity.googleapis.com',
    'antigravity.static.usercontent.goog', 'copilot-proxy.githubusercontent.com',
    'copilot-workspace.githubnext.com', 'production-copilot-host-westus.webpubsub.azure.com',
    'copilotprodattachments.blob.core.windows.net', 'ppl-ai-file-upload.s3.amazonaws.com',
    'pplx-res.cloudinary.com', 'challenges.cloudflare.com', 'grazie.aws.intellij.net',
    'coderabbit.gallery.vsassets.io', 'o1158394.ingest.us.sentry.io',
)
DOMESTIC_AI = (
    'deepseek.com', 'deepseek.ai', 'kimi.com', 'kimi.ai', 'moonshot.cn', 'moonshot.ai', 'qwen.ai',
    'qwen.com', 'qwenlm.ai', 'chatglm.cn', 'bigmodel.cn', 'yuanbao.tencent.com', 'hunyuan.tencent.com',
    'tongyi.com', 'qianwen.com', 'dashscope.aliyuncs.com', 'wenxin.baidu.com', 'yiyan.baidu.com',
    'doubao.com',
)
SERVICE_DOMAINS = {
    '📺 YouTube': ('youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com',
                'youtube-nocookie.com', 'youtubei.googleapis.com'),
    '🎬 Netflix': ('netflix.com', 'nflximg.com', 'nflximg.net', 'nflxvideo.net', 'nflxso.net', 'nflxext.com'),
    '🏰 Disney+': ('disneyplus.com', 'disney-plus.net', 'disneystreaming.com', 'bamgrid.com', 'dssott.com'),
    '🎵 Spotify': ('spotify.com', 'spoti.fi', 'scdn.co', 'spotifycdn.com'),
    '📲 Telegram': ('telegram.org', 't.me', 'telegra.ph', 'telegram.me', 'telegram.dog', 'telesco.pe'),
    DOMESTIC_GROUP: ('cn', 'baidu.com', 'bdstatic.com', 'qq.com', 'tencent.com', 'gtimg.com', 'qcloud.com',
                'weixin.com', 'wechat.com', 'servicewechat.com', 'tenpay.com', 'qqmail.com',
                'bilibili.com', 'bilivideo.com', 'hdslb.com', 'biliapi.com', 'biliapi.net', 'biliimg.com',
                'bilivideo.net', 'b23.tv', 'acgvideo.com', 'taobao.com', 'tmall.com', 'alicdn.com',
                'taobao.net', 'taobaocdn.com', 'tbcache.com', 'alipay.com', 'alipayobjects.com',
                'alipaydns.com', 'antgroup.com', 'antfin.com', 'jd.com', 'jdcdn.com', '360buy.com',
                '360buyimg.com', 'baitiao.com', 'pinduoduo.com',
                'yangkeduo.com', '163.com', '126.net', 'netease.com', 'youku.com', 'iqiyi.com',
                'mgtv.com', 'douyin.com', 'douyinvod.com', 'kuaishou.com', 'toutiao.com', 'bytedance.com',
                'toutiaocdn.com', 'toutiaoimg.com', 'toutiaostatic.com', 'toutiaoapi.com',
                'byteimg.com', 'volcengine.com', 'weibo.com', 'weibocdn.com', 'xiaohongshu.com',
                'xhscdn.com', 'xhscdn.net', 'xhsrcdn.com', 'xhslink.com',
                'douban.com', 'zhihu.com', 'zhimg.com', 'aliyun.com', 'alibabacloud.com',
                'meituan.com', 'dianping.com', 'ele.me', 'ctrip.com', 'qunar.com', '12306.com',
                'amap.com', 'autonavi.com', 'sf-express.com', 'xiaomi.com', 'mi.com', 'miui.com',
                'huawei.com', 'hicloud.com', 'oppo.com', 'vivo.com', 'mihoyo.com', 'hoyoverse.com',
                'cctv.com', 'csdn.net', 'gitee.com', 'unionpay.com', 'cmbchina.com', 'pingan.com',
                'steamserver.net', 'wmsjsteam.com'),
}
# Telegram's published network ranges. https://core.telegram.org/resources/cidr.txt
TELEGRAM_NETWORKS = (
    '91.108.56.0/22', '91.108.4.0/22', '91.108.8.0/22', '91.108.16.0/22',
    '91.108.12.0/22', '149.154.160.0/20', '91.105.192.0/23', '91.108.20.0/22',
    '185.76.151.0/24', '2001:b28:f23d::/48', '2001:b28:f23f::/48', '2001:67c:4e8::/48',
    '2001:b28:f23c::/48', '2a0a:f280::/32',
)
LOCAL_NETWORKS = (
    '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
    '::1/128', 'fe80::/10',
)
PROBE_URL = 'https://www.gstatic.com/generate_204'
RULES_DATA_URL = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo'
RULE_PROVIDERS = {
    name: {'type': 'http', 'behavior': behavior, 'format': 'mrs',
           'url': f'{RULES_DATA_URL}/{source}.mrs', 'path': f'./ruleset/sbv-{name}.mrs', 'interval': 86400}
    for name, behavior, source in (
        ('ads_domain', 'domain', 'geosite/category-ads-all'),
        ('cn_domain', 'domain', 'geosite/geolocation-cn'),
        ('cn_ip', 'ipcidr', 'geoip/cn'),
    )
}


GITHUB = '💻 GitHub'
DOWNLOAD = '📥 大文件下载'
APP_RULES = {
    'youtube': '📺 YouTube', 'netflix': '🎬 Netflix', 'disney': '🏰 Disney+',
    'spotify': '🎵 Spotify', 'telegram': '📲 Telegram', 'github': GITHUB,
}
EXTRA_SOURCES = {
    **{key: f'geosite/{key}' for key in APP_RULES},
    'telegram_ip': 'geoip/telegram', 'ai': 'geosite/category-ai-!cn',
    'apple_cn': 'geosite/apple@cn', 'microsoft_cn': 'geosite/microsoft@cn',
    'apple': 'geosite/apple', 'microsoft': 'geosite/microsoft',
}


def rule_providers(template):
    providers = RULE_PROVIDERS.copy()
    if template == 'enhanced':
        for name, source in EXTRA_SOURCES.items():
            providers[name] = {
                'type': 'http', 'format': 'mrs', 'interval': 86400,
                'behavior': 'ipcidr' if source.startswith('geoip/') else 'domain',
                'url': f'{RULES_DATA_URL}/{source}.mrs', 'path': f'./ruleset/sbv-{name}.mrs',
            }
    return providers


def ip_rules(networks, target):
    return [f'{"IP-CIDR6" if ":" in network else "IP-CIDR"},{network},{target},no-resolve'
            for network in networks]


def clash_policy(proxies, primary, template='basic'):
    names = [node['name'] for node in proxies]
    # A secondary address may point at a different exit, even on dual-stack deployments.
    trusted = [node['name'] for node in proxies if node['server'] == primary]
    groups = [
        {'name': SELECT, 'type': 'select', 'proxies': [AUTO, FAILOVER, *names, 'DIRECT']},
        {'name': AUTO, 'type': 'url-test', 'proxies': names, 'interval': 180, 'tolerance': 80,
         'url': PROBE_URL, 'expected-status': 204, 'timeout': 5000, 'lazy': False},
        {'name': FAILOVER, 'type': 'fallback', 'proxies': names, 'interval': 120,
         'url': 'https://cp.cloudflare.com/generate_204', 'expected-status': 204, 'timeout': 5000, 'lazy': True},
        {'name': AI, 'type': 'fallback', 'proxies': trusted, 'interval': 180,
         'url': 'https://chatgpt.com/robots.txt', 'expected-status': 200, 'timeout': 5000, 'lazy': False}
        if trusted else {'name': AI, 'type': 'select', 'proxies': ['REJECT']},
    ]
    standard_choices = [SELECT, AUTO, FAILOVER, *names, 'DIRECT']
    rules = ['DOMAIN,localhost,DIRECT', 'DOMAIN-SUFFIX,lan,DIRECT', 'DOMAIN-SUFFIX,local,DIRECT',
             'DOMAIN-SUFFIX,home.arpa,DIRECT', *ip_rules(LOCAL_NETWORKS, 'DIRECT'),
             'AND,((IP-CIDR6,fc00::/7,no-resolve),(NOT,((IP-CIDR6,fd00:198:18::/64,no-resolve)))),DIRECT']
    rules.extend(f'DOMAIN-SUFFIX,{domain},{AI}' for domain in AI_DOMAINS)
    rules.extend(f'DOMAIN,{host},{AI}' for host in AI_HOSTS)
    rules.append(rf'DOMAIN-REGEX,^chatgpt-async-webps-prod-[a-z0-9-]+-[0-9]+\.webpubsub\.azure\.com$,{AI}')
    rules.extend(f'DOMAIN-SUFFIX,{domain},DIRECT' for domain in DOMESTIC_AI)
    rules.extend(['DOMAIN,sdk.e.qq.com,REJECT-DROP', 'DOMAIN-SUFFIX,apmplus.volces.com,REJECT-DROP',
                  f'DOMAIN-SUFFIX,volces.com,{DOMESTIC_GROUP}', 'RULE-SET,ads_domain,REJECT'])
    if template == 'enhanced':
        groups.extend({'name': name, 'type': 'select', 'proxies': standard_choices}
                      for name in (GITHUB, DOWNLOAD))
        rules.append(f'RULE-SET,ai,{AI}')
        rules.extend(f'DOMAIN,{host},{DOWNLOAD}' for host in (
            'release-assets.githubusercontent.com', 'objects.githubusercontent.com',
            'github-releases.githubusercontent.com', 'downloads.sourceforge.net'))
        rules.extend([f'DOMAIN-SUFFIX,github.com,{GITHUB}', f'DOMAIN-SUFFIX,githubusercontent.com,{GITHUB}'])
        rules.extend(f'RULE-SET,{name},{target}' for name, target in APP_RULES.items())
        rules.extend(['RULE-SET,telegram_ip,📲 Telegram,no-resolve',
                      f'RULE-SET,apple_cn,{DOMESTIC_GROUP}', f'RULE-SET,microsoft_cn,{DOMESTIC_GROUP}'])
    for category, domains in SERVICE_DOMAINS.items():
        if category == DOMESTIC_GROUP:
            continue
        groups.append({'name': category, 'type': 'select', 'proxies': standard_choices})
        rules.extend(f'DOMAIN-SUFFIX,{domain},{category}' for domain in domains)
        if category == '📲 Telegram':
            rules.extend(ip_rules(TELEGRAM_NETWORKS, category))
    groups.append({'name': DOMESTIC_GROUP, 'type': 'select', 'proxies': ['DIRECT', *standard_choices[:-1]]})
    groups.append({'name': OTHER, 'type': 'select', 'proxies': standard_choices})
    rules.extend(f'DOMAIN-SUFFIX,{domain},{DOMESTIC_GROUP}' for domain in SERVICE_DOMAINS[DOMESTIC_GROUP])
    rules.append(f'RULE-SET,cn_domain,{DOMESTIC_GROUP}')
    if template == 'enhanced':
        rules.extend([f'RULE-SET,apple,{SELECT}', f'RULE-SET,microsoft,{SELECT}'])
    rules.extend([f'RULE-SET,cn_ip,{DOMESTIC_GROUP},no-resolve', f'MATCH,{OTHER}'])
    return groups, rules


def proxy_endpoints(settings):
    if not settings.secondary_host:
        return [(settings.host, '')]
    hosts = (settings.host, settings.secondary_host)
    if all(map(is_ip, hosts)) and is_ipv6(hosts[0]) != is_ipv6(hosts[1]):
        return [(host, '-6' if is_ipv6(host) else '-4') for host in hosts]
    return [(hosts[0], '-1'), (hosts[1], '-2')]


def clash_dns(ipv6):
    def doh(group):
        return [f'https://{ip}/dns-query#{group}' for ip in ('1.1.1.1', '1.0.0.1')]

    # A hostname endpoint needs independent bootstrap DNS before any proxy is usable.
    direct = ['https://223.5.5.5/dns-query', 'https://223.6.6.6/dns-query']
    policy = {f'+.{domain}': doh(AI) for domain in AI_DOMAINS}
    policy.update({host: doh(AI) for host in AI_HOSTS})
    policy['+.webpubsub.azure.com'] = doh(AI)
    policy.update({f'+.{domain}': direct for domain in ('cn', *DOMESTIC_AI)})
    dns = {'enable': True, 'enhanced-mode': 'fake-ip', 'respect-rules': False, 'ipv6': ipv6,
           'default-nameserver': direct, 'proxy-server-nameserver': direct,
           'nameserver': doh(FAILOVER), 'nameserver-policy': policy,
           'direct-nameserver': direct, 'direct-nameserver-follow-policy': False, 'fallback': [],
           'fake-ip-filter': ['*.lan', '*.local', '*.arpa', 'time.*.com', 'ntp.*.com',
                              '+.market.xiaomi.com', 'localhost.ptlogin2.qq.com', '*.msftncsi.com',
                              'www.msftconnecttest.com']}
    if ipv6:
        dns['fake-ip-range6'] = 'fd00:198:18::1/64'
    return dns


def clash_config(settings):
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(settings.certificate)).hexdigest()
    proxies = []
    for endpoint, suffix in proxy_endpoints(settings):
        for protocol in enabled_protocols(settings):
            proxy = {'name': f'{settings.name}{suffix}-{SHORT_PROTOCOL[protocol]}', 'server': endpoint,
                     'port': settings.ports[protocol], 'udp': True}
            if is_ipv6(endpoint):
                proxy['ip-version'] = 'ipv6'
            if protocol == 'reality':
                proxy.update(type='vless', uuid=settings.credential, flow='xtls-rprx-vision',
                             network='tcp', tls=True, servername=settings.reality_server,
                             **{'client-fingerprint': 'chrome', 'reality-opts': {
                                 'public-key': settings.reality_public, 'short-id': settings.reality_short_id}})
            elif protocol == 'tuic':
                proxy.update(type=protocol, uuid=settings.tuic_uuid, password=settings.tuic_password,
                             sni='node.internal', fingerprint=fingerprint, alpn=['h3'],
                             **{'congestion-controller': 'bbr', 'udp-relay-mode': 'native'})
            else:
                password = settings.hy2_password if protocol == 'hysteria2' else settings.anytls_password
                proxy.update(type=protocol, password=password, sni='node.internal', fingerprint=fingerprint)
            proxies.append(proxy)
    groups, rules = clash_policy(proxies, settings.host, settings.template)
    ipv6 = is_ipv6(settings.host) or is_ipv6(settings.secondary_host)
    config = {'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule', 'log-level': 'warning',
              'unified-delay': True, 'ipv6': ipv6, 'dns': clash_dns(ipv6), 'proxies': proxies,
              'proxy-groups': groups, 'rule-providers': rule_providers(settings.template), 'rules': rules}
    # YAML permits JSON flow values, including a mapping as each sequence item.
    lines = [f'# sing-box-vps subscription v{SUBSCRIPTION_VERSION} {settings.template}']
    for name, value in config.items():
        if isinstance(value, list):
            lines.append(f'{name}:')
            lines.extend(f'  - {json.dumps(item, ensure_ascii=False)}' for item in value)
        else:
            lines.append(f'{name}: {json.dumps(value, ensure_ascii=False)}')
    return '\n'.join(lines) + '\n'


def caddy_config(settings, config_dir):
    default_sni = ''
    if settings.publication == 'http':
        address = f'http://:{settings.subscription_port}'
        tls = ''
    else:
        address = host_literal(settings.subscription_host)
        try:
            ipaddress.ip_address(settings.subscription_host)
        except ValueError:
            profile = ''
        else:
            profile = '            profile shortlived\n'
            default_sni = f'    default_sni {settings.subscription_host}\n'
        tls = ('    tls {\n        issuer acme {\n'
               f'            dir {ACME}\n            disable_http_challenge\n{profile}'
               '        }\n    }\n')
    return ('{\n    admin off\n    auto_https disable_redirects\n'
            '    servers {\n        protocols h1 h2\n    }\n'
            f'    skip_install_trust\n{default_sni}}}\n'
            f'{address} {{\n{tls}'
            '    @subscription expression `'
            f"path('{legacy_subscription_path(settings)}') || "
            f"(path('{META_SUBSCRIBE}') && query({{'token':'{settings.token}','flag':'meta'}}))"
            '`\n'
            '    handle @subscription {\n'
            '        rewrite * /clash.yaml\n'
            f'        root * {json.dumps((config_dir / "public").as_posix())}\n'
            '        header Content-Type "application/yaml; charset=utf-8"\n'
            '        header Cache-Control "no-store"\n'
            '        header Referrer-Policy "no-referrer"\n'
            '        file_server\n    }\n'
            '    handle {\n        respond 404\n    }\n}\n')


def require_host():
    if platform.system() != 'Linux' or os.geteuid() != 0:
        raise DeployError('请在 Debian 或 Ubuntu VPS 上使用 sudo 或 root。')
    values = dict(line.partition('=')[::2] for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    if values.get('ID', '').strip('"') not in ('debian', 'ubuntu') or not Path('/run/systemd/system').is_dir():
        raise DeployError('此脚本需要 Debian 或 Ubuntu 和运行中的 systemd。')
    if platform.machine().lower() not in ('x86_64', 'aarch64', 'arm64'):
        raise DeployError('此脚本支持 amd64 和 arm64。')


@contextmanager
def lock():
    import fcntl
    descriptor = os.open('/run/lock/sing-box-vps.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a', encoding='ascii') as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield


def dependencies():
    if (not all(shutil.which(binary) for binary in ('curl', 'openssl', 'ip', 'tc', 'modprobe'))
            or not Path('/etc/ssl/certs/ca-certificates.crt').exists()):
        run('apt-get', 'update', timeout=300)
        run('apt-get', 'install', '-y', '--no-install-recommends', 'ca-certificates', 'curl',
            'openssl', 'iproute2', 'kmod', timeout=300, env=dict(os.environ, DEBIAN_FRONTEND='noninteractive'))


def fetch_binary(name, destination):
    repo, version, pattern, checksums = VERSIONS[name]
    arch = 'amd64' if platform.machine().lower() == 'x86_64' else 'arm64'
    filename = pattern.format(version=version, arch=arch)
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        archive_path = Path(directory) / filename
        url = f'https://github.com/{repo}/releases/download/v{version}/{filename}'
        run('curl', '-fLsS', '--proto', '=https', '--proto-redir', '=https', '--retry', '2',
            '--connect-timeout', '15', '--max-time', '100', '-o', archive_path, url, timeout=320)
        if hashlib.sha256(archive_path.read_bytes()).hexdigest() != checksums[arch]:
            raise DeployError(f'{name} 发行包的 SHA-256 校验失败。')
        with tarfile.open(archive_path, 'r:gz') as archive:
            members = [part for part in archive.getmembers() if part.isfile() and Path(part.name).name == name]
            if len(members) != 1:
                raise DeployError(f'{name} 发行包内容异常。')
            atomic_write(destination, archive.extractfile(members[0]).read(), 0o755)


def service_file(name):
    if name == SERVICES[0]:
        command = f'{BIN}/sing-box run -c {CURRENT}/server.json'
        extra = ''
    else:
        command = f'{BIN}/caddy run --config {CURRENT}/Caddyfile --adapter caddyfile'
        extra = (f'Environment=XDG_DATA_HOME={ROOT}/caddy-data\n'
                 f'Environment=XDG_CONFIG_HOME={ROOT}/caddy-data\n'
                 f'ReadWritePaths={ROOT}/caddy-data\n')
    return ('# Managed by sing-box-vps\n[Unit]\nDescription=sing-box VPS managed service\nAfter=network-online.target\n'
            'Wants=network-online.target\n\n[Service]\nType=simple\n'
            f'User={USER}\nGroup={USER}\nExecStart={command}\n{extra}'
            'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
            'NoNewPrivileges=true\nPrivateTmp=true\nProtectHome=true\nProtectSystem=strict\n'
            'UMask=0077\nRestart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n')


def prepare():
    import grp
    import pwd
    dependencies()
    try:
        service_user = pwd.getpwnam(USER)
    except KeyError:
        run('useradd', '--system', '--user-group', '--no-create-home', '--home-dir', ROOT,
            '--shell', '/usr/sbin/nologin', USER)
        service_user = pwd.getpwnam(USER)
    if service_user.pw_dir != str(ROOT) or grp.getgrgid(service_user.pw_gid).gr_name != USER:
        raise DeployError(f'系统已存在另一个 {USER} 账户。')
    gid = service_user.pw_gid
    for directory in (ROOT, ROOT / 'generations', ROOT / 'caddy-data', BIN):
        if directory.is_symlink():
            raise DeployError(f'受管目录不能是符号链接：{directory}')
        directory.mkdir(mode=0o750, exist_ok=True)
        os.chown(directory, service_user.pw_uid if directory.name == 'caddy-data' else 0, gid)
        directory.chmod(0o750)
    for name in VERSIONS:
        if not (BIN / name).is_file():
            print(f'下载并校验 {name} {VERSIONS[name][1]}…', flush=True)
            fetch_binary(name, BIN / name)
    for name in SERVICES:
        destination = UNIT_DIR / name
        data = service_file(name)
        if destination.exists() and not destination.read_text().startswith('# Managed by sing-box-vps\n'):
            raise DeployError(f'发现自定义服务文件，请先处理冲突：{destination}')
        atomic_write(destination, data, 0o644)
    run('systemctl', 'daemon-reload')
    return gid


def firewall_service_file():
    return ('# Managed by sing-box-vps\n[Unit]\nDescription=Restore sing-box VPS firewall rules\n'
            'After=ufw.service firewalld.service nftables.service netfilter-persistent.service\n'
            f'Before={" ".join(SERVICES)}\nConditionPathExists={CURRENT}/state.json\n\n'
            f'[Service]\nType=oneshot\nExecStart={COMMAND} firewall --boot\nTimeoutStartSec=180\n'
            '\n[Install]\nWantedBy=multi-user.target\n')


def firewall_ports(settings):
    return {(PROTOCOLS[protocol][2], settings.ports[protocol]) for protocol in enabled_protocols(settings)} | {
        ('tcp', settings.subscription_port)}


def configure_firewall(settings, strict=False, persist=True):
    try:
        if persist:
            destination = UNIT_DIR / FIREWALL_SERVICE
            data = firewall_service_file()
            if destination.exists() and not destination.read_text().startswith('# Managed by sing-box-vps\n'):
                raise DeployError(f'发现自定义服务文件，请先处理冲突：{destination}')
            if not destination.exists() or destination.read_text() != data:
                atomic_write(destination, data, 0o644)
                run('systemctl', 'daemon-reload')
            run('systemctl', 'enable', FIREWALL_SERVICE, capture=True)
        backends = sync_host_firewall(firewall_ports(settings), ROOT / 'firewall.json')
        if backends:
            print('已同步本机防火墙端口规则：' + '、'.join(backends) + '。')
        else:
            print('未检测到可管理的本机防火墙，未添加端口规则。')
        return True
    except (FirewallError, DeployError, OSError, ValueError, subprocess.SubprocessError) as error:
        if strict:
            raise DeployError(f'自动放行未完成：{error}') from error
        print(f'节点已部署，但自动放行未完成：{error} 修复后运行 sudo sbv firewall 重试。', file=sys.stderr)
        return False


def current_settings():
    path = CURRENT / 'state.json'
    if not path.is_file():
        raise DeployError('尚未部署，请先运行 install。')
    return Settings(**json.loads(path.read_text(encoding='utf-8'))).validate()


def write_generation(settings, generation, gid):
    generation.chmod(0o750)
    if gid is not None:
        os.chown(generation, 0, gid)
    public = generation / 'public'
    public.mkdir(mode=0o750, exist_ok=True)
    if gid is not None:
        os.chown(public, 0, gid)
    public.chmod(0o750)
    atomic_write(generation / 'state.json', json.dumps(dataclasses.asdict(settings), ensure_ascii=False, indent=2) + '\n')
    atomic_write(generation / 'server.json', json.dumps(sing_box_config(settings, generation), indent=2) + '\n', 0o640, gid)
    atomic_write(generation / 'cert.pem', settings.certificate, 0o640, gid)
    atomic_write(generation / 'key.pem', settings.certificate_key, 0o640, gid)
    atomic_write(generation / 'Caddyfile', caddy_config(settings, generation), 0o640, gid)
    atomic_write(public / 'clash.yaml', clash_config(settings), 0o640, gid)


def validate_generation(generation, binaries=BIN):
    result = run(binaries / 'sing-box', 'check', '-c', generation / 'server.json', capture=True, allow_failure=True)
    if result.returncode:
        raise DeployError('sing-box 节点配置校验失败，配置未应用。')
    with tempfile.TemporaryDirectory(dir=ROOT) as storage:
        result = run(binaries / 'caddy', 'validate', '--config', generation / 'Caddyfile', '--adapter', 'caddyfile',
                     capture=True, allow_failure=True, env=dict(os.environ, XDG_DATA_HOME=storage, XDG_CONFIG_HOME=storage))
        if result.returncode:
            raise DeployError('Caddy 订阅配置校验失败，配置未应用。')


def is_active(service):
    return run('systemctl', 'is-active', '--quiet', service, allow_failure=True).returncode == 0


def restart_services():
    run('systemctl', 'restart', *SERVICES, capture=True)
    time.sleep(1)
    if not all(is_active(service) for service in SERVICES):
        raise DeployError('节点或订阅服务未成功启动，请查看服务日志。')


def apply_generation(generation):
    old = CURRENT.resolve() if CURRENT.is_symlink() else None
    if CURRENT.exists() and old is None:
        raise DeployError(f'发现非受管配置目录：{CURRENT}')
    point(CURRENT, generation)
    try:
        restart_services()
        run('systemctl', 'enable', *SERVICES, capture=True)
    except (Exception, KeyboardInterrupt):
        point(CURRENT, old)
        verb = 'restart' if old else 'disable'
        args = [] if old else ['--now']
        run('systemctl', verb, *args, *SERVICES, capture=True, allow_failure=True)
        raise
    point(PREVIOUS, old)


def clean_generations():
    kept = {link.resolve() for link in (CURRENT, PREVIOUS) if link.is_symlink()}
    for directory in (ROOT / 'generations').iterdir():
        if (directory.name.startswith('config-') and not directory.is_symlink()
                and directory.is_dir() and directory not in kept):
            shutil.rmtree(directory)


def listener_map(settings):
    if settings is None:
        return {}
    return {(settings.subscription_port, 'tcp'): 'subscription', **{
        (port, PROTOCOLS[protocol][2]): 'node' for protocol, port in settings.ports.items()}}


def check_ports(settings, old):
    family, address = listener_address()
    previous = listener_map(old)
    for (port, transport), service in listener_map(settings).items():
        if (port, transport) in previous:
            if previous[port, transport] != service:
                raise DeployError(f'{transport.upper()} {port} 正从另一项本脚本服务释放，请分两次修改。')
            continue
        try:
            kind = socket.SOCK_DGRAM if transport == 'udp' else socket.SOCK_STREAM
            with socket.socket(family, kind) as listener:
                if transport == 'tcp':
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if listener.family == socket.AF_INET6:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                listener.bind((address, port))
        except OSError as error:
            reason = '端口已被占用，请更换端口或检查占用进程。' if error.errno == errno.EADDRINUSE else str(error)
            raise DeployError(f'{transport.upper()} {port} 无法监听：{reason}') from error


def apply(settings, old, gid):
    settings.validate()
    check_ports(settings, old)
    candidate = Path(tempfile.mkdtemp(prefix='config-', dir=ROOT / 'generations'))
    try:
        write_generation(settings, candidate, gid)
        validate_generation(candidate)
        apply_generation(candidate)
    except (Exception, KeyboardInterrupt):
        if not CURRENT.is_symlink() or CURRENT.resolve() != candidate:
            shutil.rmtree(candidate)
        raise
    clean_generations()


def response(settings, path=None):
    host = host_literal(settings.subscription_host)
    port = settings.subscription_port
    url = subscription_url(settings) if path is None else subscription_origin(settings) + path
    return run('curl', '--noproxy', '*', '-fsS', '--max-time', '4', '--connect-to',
               f'{host}:{port}:127.0.0.1:{port}', url, capture=True, allow_failure=True, timeout=7)


def manage_subscription(settings, action):
    generation = CURRENT.resolve(strict=True)
    public = generation / 'public'
    path = public / 'clash.yaml'
    previous = generation / 'subscription.previous'
    if public.is_symlink() or path.is_symlink() or previous.is_symlink():
        raise DeployError('订阅文件路径异常，已停止。')
    current = path.read_text(encoding='utf-8')
    expected = clash_config(settings)

    def verify(content):
        try:
            result = response(settings)
        except subprocess.TimeoutExpired:
            raise DeployError('本机订阅响应超时。') from None
        if result.returncode or result.stdout != content:
            raise DeployError('本机订阅响应与预期不一致。')

    verify(current)
    if action == 'check':
        if current != expected:
            raise DeployError('订阅可读取，但与当前脚本模板不同。请检查自定义配置或执行 sub update。')
        print(f'订阅 v{SUBSCRIPTION_VERSION} 与本机响应一致。')
        return
    if action == 'rollback':
        if not previous.is_file():
            raise DeployError('当前部署没有可回滚的订阅备份。')
        target = previous.read_text(encoding='utf-8')
    else:
        target = expected
    if current == target:
        print('订阅无需变更。')
        return
    gid = generation.stat().st_gid
    if action == 'update':
        atomic_write(previous, current)
    try:
        atomic_write(path, target, 0o640, gid)
        verify(target)
    except (Exception, KeyboardInterrupt):
        atomic_write(path, current, 0o640, gid)
        verify(current)
        raise
    print('订阅已回滚。' if action == 'rollback' else f'订阅已更新至 v{SUBSCRIPTION_VERSION}。')


def show(settings):
    print('\nClash / Mihomo 订阅链接，请私下保存。\n' + subscription_url(settings))
    print('\n当前节点和订阅使用的入站端口')
    for protocol in enabled_protocols(settings):
        label, _, transport = PROTOCOLS[protocol]
        print(f'  {transport.upper():3} {settings.ports[protocol]}  {label}')
    print(f'  TCP {settings.subscription_port}  {settings.publication.upper()} 订阅')
    print('本机规则由安装和配置操作自动同步；云平台若另设安全组，仍需在云平台允许这些端口。')
    if settings.publication == 'http':
        print('HTTP 订阅含有节点凭据，下载过程使用明文。')
    print('\n管理菜单：sudo sbv（root 用户直接输入 sbv）')


def verify_deployment(settings, attempts=1):
    services_ok = True
    for service in SERVICES:
        active = is_active(service)
        services_ok &= active
        print(f'{service}  {"运行中" if active else "未运行"}')
    generation = CURRENT.resolve(strict=True)
    expected = clash_config(settings)
    files_ok = (json.loads((generation / 'server.json').read_text(encoding='utf-8')) ==
                sing_box_config(settings, generation) and
                (generation / 'public/clash.yaml').read_text(encoding='utf-8') == expected)
    print('服务端与订阅配置', '一致' if files_ok else '与当前配置或模板不一致')
    listening = set()
    result = run('ss', '-Hlnut', capture=True, allow_failure=True)
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) >= 5:
            number = columns[4].rsplit(':', 1)[-1]
            if number.isdigit():
                listening.add((int(number), columns[0]))
    required = listener_map(settings)
    for port, transport in required:
        print(f'{transport.upper()} {port}', '已监听' if (port, transport) in listening else '未监听')
    for attempt in range(attempts):
        if attempt:
            time.sleep(2)
        try:
            reply = response(settings)
        except subprocess.TimeoutExpired:
            continue
        if reply.returncode == 0:
            break
    else:
        print('本机订阅暂未就绪。请检查服务和证书签发进度，再运行 sudo sbv status。')
        return False
    if reply.stdout != expected:
        print('订阅响应与当前模板不一致，请运行 sudo sbv sub check。')
        return False
    print(f'本机订阅已验证，模板 v{SUBSCRIPTION_VERSION} ({settings.template})。')
    print('公网入口可达性与各协议转发待从客户端网络验证。')
    return services_ok and files_ok and result.returncode == 0 and required.keys() <= listening


def status(settings):
    ready = verify_deployment(settings)
    if settings.publication == 'https' and ready:
        try:
            with socket.create_connection(('127.0.0.1', settings.subscription_port), timeout=4) as connection:
                with ssl.create_default_context().wrap_socket(connection, server_hostname=settings.subscription_host) as tls:
                    print('订阅证书到期时间（UTC）', tls.getpeercert()['notAfter'])
        except OSError:
            print('暂时无法读取订阅证书状态。')
    return ready


BBR_FILE = Path('/etc/sysctl.d/99-sing-box-vps-bbr.conf')
BBR_KEYS = {'net.ipv4.tcp_congestion_control': 'bbr', 'net.core.default_qdisc': 'fq'}
BBR_CONTENT = ''.join(f'{key} = {value}\n' for key, value in BBR_KEYS.items())
SIMPLE_QUEUES = {'fq_codel', 'pfifo_fast', 'fq_pie'}


def sysctl(key):
    return run('sysctl', '-n', key, capture=True).stdout.strip()


def default_devices():
    routes = []
    for family in ('-4', '-6'):
        routes.extend(json.loads(run('ip', '-j', family, 'route', 'show', 'default', capture=True).stdout))
    return sorted({route['dev'] for route in routes if route.get('dev') not in ('lo', None)})


def queues(device):
    result = run('tc', '-j', 'qdisc', 'show', 'dev', device, capture=True, allow_failure=True)
    return json.loads(result.stdout) if result.returncode == 0 else []


def bbr_status():
    print(f'TCP 拥塞控制  {sysctl("net.ipv4.tcp_congestion_control")}')
    print(f'内核默认队列  {sysctl("net.core.default_qdisc")}')
    for device in default_devices():
        current = ', '.join(f'{queue["kind"]} ({queue.get("parent", "root")})' for queue in queues(device))
        print(f'{device} 实际队列  {current or "无法读取"}')


def change_queue(entry, kind=None):
    location = ['root'] if entry['parent'] is None else ['parent', entry['parent']]
    args = [] if kind is None else ['handle', entry['handle'], kind]
    return run('tc', 'qdisc', 'del' if kind is None else 'replace', 'dev', entry['device'],
               *location, *args, capture=True, allow_failure=True).returncode == 0


def set_bbr(action):
    record = ROOT / 'bbr.json'
    if action == 'status':
        bbr_status()
        return
    if action == 'off':
        if not record.is_file():
            print('没有本脚本保存的 BBR 设置。')
            bbr_status()
            return
        original = json.loads(record.read_text())
        if BBR_FILE.exists() and BBR_FILE.read_text() != BBR_CONTENT:
            raise DeployError('BBR 配置文件已被其他程序修改，请先核对它。')
        for key, value in original['sysctl'].items():
            if sysctl(key) == BBR_KEYS[key]:
                run('sysctl', '-w', f'{key}={value}', capture=True)
        for entry in original['queues']:
            active = next((q for q in queues(entry['device'])
                           if q.get('parent') == entry['parent'] and q['kind'] == 'fq'), None)
            if active and active.get('handle') in (entry['handle'], '0:'):
                if not change_queue(entry):
                    raise DeployError(f'{entry["device"]} 的实际队列未能恢复。')
                remaining = queues(entry['device'])
                if not any(q.get('parent') == entry['parent'] and q['kind'] == entry['kind'] for q in remaining):
                    if not change_queue(entry, entry['kind']):
                        raise DeployError(f'{entry["device"]} 的原队列类型未能恢复。')
        BBR_FILE.unlink(missing_ok=True)
        record.unlink()
        bbr_status()
        return

    if record.is_file():
        if not BBR_FILE.is_file() or BBR_FILE.read_text() != BBR_CONTENT:
            raise DeployError('已保存的 BBR 备份与系统配置不一致，请先恢复。')
        run('sysctl', '-p', BBR_FILE, capture=True)
        bbr_status()
        return
    if BBR_FILE.exists():
        raise DeployError('系统已有同名 BBR 配置文件。')
    if 'bbr' not in sysctl('net.ipv4.tcp_available_congestion_control').split():
        run('modprobe', 'tcp_bbr', capture=True, allow_failure=True)
    if 'bbr' not in sysctl('net.ipv4.tcp_available_congestion_control').split():
        raise DeployError('VPS 内核未提供可用的 BBR。')
    saved = {'sysctl': {key: sysctl(key) for key in BBR_KEYS}, 'queues': []}
    for device in default_devices():
        for queue in queues(device):
            if queue['kind'] not in SIMPLE_QUEUES or queue.get('handle') != '0:':
                continue
            saved['queues'].append({'device': device, 'parent': queue.get('parent'), 'kind': queue['kind'],
                                    'handle': f'{0xbba + len(saved["queues"]):x}:'})
    ROOT.mkdir(mode=0o750, exist_ok=True)
    atomic_write(record, json.dumps(saved, indent=2) + '\n')
    atomic_write(BBR_FILE, BBR_CONTENT, 0o644)
    try:
        run('sysctl', '-p', BBR_FILE, capture=True)
    except (Exception, KeyboardInterrupt):
        set_bbr('off')
        raise
    for entry in saved['queues']:
        if not change_queue(entry, 'fq'):
            print(f'{entry["device"]} 的现有队列无法切换，请查看实际队列。')
    bbr_status()


def backup(settings, path):
    target = Path(path).expanduser().resolve()
    if target.exists():
        raise DeployError('备份文件已存在，请换一个文件名。')
    details = json.dumps({'format': 1, 'settings': dataclasses.asdict(settings)}, ensure_ascii=False, indent=2)
    atomic_write(target, details + '\n')
    print(f'已备份到 {target}，文件包含节点和订阅凭据。')


def read_backup(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('format') != 1:
        raise DeployError('备份格式无效。')
    try:
        return Settings(**data['settings']).validate()
    except (KeyError, TypeError) as error:
        raise DeployError('备份配置不完整或格式无效。') from error


def binary_matches_pinned(name):
    binary = BIN / name
    if not binary.is_file():
        return False
    result = run(binary, 'version', capture=True, allow_failure=True, timeout=10)
    if result.returncode or not result.stdout:
        return False
    first_line = result.stdout.splitlines()[0]
    tokens = [token.lstrip('v') for token in first_line.split()]
    return VERSIONS[name][1] in tokens


def upgrade():
    generation = CURRENT.resolve()
    with tempfile.TemporaryDirectory(dir=BIN) as directory:
        candidate = Path(directory)
        for name in VERSIONS:
            fetch_binary(name, candidate / name)
            shutil.copy2(BIN / name, candidate / (name + '.previous'))
        validate_generation(generation, candidate)
        replaced = []
        try:
            for name in VERSIONS:
                (candidate / name).replace(BIN / name)
                replaced.append(name)
            restart_services()
        except (Exception, KeyboardInterrupt):
            for name in replaced:
                (candidate / (name + '.previous')).replace(BIN / name)
            restart_services()
            raise


def set_options(parser):
    parser.add_argument('--template', choices=('basic', 'enhanced'), help='基础或增强订阅模板')
    parser.add_argument('--host', help='节点公网 IP 或域名，首次安装时自动检测')
    parser.add_argument('--secondary-host', help='可选第二节点公网 IP 或域名（如 IPv6），传 - 或空字符串可清除')
    parser.add_argument('--subscription-host', help='订阅域名或订阅公网 IP')
    parser.add_argument('--name', help='Clash 节点名称前缀')
    parser.add_argument('--protocols', help='逗号分隔，例如 reality,hysteria2,anytls,tuic')
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument('--http', dest='publication', action='store_const', const='http')
    transport.add_argument('--https', dest='publication', action='store_const', const='https')
    parser.add_argument('--subscription-port', type=int, help='HTTP 的端口，HTTPS 使用 TCP 443')
    parser.add_argument('--reality-server', help='REALITY 握手目标域名')
    for protocol in PROTOCOLS:
        parser.add_argument(f'--{protocol}-port', type=int)


def parser_for_commands():
    parser = argparse.ArgumentParser(prog='sbv', description='部署 sing-box 并生成 Clash 远程订阅。')
    commands = parser.add_subparsers(dest='command')
    install = commands.add_parser('install', help='安装或恢复已有部署')
    set_options(install)
    install.add_argument('--restore', metavar='FILE', help='从受信任的备份文件恢复部署')
    install.add_argument('--dual-stack', action='store_true', help='首次安装自动使用公网 IPv4 和 IPv6')
    bbr = install.add_mutually_exclusive_group()
    bbr.add_argument('--bbr', dest='bbr', action='store_true', default=None,
                     help='安装成功后开启 BBR + fq（默认开启）')
    bbr.add_argument('--no-bbr', dest='bbr', action='store_false',
                     help='跳过 BBR + fq 设置，保留系统当前设置')
    install.add_argument('--non-interactive', action='store_true', help='使用参数和默认值，无需回答问题')
    set_options(commands.add_parser('configure', help='修改协议、地址、名称或端口'))
    commands.add_parser('sub', help='单独维护订阅').add_argument('action', choices=('check', 'update', 'rollback'))
    commands.add_parser('show', help='显示 Clash 订阅和端口')
    commands.add_parser('status', help='检查服务、端口、订阅内容和证书')
    commands.add_parser('logs', help='查看近期日志')
    commands.add_parser('firewall', help='重新同步本机防火墙端口规则').add_argument(
        '--boot', action='store_true', help=argparse.SUPPRESS)
    commands.add_parser('rotate-subscription', help='换订阅令牌，让旧链接失效')
    commands.add_parser('rollback', help='恢复上一份服务器和订阅配置')
    commands.add_parser('upgrade', help='使用此安装器锁定的官方版本升级服务')
    commands.add_parser('backup', help='备份节点配置和凭据').add_argument('path')
    commands.add_parser('bbr', help='开启、查看或恢复 BBR 和 fq').add_argument('action', choices=('on', 'status', 'off'))
    uninstall = commands.add_parser('uninstall', help='备份并卸载受管服务')
    uninstall.add_argument('--yes', action='store_true')
    uninstall.add_argument('--backup', metavar='FILE', help='备份位置，默认位于 /root')
    return parser


def ask(label, default):
    return input(f'{label} [{default}] ').strip() or default


def prompt_protocols():
    choices = {str(index): protocol for index, protocol in enumerate(PROTOCOLS, 1)}
    print('默认安装以下全部协议：')
    for number, protocol in choices.items():
        name, port, transport = PROTOCOLS[protocol]
        print(f'  {number}. {name}  {transport.upper()} {port}')
    while True:
        excluded = input('输入不安装的协议序号（如 3 4 或 3,4），回车安装全部：').strip()
        numbers = set(re.split(r'[\s,，]+', excluded)) if excluded else set()
        if numbers - choices.keys():
            print('序号无效，请输入 1 至 4，可用空格或逗号分隔。')
            continue
        selected = [protocol for number, protocol in choices.items() if number not in numbers]
        if not selected:
            print('至少保留一个协议，请重新输入要排除的序号。')
            continue
        print('将安装：' + '、'.join(PROTOCOLS[protocol][0] for protocol in selected))
        return ','.join(selected)


def prompt_install(options, default_name=None):
    if options.protocols is None:
        options.protocols = prompt_protocols()
    if options.name is None:
        options.name = ask('节点简称（可自行修改）', default_name or default_node_name())
    if options.subscription_host is None:
        options.subscription_host = ask('订阅域名，回车使用公网 IP', '') or None
    if options.publication is None:
        options.publication = ask('订阅方式（https/http）', 'https').lower()
    if options.bbr is None:
        while True:
            answer = ask('开启 BBR + fq（y/n）', 'y').lower()
            if answer in ('y', 'n'):
                options.bbr = answer == 'y'
                break
            print('请输入 y 或 n，回车默认开启。')


def options_to_settings(options, base=None, migrating=False):
    if base is None:
        host = options.host or discover_address()
        secondary_host = '' if options.secondary_host in (None, '', '-') else options.secondary_host
        publication = options.publication or 'https'
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            credentials = make_credentials(BIN / 'sing-box', Path(directory))
        base = Settings(name=default_node_name(), host=host, subscription_host=host, publication=publication,
                        subscription_port=443 if publication == 'https' else 18080,
                        template=options.template or 'enhanced',
                        ports={protocol: values[1] for protocol, values in PROTOCOLS.items()},
                        reality_server='addons.mozilla.org', secondary_host=secondary_host, **credentials)
    host = options.host or (discover_address() if migrating and is_ip(base.host) else base.host)
    if options.secondary_host is None:
        secondary_host = '' if (migrating and is_ip(base.secondary_host)) else base.secondary_host
    elif options.secondary_host in ('', '-'):
        secondary_host = ''
    else:
        secondary_host = options.secondary_host
    subscription_host = options.subscription_host or (host if migrating and is_ip(base.subscription_host)
                                                     else base.subscription_host)
    publication = options.publication or base.publication
    subscription_port = options.subscription_port
    if subscription_port is None:
        subscription_port = base.subscription_port if publication == base.publication else (443 if publication == 'https' else 18080)
    selected = options.protocols.split(',') if options.protocols is not None else list(base.ports)
    selected = [protocol.strip().lower() for protocol in selected]
    if set(selected) - set(PROTOCOLS):
        raise DeployError('协议可选 reality、hysteria2、anytls、tuic。')
    ports = {}
    for protocol in PROTOCOLS:
        explicit = getattr(options, protocol + '_port')
        if protocol in selected:
            ports[protocol] = explicit if explicit is not None else base.ports.get(protocol, PROTOCOLS[protocol][1])
        elif explicit is not None:
            raise DeployError(f'{protocol} 已禁用，不能设置它的端口。')
    new_credentials = new_tuic_credentials() if 'tuic' in ports and not base.tuic_uuid else {}
    return dataclasses.replace(base, name=options.name or base.name, host=host, subscription_host=subscription_host,
                               publication=publication, subscription_port=subscription_port, ports=ports,
                               reality_server=options.reality_server or base.reality_server,
                               secondary_host=secondary_host, template=options.template or base.template,
                               **new_credentials).validate()


def outdated_generation(settings, generation):
    return (
        (generation / 'server.json').read_text(encoding='utf-8') != json.dumps(sing_box_config(settings, generation), indent=2) + '\n'
        or (generation / 'Caddyfile').read_text(encoding='utf-8') != caddy_config(settings, generation)
        or (generation / 'public' / 'clash.yaml').read_text(encoding='utf-8') != clash_config(settings)
    )


def install_manager(source):
    if Path(source).resolve() != COMMAND.resolve():
        data = Path(source).read_bytes()
        if not data.startswith(b'#!/usr/bin/env bash\n'):
            raise DeployError('请使用构建生成的 sing-box-vps.sh。')
        atomic_write(COMMAND, data, 0o755)
    if SHORT_COMMAND.is_symlink() and SHORT_COMMAND.resolve() == COMMAND.resolve():
        return
    if SHORT_COMMAND.exists() or SHORT_COMMAND.is_symlink():
        raise DeployError(f'{SHORT_COMMAND} 已存在且不属于本脚本，请先检查该命令。')
    SHORT_COMMAND.symlink_to(COMMAND)


def uninstall(settings, options):
    if not options.yes:
        if not sys.stdin.isatty() or ask('备份并卸载受管服务（输入 yes 确认）', 'no') != 'yes':
            return
    backup(settings, options.backup or f'/root/sing-box-vps-backup-{time.strftime("%Y%m%d-%H%M%S")}.json')
    try:
        sync_host_firewall(set(), ROOT / 'firewall.json')
    except (FirewallError, OSError, ValueError, subprocess.SubprocessError) as error:
        raise DeployError(f'防火墙规则清理未完成，已保留安装和归属记录：{error}') from error
    firewall_unit = UNIT_DIR / FIREWALL_SERVICE
    if firewall_unit.exists():
        if not firewall_unit.read_text().startswith('# Managed by sing-box-vps\n'):
            raise DeployError(f'发现自定义服务文件：{firewall_unit}')
        run('systemctl', 'disable', FIREWALL_SERVICE, capture=True)
        firewall_unit.unlink()
    if (ROOT / 'bbr.json').is_file():
        set_bbr('off')
    run('systemctl', 'disable', '--now', *SERVICES, capture=True)
    for service in SERVICES:
        (UNIT_DIR / service).unlink()
    run('systemctl', 'daemon-reload')
    shutil.rmtree(ROOT)
    shutil.rmtree(BIN)
    if SHORT_COMMAND.is_symlink() and SHORT_COMMAND.resolve() == COMMAND.resolve():
        SHORT_COMMAND.unlink()
    COMMAND.unlink(missing_ok=True)
    run('userdel', USER)
    print('已卸载。')


def menu(parser, source):
    actions = {'1': ('查看订阅', ['show']), '2': ('查看状态', ['status']),
               '3': ('修改节点', ['configure']), '4': ('查看日志', ['logs']),
               '5': ('BBR + fq', ['bbr']), '6': ('备份', ['backup']),
               '7': ('恢复上一份配置', ['rollback']), '8': ('重置订阅链接', ['rotate-subscription']),
               '9': ('从备份文件恢复', ['install', '--restore']), '10': ('升级受管程序', ['upgrade']),
               '11': ('卸载', ['uninstall']), '12': ('同步防火墙端口', ['firewall'])}
    print('\nsing-box VPS 管理\n')
    for number, (label, _) in actions.items():
        print(f'{number:>2}  {label}')
    selection = input('\n选择操作，回车退出 ').strip()
    if not selection:
        return 0
    if selection not in actions:
        raise DeployError('选项无效。')
    args = actions[selection][1].copy()
    if selection == '3':
        old = current_settings()
        protocols_input = ask('启用协议', ','.join(enabled_protocols(old)))
        name_input = ask('节点名称前缀', old.name)
        host_input = ask('节点地址', old.host)
        secondary_input = ask('第二节点地址（如 IPv6，输入 - 清除）', old.secondary_host or '-')
        default_subscription = host_input if old.subscription_host == old.host else old.subscription_host
        subscription_input = ask('订阅域名或 IP', default_subscription)
        while True:
            publication_input = ask('订阅方式（https/http）', old.publication).lower()
            if publication_input in ('https', 'http'):
                break
            print('请输入 https 或 http。')
        args.extend(['--protocols', protocols_input, '--name', name_input, '--host', host_input,
                     '--secondary-host', '' if secondary_input == '-' else secondary_input,
                     '--subscription-host', subscription_input, f'--{publication_input}'])
        if publication_input == 'http':
            default_sub_port = old.subscription_port if old.publication == 'http' else 18080
            args.extend(['--subscription-port', ask('HTTP 订阅端口', default_sub_port)])
        else:
            args.extend(['--subscription-port', '443'])
        selected = [protocol.strip().lower() for protocol in protocols_input.split(',') if protocol.strip()]
        if 'reality' in selected:
            args.extend(['--reality-server', ask('REALITY 伪装域名', old.reality_server)])
        for protocol in selected:
            if protocol in PROTOCOLS:
                args.extend([f'--{protocol}-port', ask(f'{PROTOCOLS[protocol][0]} 端口', old.ports.get(protocol, PROTOCOLS[protocol][1]))])
    elif selection == '5':
        args.append(ask('开启 on / 查看 status / 恢复 off', 'status'))
    elif selection in ('6', '9'):
        args.append(ask('备份文件路径', f'/root/sing-box-vps-{time.strftime("%Y%m%d-%H%M%S")}.json'))
    elif selection == '8' and ask('更换订阅地址（输入 yes 确认）', 'no') != 'yes':
        return 0
    return dispatch(parser.parse_args(args), source)


def dispatch(options, source):
    command = options.command
    if command == 'bbr':
        set_bbr(options.action)
        return 0
    if command == 'install':
        old = current_settings() if CURRENT.is_symlink() else None
        base = read_backup(options.restore) if options.restore else old
        if not options.non_interactive and sys.stdin.isatty():
            if base is None:
                prompt_install(options)
            elif options.name is None:
                options.name = ask('节点简称（可自行修改）', base.name)
        if options.dual_stack and base is not None:
            raise DeployError('已有安装或恢复备份请显式指定 --host 和 --secondary-host。')
        gid = prepare()
        if base is None:
            interactive = not options.non_interactive and sys.stdin.isatty()
            choose_endpoints(options, interactive)
            if interactive and options.template is None:
                while options.template not in ('basic', 'enhanced'):
                    options.template = ask('模板（basic 基础 / enhanced 增强）', 'enhanced').lower()
        settings = options_to_settings(options, base, migrating=old is None and base is not None)
        if old is not None and any(not binary_matches_pinned(name) for name in VERSIONS):
            upgrade()
        if (settings != old or outdated_generation(settings, CURRENT.resolve())
                or not all(is_active(service) for service in SERVICES)):
            apply(settings, old, gid)
        install_manager(source)
        firewall_ok = configure_firewall(settings)
        if options.bbr is not False:
            try:
                set_bbr('on')
            except (DeployError, OSError, subprocess.SubprocessError) as error:
                print(f'节点已部署，BBR 检查结果：{error}', file=sys.stderr)
        show(settings)
        ready = verify_deployment(settings, attempts=6 if settings.publication == 'https' else 2)
        if not firewall_ok or not ready:
            print('已保留部署，但验收未通过。请按上面的提示处理后运行 sudo sbv status。', file=sys.stderr)
            return 2
        return 0
    settings = current_settings()
    if command == 'sub':
        manage_subscription(settings, options.action)
    elif command == 'show':
        show(settings)
    elif command == 'firewall':
        configure_firewall(settings, strict=True, persist=not options.boot)
    elif command == 'status':
        return 0 if status(settings) else 1
    elif command == 'logs':
        # The access log is disabled. Hide paths that contain the subscription token.
        log = run('journalctl', '-u', SERVICES[0], '-u', SERVICES[1], '-n', '80', '--no-pager', capture=True)
        print(re.sub(r'(/s/|token(?:=|%3[Dd]))[a-f0-9]{64}', r'\1[hidden]', log.stdout), end='')
    elif command == 'backup':
        backup(settings, options.path)
    elif command == 'uninstall':
        uninstall(settings, options)
    elif command == 'upgrade':
        prepare()
        upgrade()
        if outdated_generation(settings, CURRENT.resolve()):
            apply(settings, settings, ROOT.stat().st_gid)
        install_manager(source)
        configure_firewall(settings)
        print('升级完成。')
    elif command == 'rollback':
        if not PREVIOUS.is_symlink():
            raise DeployError('没有可恢复的上一份配置。')
        candidate = PREVIOUS.resolve()
        old_settings = Settings(**json.loads((candidate / 'state.json').read_text())).validate()
        if old_settings.token != settings.token:
            old_settings = dataclasses.replace(old_settings, token=settings.token)
            if old_settings != settings:
                apply(old_settings, settings, ROOT.stat().st_gid)
            configure_firewall(old_settings)
            show(old_settings)
            return 0
        if outdated_generation(old_settings, candidate):
            apply(old_settings, settings, ROOT.stat().st_gid)
        else:
            check_ports(old_settings, settings)
            validate_generation(candidate)
            apply_generation(candidate)
        configure_firewall(old_settings)
        show(old_settings)
    elif command in ('configure', 'rotate-subscription'):
        updated = (options_to_settings(options, settings) if command == 'configure'
                   else dataclasses.replace(settings, token=secrets.token_hex(32)))
        if updated != settings or outdated_generation(updated, CURRENT.resolve()):
            apply(updated, settings, ROOT.stat().st_gid)
        configure_firewall(updated)
        show(updated)
    return 0


def main(source, arguments):
    parser = parser_for_commands()
    options = parser.parse_args(arguments)
    try:
        require_host()
        with lock():
            if options.command is not None:
                return dispatch(options, source)
            if CURRENT.is_symlink() and sys.stdin.isatty():
                return menu(parser, source)
            if CURRENT.is_symlink():
                return dispatch(parser.parse_args(['show']), source)
            return dispatch(parser.parse_args(['install']), source)
    except (DeployError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'错误：{error}', file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print('\n已退出。', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], sys.argv[2:]))
