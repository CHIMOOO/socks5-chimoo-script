"""VLESS + REALITY + Vision entry (Xray) in front of the GOST SOCKS5 proxies.

Each GOST proxy gets its own VLESS user (UUID). Xray routes that user to the proxy's
local SOCKS5, so the exit IP and the per-IP traffic accounting stay exactly as before.
No third-party Python packages; Xray itself is a pinned, SHA256-verified release.
"""
import ipaddress
import re
import socket
import ssl
from pathlib import Path
from urllib.parse import quote
import uuid

XRAY_VERSION = '26.11.9'
ASSETS = {
    'amd64': ('Xray-linux-64.zip', 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'),
    'arm64': ('Xray-linux-arm64-v8a.zip', '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be'),
}
XRAY_BIN = Path('/usr/local/bin/cm-xray')
XRAY_CONFIG = Path('/etc/cm/xray.json')
STATE = Path('/etc/cm/vless.json')
XRAY_UNIT = Path('/etc/systemd/system/cm-xray.service')
SERVICE = 'cm-xray'
DEFAULT_PORT = 443
DEFAULT_SNI = 'www.logitech.com'
FLOW = 'xtls-rprx-vision'
# Targets nobody should reach through the tunnel: the server itself and private networks.
PRIVATE = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
           '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4',
           '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8']
DOMAIN = re.compile(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}')
LOCAL_HOSTS = ('', '0.0.0.0', '127.0.0.1')


def asset_url(name):
    return f'https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/{name}'


def is_local(info):
    """SOCKS5 only reachable on this server (used behind VLESS)."""
    return info['host'] in ('127.0.0.1', '::1')


def dial_host(info):
    """Where Xray on this server connects to reach the proxy."""
    if info['host'] in LOCAL_HOSTS:
        return '127.0.0.1'
    if info['host'] == '::':
        return '::1'
    return info['host']


def parse_keys(text):
    """`xray x25519` output: 'PrivateKey:' plus 'Password:' (newer) or 'Public key:' (older)."""
    private = public = None
    for line in text.splitlines():
        if ':' not in line:
            continue
        key, value = line.split(':', 1)
        key, value = key.strip().lower().replace(' ', ''), value.strip()
        if key == 'privatekey':
            private = value
        elif key.startswith('publickey') or key.startswith('password'):
            public = value
    for value in (private, public):
        if not value or not re.fullmatch(r'[A-Za-z0-9_-]{43}', value):
            raise RuntimeError('没读懂 Xray 生成的密钥，未部署')
    return private, public


def check_sni(sni):
    if not isinstance(sni, str) or not DOMAIN.fullmatch(sni):
        raise ValueError('伪装站要写域名，例如 www.logitech.com')
    return sni.lower()


def check_target(sni, timeout=8):
    """REALITY borrows the target's TLS handshake: it must speak TLS 1.3 and HTTP/2."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    try:
        with socket.create_connection((sni, 443), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=sni) as tls:
            if tls.selected_alpn_protocol() != 'h2':
                raise ValueError(f'{sni} 不支持 HTTP/2，不适合做伪装站，换一个')
    except ssl.SSLError:
        raise ValueError(f'{sni} 不支持 TLS 1.3 或证书不对，不适合做伪装站，换一个') from None
    except OSError:
        raise ValueError(f'这台服务器连不上 {sni}:443，换一个伪装站') from None


FREE_CAS = ("let's encrypt", 'zerossl', 'buypass')
PROXY_WORDS = ('vless', 'vmess', 'trojan', 'reality', 'xray', 'v2ray', 'v2fly', 'hysteria', 'hy2', 'tuic', 'naive',
               'proxy', 'vpn', 'sing-box', 'singbox', 'hiddify', 'clash', 'shadowsocks', 'airport', 'jichang', 'warp',
               'xui', 'x-ui', '3x-ui', 'marzban', 'sspanel', 'cdn-node', 'fq', 'kexue')
PROXY_LABELS = {'ss', 'ssr', 'ws', 'grpc', 'node', 'nodes', 'sub', 'panel', 'vps', 'relay'}


def parse_candidate(text):
    """'1.2.3.4=example.com' (from scan-sni.py) or a bare 'example.com' -> (ip or None, domain)."""
    ip, _, domain = text.strip().rpartition('=')
    if ip:
        ip = str(ipaddress.ip_address(ip))
    return ip or None, check_sni(domain)


def proxy_like(domain):
    labels = domain.split('.')
    return any(word in domain for word in PROXY_WORDS) or any(label in PROXY_LABELS for label in labels[:-2])


def same_site(a, b):
    return a.split('.')[-2:] == b.split('.')[-2:]


def probe_candidate(ip, domain, timeout=8):
    """Check one camouflage candidate from this server. Returns dict(ok, reason, ms, issuer)."""
    import time
    import urllib.error
    import urllib.request
    result = dict(ip=ip, domain=domain, ok=False, reason='', ms=None, issuer='')
    if proxy_like(domain):
        result['reason'] = '域名像别人的代理节点'
        return result
    try:
        resolved = {info[4][0] for info in socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)}
    except OSError:
        result['reason'] = '域名解析不出来'
        return result
    if ip and ip not in resolved:
        # A CDN-fronted site or another REALITY server borrowing someone's certificate.
        result['reason'] = 'DNS 不指向扫到的 IP'
        return result
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    start = time.monotonic()
    try:
        with socket.create_connection((ip or domain, 443), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=domain) as tls:
            elapsed = (time.monotonic() - start) * 1000
            if tls.selected_alpn_protocol() != 'h2':
                result['reason'] = '不支持 HTTP/2'
                return result
            issuer = dict(x[0] for x in tls.getpeercert().get('issuer', ()))
    except ssl.SSLError:
        result['reason'] = '不支持 TLS 1.3，或证书和域名对不上'
        return result
    except OSError:
        result['reason'] = '连不上 443'
        return result
    result.update(ms=round(elapsed), issuer=issuer.get('organizationName', ''))
    # A real website answers its home page with HTML on the same site (not a bare proxy or a parked default).
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(f'https://{domain}/', headers={'User-Agent': 'Mozilla/5.0'})
    try:
        with opener.open(request, timeout=timeout) as response:
            final = response.geturl().split('/')[2].split(':')[0].lower()
            kind = response.headers.get('Content-Type', '')
            if 'html' not in kind:
                result['reason'] = '首页不是网页'
                return result
            if not same_site(final, domain):
                result['reason'] = '首页跳到了别的网站 ' + final
                return result
    except urllib.error.HTTPError as exc:
        result['reason'] = f'首页回 {exc.code}'
        return result
    except (urllib.error.URLError, OSError, ValueError):
        result['reason'] = '打不开首页'
        return result
    result['ok'] = True
    return result


def best_candidate(results):
    """Paid CA first (big real sites), then the closest one."""
    good = [r for r in results if r['ok']]
    good.sort(key=lambda r: (any(ca in r['issuer'].lower() for ca in FREE_CAS), r['ms']))
    return good[0] if good else None


def new_id():
    return str(uuid.uuid4())


def sync_users(state, services):
    """One UUID per proxy, kept across runs so links don't change; removed proxies lose theirs."""
    old = state.get('users', {})
    state['users'] = {s['name']: old.get(s['name']) or new_id() for s in services}
    return state


def blocked(addresses):
    nets = []
    for value in addresses:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        nets.append(f'{ip}/{32 if ip.version == 4 else 128}')
    return sorted(set(nets))


def build(state, services, server_ips=()):
    """Xray config: one VLESS+REALITY inbound, one SOCKS5 outbound per GOST proxy."""
    clients, outbounds = [], [{'tag': 'block', 'protocol': 'blackhole'}]
    rules = [
        # GOST proxies are TCP-only; fail UDP (QUIC) fast so browsers fall back to TCP.
        {'type': 'field', 'network': 'udp', 'outboundTag': 'block'},
        {'type': 'field', 'ip': PRIVATE + blocked(server_ips), 'outboundTag': 'block'},
    ]
    for info in services:
        tag = 'to-' + info['name']
        clients.append({'id': state['users'][info['name']], 'flow': FLOW, 'email': info['name']})
        outbounds.append({'tag': tag, 'protocol': 'socks', 'settings': {'servers': [{
            'address': dial_host(info), 'port': info['port'],
            'users': [{'user': info['auth']['username'], 'pass': info['auth']['password']}]}]}})
        rules.append({'type': 'field', 'user': [info['name']], 'outboundTag': tag})
    return {
        'log': {'loglevel': 'warning', 'access': 'none'},
        'inbounds': [{
            'tag': 'vless', 'listen': '0.0.0.0', 'port': state['port'], 'protocol': 'vless',
            'settings': {'clients': clients, 'decryption': 'none'},
            'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
                'target': state['sni'] + ':443', 'serverNames': [state['sni']],
                'privateKey': state['private_key'], 'shortIds': [state['short_id']]}},
        }],
        'outbounds': outbounds,
        # Resolve domains on demand so a hostname pointing at a private address is blocked too.
        'routing': {'domainStrategy': 'IPOnDemand', 'rules': rules},
    }


def link(state, user_id, host, label=''):
    if ':' in host and not host.startswith('['):
        host = '[' + host + ']'
    query = '&'.join([
        'encryption=none', 'flow=' + FLOW, 'security=reality', 'sni=' + state['sni'], 'fp=chrome',
        'pbk=' + state['public_key'], 'sid=' + state['short_id'], 'type=tcp'])
    tail = '#' + quote(label, safe='') if label else ''
    return f'vless://{user_id}@{host}:{state["port"]}?{query}{tail}'


def unit_text():
    # systemd opens the root-only config and hands it over stdin; Xray itself runs unprivileged.
    return f'''[Unit]
Description=CM VLESS + REALITY entry (Xray) in front of GOST
After=network-online.target gost.service
Wants=network-online.target

[Service]
ExecStart={XRAY_BIN} run -config stdin:
StandardInput=file:{XRAY_CONFIG}
StandardOutput=journal
StandardError=journal
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
'''
