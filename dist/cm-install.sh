#!/usr/bin/env bash
set -euo pipefail
umask 077
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
cat > "$WORK/common.py" <<'CM_EMBED_COMMON_PY'
"""Shared paths and atomic file writes; no third-party packages."""
import json
import os
from pathlib import Path
import tempfile

CONFIG = Path('/etc/gost-auto/config.json')
SETTINGS = Path('/etc/cm/monitor.json')
TOKEN = Path('/etc/cm/query-token')
DATABASE = Path('/var/lib/cm/traffic.sqlite')
LEGACY_DATABASE = Path('/var/lib/gost-traffic/traffic.sqlite')
UNIT = Path('/etc/systemd/system/gost.service')


def read_json(path, default=None):
    if not path.exists() and default is not None:
        return default
    return json.loads(path.read_text(encoding='utf-8'))


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_json(path, data):
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + '\n')
CM_EMBED_COMMON_PY
cat > "$WORK/monitor.py" <<'CM_EMBED_MONITOR_PY'
"""GOST counters -> monthly SQLite totals -> read-only HTTP/HTTPS."""
import base64
import calendar
import datetime as dt
import hashlib
import hmac
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import re
import sqlite3
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit
import urllib.request

from common import DATABASE, SETTINGS, read_json

TZ = dt.timezone(dt.timedelta(hours=8))
METRIC = re.compile(r'^gost_service_transfer_(input|output)_bytes_total\{(.*)\}\s+(\S+)')
LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
MAX_RESPONSE = 8 * 1024 * 1024


def parse_metrics(text):
    process = None
    counters = {}
    for line in text.splitlines():
        if line.startswith('process_start_time_seconds '):
            process = line.split()[1]
        m = METRIC.match(line)
        if not m:
            continue
        labels = {k: json.loads('"' + v + '"') for k, v in LABEL.findall(m[2])}
        if 'service' not in labels:
            raise ValueError('流量指标缺少 service 标签')
        value = float(m[3])
        if not math.isfinite(value) or value < 0:
            raise ValueError('无效的流量计数')
        key = json.dumps([m[1], sorted(labels.items())], separators=(',', ':'))
        if key in counters:
            raise ValueError('重复的指标序列')
        counters[key] = (labels['service'], m[1], int(value))
    if process is None or not math.isfinite(float(process)):
        raise ValueError('缺少进程启动时间，无法可靠识别 GOST 重启')
    return process, counters


def fetch(settings):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(settings['metrics_url'], timeout=5) as r:
        data = r.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise ValueError('指标响应过大')
    return parse_metrics(data.decode('utf-8'))


def connect(path=DATABASE):
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, check_same_thread=False)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS baseline(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS monthly(
            month TEXT NOT NULL, ip TEXT NOT NULL, service TEXT NOT NULL,
            input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(month, ip, service));
        CREATE TABLE IF NOT EXISTS daily(
            day TEXT NOT NULL, ip TEXT NOT NULL, service TEXT NOT NULL,
            input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(day, ip, service));
    ''')
    return db


def save(db, settings, process, counters, now=None):
    now = now or dt.datetime.now(TZ)
    stamp, day = now.isoformat(timespec='seconds'), now.strftime('%Y-%m-%d')
    # Serializes command-line snapshots with the daemon's regular collection.
    with db:
        db.execute('BEGIN IMMEDIATE')
        meta = dict(db.execute('SELECT key,value FROM meta'))
        old = dict(db.execute('SELECT key,value FROM baseline'))
        initial = 'started_at' not in meta
        reset = meta.get('process') != process
        for key, (service, direction, value) in counters.items():
            entry = settings['services'].get(service)
            if not entry:
                continue
            ip = entry['ip']
            delta = 0 if initial else (value if reset or key not in old or value < old[key] else value - old[key])
            db.execute('INSERT OR IGNORE INTO daily(day,ip,service) VALUES (?,?,?)', (day, ip, service))
            db.execute('UPDATE daily SET ' + direction + '=' + direction + '+? WHERE day=? AND ip=? AND service=?',
                       (delta, day, ip, service))
        if reset:
            db.execute('DELETE FROM baseline')
        db.executemany('INSERT OR REPLACE INTO baseline VALUES (?,?)', ((k, v[2]) for k, v in counters.items()))
        values = [('process', process), ('last_success', stamp), ('last_error', '')]
        if initial:
            values.append(('started_at', stamp))
        elif reset:
            values.append(('last_reset', stamp + ' GOST 已重启，旧进程未采集尾量可能丢失'))
        db.executemany('INSERT OR REPLACE INTO meta VALUES (?,?)', values)


def collect(db, settings):
    try:
        process, counters = fetch(settings)
        save(db, settings, process, counters)
        return True
    except Exception as exc:
        message = dt.datetime.now(TZ).isoformat(timespec='seconds') + ' ' + type(exc).__name__ + ': ' + str(exc)
        with db:
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('last_error', message))
        print(message, flush=True)
        return False


def import_legacy(db, path):
    """Old data has no IP identity: retain it explicitly as unknown, never guess."""
    if not path.exists() or db.execute("SELECT 1 FROM meta WHERE key='legacy_imported'").fetchone():
        return
    old = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    try:
        columns = {r[1] for r in old.execute('PRAGMA table_info(monthly)')}
        if not {'month', 'service', 'input', 'output'} <= columns:
            raise ValueError('旧监控数据库格式不兼容，已保留原文件，停止自动导入')
        rows = old.execute('SELECT month,service,input,output FROM monthly').fetchall()
    finally:
        old.close()
    with db:
        for month, service, incoming, outgoing in rows:
            db.execute('INSERT INTO monthly VALUES (?,?,?,?,?) ON CONFLICT(month,ip,service) DO UPDATE SET input=input+excluded.input,output=output+excluded.output',
                       (month, 'unknown-legacy', service, incoming, outgoing))
        db.execute('INSERT INTO meta VALUES (?,?)', ('legacy_imported', str(path)))


def cycle_bounds(month, cycle_day):
    if not re.fullmatch(r'\d{4}-(0[1-9]|1[0-2])', month):
        raise ValueError('月份格式应为 YYYY-MM')
    if not 1 <= cycle_day <= 31:
        raise ValueError('周期起始日必须为 1..31')
    year, number = map(int, month.split('-'))
    start = dt.date(year, number, min(cycle_day, calendar.monthrange(year, number)[1]))
    year2, number2 = (year+1, 1) if number == 12 else (year, number+1)
    end = dt.date(year2, number2, min(cycle_day, calendar.monthrange(year2, number2)[1]))
    return start, end


def current_month(settings, now=None):
    today = (now or dt.datetime.now(TZ)).date()
    month = today.strftime('%Y-%m')
    start, _ = cycle_bounds(month, settings.get('cycle_day', 1))
    if today < start:
        month = (today.replace(day=1) - dt.timedelta(days=1)).strftime('%Y-%m')
    return month


def report(db, settings, month, ip=None):
    cycle_day = settings.get('cycle_day', 1)
    start, end = cycle_bounds(month, cycle_day)
    meta = dict(db.execute('SELECT key,value FROM meta'))
    combined = {}
    raw = db.execute('SELECT ip,service,SUM(input),SUM(output) FROM daily WHERE day>=? AND day<? GROUP BY ip,service',
                     (start.isoformat(), end.isoformat())).fetchall()
    legacy_warning = ''
    # Old monthly-only records cannot be split across arbitrary billing days.
    if cycle_day == 1:
        raw += db.execute('SELECT ip,service,input,output FROM monthly WHERE month=?', (month,)).fetchall()
    elif db.execute('SELECT 1 FROM monthly LIMIT 1').fetchone():
        legacy_warning = '旧整月记录无法拆分，未计入此周期；cm legacy 可单独查看。'
    for i, s, a, b in raw:
        values = combined.setdefault((i, s), [0, 0])
        values[0] += a
        values[1] += b
    rows = [dict(ip=i, service=s, input_bytes=a, output_bytes=b, total_bytes=a+b)
            for (i, s), (a, b) in sorted(combined.items())]
    seen = {(r['ip'], r['service']) for r in rows}
    if month == current_month(settings):
        for name, entry in settings['services'].items():
            if (entry['ip'], name) not in seen:
                rows.append(dict(ip=entry['ip'], service=name, input_bytes=0, output_bytes=0, total_bytes=0))
    if ip:
        rows = [r for r in rows if r['ip'] == ip]
    ips = {}
    for row in rows:
        total = ips.setdefault(row['ip'], dict(ip=row['ip'], input_bytes=0, output_bytes=0, total_bytes=0))
        for k in ('input_bytes', 'output_bytes', 'total_bytes'):
            total[k] += row[k]
    last = meta.get('last_success')
    stale = not last or (dt.datetime.now(TZ) - dt.datetime.fromisoformat(last)).total_seconds() > settings['interval'] * 2 + 10
    return dict(month=month, cycle_day=cycle_day, period_start=start.isoformat()+'T00:00:00+08:00',
                period_end=end.isoformat()+'T00:00:00+08:00', legacy_warning=legacy_warning,
                timezone='Asia/Shanghai', started_at=meta.get('started_at'), last_success=last,
                last_error=meta.get('last_error', ''), last_reset=meta.get('last_reset', ''), stale=stale,
                ips=list(ips.values()), services=rows, total_bytes=sum(r['total_bytes'] for r in rows))


def render(data):
    esc = html.escape
    rows = ''.join('<tr><td>' + esc(r['ip']) + '</td>' + ''.join('<td>%.4f</td>' % (r[k]/1024**3)
                   for k in ('input_bytes', 'output_bytes', 'total_bytes')) + '</tr>' for r in data['ips'])
    status = '采集延迟 / 已停止' if data['stale'] else '采集正常'
    return '''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>CM · GOST 流量</title>
<style>body{font:16px system-ui,sans-serif;background:#f4f6f8;color:#152c3c;margin:0;padding:24px}
main{max-width:960px;margin:auto}table{border-collapse:collapse;width:100%;background:white}
td,th{text-align:left;padding:12px;border-bottom:1px solid #e0e6eb}td:first-child{overflow-wrap:anywhere}
.scroll{overflow:auto}input,button{font:inherit;padding:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere}
small{color:#526474}h1{font-size:26px}</style><main><h1>CM · GOST 周期流量</h1>
<p>每月 ''' + str(data['cycle_day']) + ' 日开始：' + esc(data['period_start'][:10]) + ' 00:00 至 ' + esc(data['period_end'][:10]) + ''' 00:00（不含结束时刻）</p>
<form><label>周期起始月份 <input type="month" name="month" value="''' + esc(data['month']) + '''"></label><button>查询</button></form>
<p>''' + status + ' · 总计 %.4f GiB</p>' % (data['total_bytes']/1024**3) + '''
<div class="scroll"><table><tr><th>配置的出口 IP</th><th>接收 GiB</th><th>发送 GiB</th><th>合计 GiB</th></tr>''' + rows + '''</table></div>
<p><small>北京时间周期；刷新页面查看。原始指标方向不一定等于客户端上传/下载。
unknown-legacy 是旧版按端口统计、无法追溯 IP 的历史。这里只统计 GOST，不代表商家计费流量。</small></p><pre>''' + esc(json.dumps(
        {k: data[k] for k in ('started_at', 'last_success', 'last_error', 'last_reset', 'legacy_warning')}, ensure_ascii=False, indent=2)) + '</pre></main></html>'


def authorized(header, token_hash):
    try:
        kind, value = header.split(' ', 1)
        if kind.lower() == 'basic':
            user, token = base64.b64decode(value, validate=True).decode().split(':', 1)
            if user != 'cm':
                return False
        elif kind.lower() == 'bearer':
            token = value
        else:
            return False
        return hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), token_hash)
    except (ValueError, UnicodeError):
        return False


def make_server(settings, db):
    db_lock = threading.RLock()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if settings['listen'] not in ('127.0.0.1', '::1') and not authorized(self.headers.get('Authorization', ''), settings['token_hash']):
                self.send_response(401)
                self.send_header('WWW-Authenticate', 'Basic realm="CM"')
                self.end_headers()
                return
            url = urlsplit(self.path)
            if url.path not in ('/', '/api/traffic'):
                self.send_error(404)
                return
            args = parse_qs(url.query)
            month = args.get('month', [current_month(settings)])[0]
            try:
                with db_lock:
                    data = report(db, settings, month, args.get('ip', [None])[0])
            except ValueError:
                self.send_error(400, 'Expected month in YYYY-MM format')
                return
            is_json = url.path == '/api/traffic'
            body = (json.dumps(data, ensure_ascii=False, indent=2) if is_json else render(data)).encode()
            self.send_response(200)
            self.send_header('Content-Type', ('application/json' if is_json else 'text/html') + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)

    context = None
    if settings['listen'] != '127.0.0.1':
        if not settings.get('token_hash'):
            raise ValueError('对外查询必须配置令牌')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(settings['cert'], settings['key'])

    class Server(HTTPServer):
        def get_request(self):
            conn, address = super().get_request()
            conn.settimeout(2)
            if context:
                try:
                    conn = context.wrap_socket(conn, server_side=True)
                except Exception:
                    conn.close()
                    raise
            return conn, address

        def handle_error(self, request, address):
            # Do not log clients' headers or request data.
            pass

    server = Server((settings['listen'], settings['port']), Handler)
    server.timeout = 1
    server.db_lock = db_lock
    return server


def main():
    settings = read_json(SETTINGS)
    db = connect()
    server = make_server(settings, db)
    # One bounded query thread: slow HTTP clients cannot delay collection.
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        with server.db_lock:
            collect(db, settings)
        time.sleep(settings['interval'])


if __name__ == '__main__':
    main()
CM_EMBED_MONITOR_PY
cat > "$WORK/vless.py" <<'CM_EMBED_VLESS_PY'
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
CM_EMBED_VLESS_PY
cat > "$WORK/cm.py" <<'CM_EMBED_CM_PY'
#!/usr/bin/env python3
"""CM: small interactive manager for the user's single-process GOST setup."""
import argparse
import copy
import datetime as dt
import getpass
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
from urllib.parse import quote
import urllib.request
import zipfile

from common import CONFIG, SETTINGS, TOKEN, UNIT, LEGACY_DATABASE, atomic_write, read_json, write_json
import monitor
import vless

VERSION = '0.2.0'
GOST_VERSION = '3.3.0'
DIGESTS = {
    'amd64': '676fb7f78d267b6ae73df719c0c7f2b565dde7147da935cfafbc1e1da558b6d5',
    'arm64': 'd03699e3f385d4ff5dad68046712adfcc7515325a064d2ab046e0bece30f8f8f',
}
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}
DEPLOY_CHOICES = '''部署方式：
 1. 一键部署：SOCKS5 + VLESS（已有 SOCKS5 的只补上 VLESS）
 2. 只部署 SOCKS5
 3. 只部署 VLESS（SOCKS5 只在本机监听，对外只有 VLESS）'''
DEPLOY_MODES = {'1': 'all', '2': 'socks5', '3': 'vless'}


def run(args, check=True, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=60)
    if check and result.returncode:
        # Configuration and curl errors can contain credentials. Never echo stderr.
        raise RuntimeError('命令失败：' + ' '.join(args[:2]) + '；请检查服务状态或网络')
    return result.stdout.strip()


def active(name):
    return run(['systemctl', 'is-active', name], check=False) == 'active'


def download(url, target):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=60) as response, target.open('wb') as out:
        shutil.copyfileobj(response, out)


def ensure_gost():
    binary = shutil.which('gost')
    if not binary:
        arch = ARCH.get(platform.machine())
        if arch is None:
            raise RuntimeError('自动安装只支持 amd64/arm64；请先手动安装 GOST 3')
        print('未找到 GOST，下载并校验 GOST ' + GOST_VERSION)
        url = f'https://github.com/go-gost/gost/releases/download/v{GOST_VERSION}/gost_{GOST_VERSION}_linux_{arch}.tar.gz'
        with tempfile.TemporaryDirectory(prefix='cm-gost-') as folder:
            archive = Path(folder, 'gost.tar.gz')
            download(url, archive)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGESTS[arch]:
                raise RuntimeError('GOST SHA256 校验失败，未安装')
            with tarfile.open(archive) as tar:
                member = tar.getmember('gost')
                if not member.isfile():
                    raise RuntimeError('发行包不是普通二进制文件')
                with tar.extractfile(member) as src, open('/usr/local/bin/gost.cm-new', 'wb') as out:
                    shutil.copyfileobj(src, out)
            os.chmod('/usr/local/bin/gost.cm-new', 0o755)
            os.replace('/usr/local/bin/gost.cm-new', '/usr/local/bin/gost')
        binary = '/usr/local/bin/gost'
    version = run([binary, '-V'])
    if not re.search(r'\bv?3\.', version):
        raise RuntimeError('已有 GOST 不是 3.x，保留原程序；请先处理版本兼容性')
    return binary, version


def service_info(service):
    try:
        if service['handler']['type'] != 'socks5' or service['listener']['type'] != 'tcp':
            return None
        ip = str(ipaddress.ip_address(service['metadata']['interface']))
        host, port = service['addr'].rsplit(':', 1)
        port = int(port)
        if not 1 <= port <= 65535:
            return None
        auth = service['handler']['auth']
        if not isinstance(auth['username'], str) or not isinstance(auth['password'], str):
            return None
        return dict(name=service['name'], ip=ip, host=host.strip('[]'), port=port, auth=auth)
    except (KeyError, TypeError, ValueError):
        return None


def mapping(config):
    found = {}
    names = set()
    for service in config.get('services', []):
        name = service['name']
        if name in names:
            raise ValueError('配置中服务名称重复：' + name)
        names.add(name)
        info = service_info(service)
        if info:
            found[name] = {'ip': info['ip'], 'port': info['port']}
    return found


def scan():
    devices = json.loads(run(['ip', '-j', 'addr', 'show']))
    addresses = []
    for device in devices:
        for entry in device.get('addr_info', []):
            ip = ipaddress.ip_address(entry['local'])
            flags = set(entry.get('flags', []))
            if any(entry.get(f) or f in flags for f in ('temporary', 'tentative', 'dadfailed', 'deprecated')):
                continue
            if entry.get('preferred_life_time') == 0 or entry.get('scope') != 'global':
                continue
            if ip.version == 6 and (not ip.is_global or ip not in ipaddress.ip_network('2000::/3')):
                continue
            addresses.append(dict(ip=str(ip), interface=device['ifname'], family=ip.version))
    return sorted(addresses, key=lambda x: (x['family'], int(ipaddress.ip_address(x['ip']))))


def source4(addresses):
    try:
        route = json.loads(run(['ip', '-j', '-4', 'route', 'get', '1.1.1.1']))[0]
        candidate = route.get('prefsrc') or route.get('src')
        if any(a['ip'] == candidate for a in addresses):
            return candidate
    except (RuntimeError, ValueError, IndexError):
        pass
    return next((a['ip'] for a in addresses if a['family'] == 4), None)


def public_ip():
    try:
        value = run(['curl', '--noproxy', '*', '-4', '-fsS', '--connect-timeout', '5', '--max-time', '10', 'https://api.ipify.org'])
        return str(ipaddress.IPv4Address(value))
    except (RuntimeError, ValueError):
        return ''


def occupied_ports():
    return {int(m[1]) for line in run(['ss', '-H', '-ltn']).splitlines()
            if len(line.split()) > 3 and (m := re.search(r':(\d+)$', line.split()[3]))}


def ensure_metrics(config):
    metrics = {'addr': '127.0.0.1:19090', 'path': '/metrics'}
    if 'metrics' in config and config['metrics'] != metrics:
        raise ValueError('已有不同的 metrics 配置，未覆盖；CM 需要 127.0.0.1:19090/metrics')
    config['metrics'] = metrics


def wait_metrics(settings):
    for _ in range(15):
        try:
            monitor.fetch(settings)
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError('GOST 指标接口未就绪，无法启用可靠采集')


def backup_file(path, folder):
    if path.exists():
        shutil.copy2(path, folder / path.name)


def restore(path, old):
    if old is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, old, 0o644 if path.suffix == '.service' else 0o600)


def apply_config(config, binary=None):
    binary = binary or ensure_gost()[0]
    ensure_metrics(config)
    new_mapping = mapping(config)
    settings = read_json(SETTINGS)
    vless_on = bool(vless_state().get('enabled'))
    paths = (CONFIG, SETTINGS, UNIT) + ((vless.STATE, vless.XRAY_CONFIG) if vless_on else ())
    old = {p: p.read_text() if p.exists() else None for p in paths}
    gost_running, monitor_running = active('gost'), active('cm-monitor')
    xray_running = vless_on and active(vless.SERVICE)
    existing_command = run(['systemctl', 'show', 'gost', '-p', 'ExecStart', '--value'], check=False)
    if existing_command and str(CONFIG) not in existing_command:
        raise RuntimeError('已有 gost.service 使用另一份配置。未接管，请先迁移到 /etc/gost-auto/config.json')
    folder = Path('/etc/cm/backups') / (dt.datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(3))
    folder.mkdir(parents=True, mode=0o700)
    for path in old:
        backup_file(path, folder)
    try:
        run(['systemctl', 'stop', 'cm-monitor'], check=False)
        if CONFIG.exists() and gost_running:
            db = monitor.connect()
            try:
                monitor.collect(db, settings)
            finally:
                db.close()
        settings['services'] = new_mapping
        write_json(CONFIG, config)
        write_json(SETTINGS, settings)
        # systemd quotes executable paths; no shell is used here.
        if any(c in binary for c in ('"', '\n', '\\', '%')):
            raise ValueError('GOST 路径包含不支持的字符')
        atomic_write(UNIT, f'''[Unit]
Description=CM GOST SOCKS5 proxies
After=network-online.target
Wants=network-online.target

[Service]
ExecStart="{binary}" -C {CONFIG}
Restart=always
RestartSec=5
LimitNOFILE=65535
UMask=0077

[Install]
WantedBy=multi-user.target
''', 0o644)
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'restart', 'gost'])
        wait_metrics(settings)
        run(['systemctl', 'restart', 'cm-monitor'])
        time.sleep(1)
        if not active('cm-monitor'):
            raise RuntimeError('监控服务启动失败')
        if vless_on:
            # Proxies added/removed/re-credentialed: VLESS users and their SOCKS5 hops follow.
            write_vless(config, vless_state())
        run(['systemctl', 'enable', 'gost', 'cm-monitor'])
    except Exception:
        for path, content in old.items():
            restore(path, content)
        run(['systemctl', 'daemon-reload'], check=False)
        run(['systemctl', 'restart' if gost_running else 'stop', 'gost'], check=False)
        if monitor_running:
            run(['systemctl', 'restart', 'cm-monitor'], check=False)
        if vless_on:
            run(['systemctl', 'restart' if xray_running else 'stop', vless.SERVICE], check=False)
        raise
    print('配置已应用；原文件备份：' + str(folder))


def bootstrap():
    binary, version = ensure_gost()
    print(version)
    if not SETTINGS.exists():
        settings = dict(metrics_url='http://127.0.0.1:19090/metrics', interval=60,
                        listen='127.0.0.1', port=19091, services={}, public_ip=public_ip(), cycle_day=1)
        write_json(SETTINGS, settings)
    legacy_enabled = run(['systemctl', 'is-enabled', 'gost-traffic'], check=False) == 'enabled'
    legacy_active = active('gost-traffic')
    if LEGACY_DATABASE.exists():
        run(['systemctl', 'stop', 'gost-traffic'], check=False)
        db = monitor.connect()
        try:
            monitor.import_legacy(db, LEGACY_DATABASE.resolve())
        except Exception:
            if legacy_active:
                run(['systemctl', 'start', 'gost-traffic'], check=False)
            raise
        finally:
            db.close()
    try:
        config = read_json(CONFIG, {'services': []})
        apply_config(config, binary)
    except Exception:
        if legacy_active:
            run(['systemctl', 'start', 'gost-traffic'], check=False)
        raise
    if legacy_enabled or legacy_active:
        run(['systemctl', 'disable', '--now', 'gost-traffic'], check=False)
    print('CM 已就绪。输入 cm 打开面板；首次使用选择“生成代理”。')


def pick(config, selector):
    matches = [s for s in config.get('services', []) if (i := service_info(s)) and
               selector in (i['name'], i['ip'], str(i['port']))]
    if len(matches) != 1:
        raise ValueError('请用唯一的服务名或端口选择；该条件匹配 %d 个服务' % len(matches))
    return matches[0]


def endpoint(info, settings):
    host = info['host']
    if host in ('0.0.0.0', '::', ''):
        host = settings.get('public_ip') or '<服务器公网IPv4>'
    if ':' in host:
        host = '[' + host + ']'
    return f'{host}:{info["port"]}'


def show(selector=None, reveal=False):
    config, settings = read_json(CONFIG), read_json(SETTINGS)
    services = [pick(config, selector)] if selector else config.get('services', [])
    for service in services:
        info = service_info(service)
        if not info:
            continue
        entry = endpoint(info, settings) + ('（只在本机，经 VLESS 连）' if vless.is_local(info) else '')
        print(f'{info["name"]} | 入口 {entry} | 出口 {info["ip"]} | 用户 {info["auth"]["username"]}')
        if reveal:
            auth = info['auth']
            print('socks5://' + quote(auth['username'], safe='') + ':' + quote(auth['password'], safe='') + '@' + endpoint(info, settings))
        else:
            print('密码：******（cm show 选择器 --reveal 显示完整链接）')


def credentials(shared=False):
    if shared:
        user = input('用户名：').strip()
        password = getpass.getpass('密码（不回显）：')
        if not user or not password:
            raise ValueError('用户名和密码不能为空')
        return {'username': user, 'password': password}
    return {'username': 'u' + secrets.token_hex(4), 'password': secrets.token_urlsafe(18)}


def generate(args):
    config = read_json(CONFIG)
    addresses = scan()
    v4 = source4(addresses)
    targets = ([v4] if v4 else []) + [a['ip'] for a in addresses if a['family'] == 6]
    if not targets:
        raise ValueError('没有可用的本机地址')
    managed = [s for s in config.get('services', []) if service_info(s)]
    existing = {service_info(s)['ip']: s for s in managed}
    # Default adds missing IPv6 and preserves every existing proxy.
    keep = [s for s in config.get('services', []) if not service_info(s) or not args.reset]
    if args.reset and args.v4 == 'keep' and v4 in existing:
        keep.append(existing[v4])
    used = occupied_ports()
    if args.reset:
        used -= {service_info(s)['port'] for s in managed}
    used |= {service_info(s)['port'] for s in keep if service_info(s)}
    used |= {19090, read_json(SETTINGS)['port']} | vless_ports()
    shared = credentials(True) if args.shared else None
    for ip in targets:
        if any(service_info(s) and service_info(s)['ip'] == ip for s in keep):
            continue
        is4 = ipaddress.ip_address(ip).version == 4
        random_port = args.v4 == 'random' if is4 else args.v6 == 'random'
        if random_port:
            candidates = [p for p in range(20000, 60001) if p not in used]
            if not candidates:
                raise ValueError('没有可用端口')
            port = secrets.choice(candidates)
        elif is4:
            port = 41101
            if port in used:
                raise ValueError('固定端口 41101 被占用，请选择随机端口或先修改配置')
        else:
            port = next((p for p in range(41121, 65536) if p not in used), None)
            if port is None:
                raise ValueError('没有可用端口')
        used.add(port)
        if args.entry == 'local':
            listen = '127.0.0.1'
        else:
            listen = '0.0.0.0' if is4 or args.entry == 'ipv4' else '[' + ip + ']'
        family = 'ipv4' if is4 else 'ipv6'
        # Stable identity survives port edits; regenerated proxies get a new ID.
        keep.append(dict(name='cm-' + secrets.token_hex(6), addr=f'{listen}:{port}',
                         handler={'type': 'socks5', 'auth': shared or credentials()}, listener={'type': 'tcp'},
                         metadata={'interface': ip}, resolver='cm-' + family))
    config['services'] = keep
    resolvers = config.setdefault('resolvers', [])
    for family in ('ipv4', 'ipv6'):
        if not any(r['name'] == 'cm-' + family for r in resolvers):
            resolvers.append(dict(name='cm-' + family, nameservers=[
                {'addr': '1.1.1.1:53', 'only': family}, {'addr': '8.8.8.8:53', 'only': family}]))
    apply_config(config)
    show(reveal=False)
    print('代理尚未验证外网连通性；执行 cm test。完整连接地址：cm links')


def edit(args):
    config = read_json(CONFIG)
    service = pick(config, args.selector)
    before = service_info(service)
    ip = str(ipaddress.ip_address(args.source)) if args.source else before['ip']
    if ip not in {a['ip'] for a in scan()}:
        raise ValueError('出口 IP 不在服务器现有可用地址中')
    if ipaddress.ip_address(ip).version != ipaddress.ip_address(before['ip']).version:
        raise ValueError('不能跨 IPv4/IPv6 修改，请重新生成相应代理')
    port = args.port or before['port']
    if not 1 <= port <= 65535:
        raise ValueError('端口必须为 1..65535')
    if port != before['port'] and (port in occupied_ports() or port in {19090, read_json(SETTINGS)['port']} | vless_ports()):
        raise ValueError('端口已占用，或是监控、VLESS 用的端口')
    host = before['host']
    if args.entry == 'ipv4':
        host = '0.0.0.0'
    elif args.entry == 'local':
        host = '127.0.0.1'
    elif args.entry == 'ipv6' or ':' in host:
        if ipaddress.ip_address(ip).version != 6:
            raise ValueError('IPv6 入口需要 IPv6 出口服务')
        host = ip
    service['addr'] = ('[' + host + ']' if ':' in host else host) + ':' + str(port)
    service['metadata']['interface'] = ip
    if args.username:
        service['handler']['auth']['username'] = args.username
    if args.password:
        password = getpass.getpass('新密码（不回显）：')
        if not password:
            raise ValueError('密码不能为空')
        service['handler']['auth']['password'] = password
    apply_config(config)


def test_proxies(selector=None):
    config = read_json(CONFIG)
    services = [pick(config, selector)] if selector else config.get('services', [])
    for service in services:
        i = service_info(service)
        if not i:
            continue
        host = '127.0.0.1' if i['host'] in ('0.0.0.0', '') else i['host']
        host = '[' + host + ']' if ':' in host else host
        # curl reads credentials from stdin, never process arguments.
        auth = i['auth']['username'] + ':' + i['auth']['password']
        if any(ch in auth for ch in ('\n', '\r', '\x00')):
            print(i['name'] + '：凭据含换行，跳过测试')
            continue
        escaped = auth.replace('\\', '\\\\').replace('"', '\\"')
        endpoint_url = 'https://api6.ipify.org' if ':' in i['ip'] else 'https://api.ipify.org'
        try:
            actual = run(['curl', '--config', '-', '--noproxy', '', '-fsS', '--connect-timeout', '5', '--max-time', '15',
                          '--proxy', f'socks5h://{host}:{i["port"]}', endpoint_url], data=f'proxy-user = "{escaped}"\n')
            actual = str(ipaddress.ip_address(actual))
            verdict = '出口匹配' if actual == i['ip'] else '连通，但公网出口与配置 IP 不同（可能经过 NAT）'
            print(f'{i["name"]} {i["ip"]} -> {actual}：{verdict}')
        except (RuntimeError, ValueError):
            print(i['name'] + '：验证失败，请检查地址、路由、防火墙和上游网络')


def infos(config):
    return [i for s in config.get('services', []) if (i := service_info(s))]


def vless_state():
    # Read directly (not via read_json) so it stays independent of the GOST config helpers.
    return json.loads(vless.STATE.read_text(encoding='utf-8')) if vless.STATE.exists() else {}


def vless_ports():
    port = vless_state().get('port')
    return {port} if port else set()


def ensure_xray():
    binary = vless.XRAY_BIN
    if binary.exists() and vless.XRAY_VERSION in run([str(binary), 'version'], check=False).split('\n', 1)[0]:
        return str(binary)
    arch = ARCH.get(platform.machine())
    if arch is None:
        raise RuntimeError('自动安装 Xray 只支持 amd64/arm64')
    name, digest = vless.ASSETS[arch]
    print('下载并校验 Xray ' + vless.XRAY_VERSION)
    with tempfile.TemporaryDirectory(prefix='cm-xray-') as folder:
        archive = Path(folder, name)
        download(vless.asset_url(name), archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
            raise RuntimeError('Xray SHA256 校验失败，未安装')
        with zipfile.ZipFile(archive) as z:
            if 'xray' not in z.namelist():
                raise RuntimeError('Xray 发行包里没有 xray 程序')
            member = z.getinfo('xray')
            if member.is_dir():
                raise RuntimeError('Xray 发行包不是普通二进制文件')
            temp = binary.with_name(binary.name + '.cm-new')
            with z.open(member) as src, open(temp, 'wb') as out:
                shutil.copyfileobj(src, out)
        os.chmod(temp, 0o755)
        os.replace(temp, binary)
    return str(binary)


def write_vless(config, state):
    """Write the Xray config for the current proxies, check it, then restart the entry."""
    services = infos(config)
    if not services:
        raise ValueError('VLESS 开着，却没有 SOCKS5 代理能出去；要删最后一条代理，先 cm vless off')
    binary = ensure_xray()  # also upgrades Xray when a newer CM pins a newer version
    vless.sync_users(state, services)
    server_ips = [a['ip'] for a in scan()] + [read_json(SETTINGS).get('public_ip', '')]
    atomic_write(vless.XRAY_CONFIG, json.dumps(vless.build(state, services, server_ips), ensure_ascii=False, indent=2) + '\n')
    try:
        run([binary, 'run', '-test', '-config', str(vless.XRAY_CONFIG)])
    except RuntimeError:
        raise RuntimeError('Xray 配置检查没通过，没有生效') from None
    write_json(vless.STATE, state)
    run(['systemctl', 'restart', vless.SERVICE])
    time.sleep(1)
    if not active(vless.SERVICE):
        raise RuntimeError('VLESS 服务没起来；看原因：journalctl -u cm-xray -n 30 --no-pager')


def vless_change(state, config, unit=False):
    """Apply a VLESS change; on failure put files and the service back as they were."""
    paths = (vless.STATE, vless.XRAY_CONFIG) + ((vless.XRAY_UNIT,) if unit else ())
    old = {p: p.read_text() if p.exists() else None for p in paths}
    running = active(vless.SERVICE)
    try:
        if unit:
            atomic_write(vless.XRAY_UNIT, vless.unit_text(), 0o644)
            run(['systemctl', 'daemon-reload'])
        write_vless(config, state)
        run(['systemctl', 'enable', vless.SERVICE])
    except Exception:
        for path, content in old.items():
            restore(path, content)
        run(['systemctl', 'daemon-reload'], check=False)
        run(['systemctl', 'restart' if running else 'stop', vless.SERVICE], check=False)
        raise


def vless_setup(port=None, sni=None):
    config = read_json(CONFIG, {'services': []})
    services = infos(config)
    if not services:
        raise ValueError('还没有 SOCKS5 代理，VLESS 没有出口：先选 4 生成代理，或运行 cm deploy --mode vless')
    binary = ensure_xray()
    state = vless_state()
    if not state.get('private_key'):
        state['private_key'], state['public_key'] = vless.parse_keys(run([binary, 'x25519']))
    state.setdefault('short_id', secrets.token_hex(8))
    new_port = port or state.get('port') or vless.DEFAULT_PORT
    if not 1 <= new_port <= 65535:
        raise ValueError('端口必须为 1..65535')
    reserved = {i['port'] for i in services} | {19090, read_json(SETTINGS)['port']}
    ours = new_port == state.get('port') and active(vless.SERVICE)
    if new_port in reserved or (not ours and new_port in occupied_ports()):
        raise ValueError(f'端口 {new_port} 已被占用（可能是网站或别的程序）；换一个：cm vless setup --port 8443')
    new_sni = vless.check_sni(sni or state.get('sni') or vless.DEFAULT_SNI)
    if new_sni != state.get('sni'):
        print('检查伪装站 ' + new_sni + ' …')
        vless.check_target(new_sni)
    state.update(port=new_port, sni=new_sni, enabled=True)
    vless_change(state, config, unit=True)
    print(f'VLESS 已开启：入口 TCP {new_port}，伪装站 {new_sni}。')
    vless_links()
    print(f'请在云安全组 / 防火墙放行 TCP {new_port}；脚本不改防火墙。')
    public = [i for i in services if not vless.is_local(i)]
    if public:
        print(f'还有 {len(public)} 条 SOCKS5 对外开着。客户端都换成 VLESS 后，可用 cm edit 选择器 --entry local 改成只在本机。')


def vless_links(selector=None):
    state = vless_state()
    if not state.get('enabled'):
        raise ValueError('VLESS 还没开启：cm vless setup')
    config, settings = read_json(CONFIG), read_json(SETTINGS)
    services = [service_info(pick(config, selector))] if selector else infos(config)
    host = settings.get('public_ip') or '<服务器公网IPv4>'
    for info in services:
        user_id = state.get('users', {}).get(info['name'])
        if not user_id:
            print(info['name'] + '：还没加进 VLESS，运行 cm vless setup')
            continue
        print(f'{info["name"]} | 出口 {info["ip"]}')
        print(vless.link(state, user_id, host, f'{info["name"]} {info["ip"]}'))
    if not settings.get('public_ip'):
        print('没探测到公网 IPv4：cm public-ip 服务器IP 设好后再看链接')


def vless_status():
    state = vless_state()
    if not state.get('private_key'):
        print('VLESS：未部署（cm vless setup，或 cm deploy）')
        return
    host = read_json(SETTINGS).get('public_ip') or '<服务器公网IPv4>'
    service = run(['systemctl', 'is-active', vless.SERVICE], check=False) if state.get('enabled') else '已停用'
    print(f'VLESS：{service} | 入口 {host}:{state.get("port")} | 伪装站 {state.get("sni")} | 用户 {len(state.get("users", {}))} 个')
    print(f'公钥 pbk：{state["public_key"]} | shortId：{state["short_id"]}')
    if state.get('enabled'):
        try:
            vless.check_target(state['sni'])
            print(f'伪装站 {state["sni"]}：正常')
        except ValueError as exc:
            # REALITY needs the camouflage site reachable from here, or every connection fails.
            print(f'伪装站有问题：{exc}；VLESS 可能连不上')
    print('完整链接里有 UUID（相当于密码）：cm vless links')


def vless_pick(texts):
    """Try the candidates from scan-sni.py (run on your own computer) and switch to the best one."""
    state = vless_state()
    if not state.get('enabled'):
        raise ValueError('VLESS 还没开启：先 cm vless setup')
    if not texts:
        host = read_json(SETTINGS).get('public_ip') or '服务器IP'
        print('先在自己电脑上扫描（官方建议别在服务器上扫）：')
        print('  python scan-sni.py ' + host)
        print('它会打出一行 cm vless pick …，贴回这里运行。scan-sni.py 在仓库根目录。')
        return
    try:
        candidates = [vless.parse_candidate(t) for t in texts]
    except ValueError:
        raise ValueError('候选格式是 IP=域名（scan-sni.py 打出来的那一行原样贴过来）') from None
    print(f'从这台服务器逐个检查 {len(candidates)} 个候选…')
    results = []
    for ip, domain in candidates:
        r = vless.probe_candidate(ip, domain)
        results.append(r)
        print(f'  {domain:40} ' + (f'可用  {r["ms"]} ms  {r["issuer"]}' if r['ok'] else '不用：' + r['reason']))
    best = vless.best_candidate(results)
    if not best:
        print(f'都不合格，伪装站保持 {state.get("sni")} 不变。')
        return
    if best['domain'] == state.get('sni'):
        print(f'现在用的 {best["domain"]} 就是最合适的，不用换。')
        return
    print(f'选中 {best["domain"]}（{best["ip"] or "按 DNS"}，{best["ms"]} ms，{best["issuer"]}）。')
    print('换伪装站后链接里的 sni 会变，客户端要重新导入下面的新链接。')
    vless_setup(sni=best['domain'])
    print(f'这个站以后打不开了，VLESS 也会连不上；到时换回：cm vless setup --sni {vless.DEFAULT_SNI}')


def vless_rotate(selector):
    state = vless_state()
    if not state.get('enabled'):
        raise ValueError('VLESS 还没开启：cm vless setup')
    config = read_json(CONFIG)
    name = service_info(pick(config, selector))['name']
    state.setdefault('users', {})[name] = vless.new_id()
    vless_change(state, config)
    print('已换新 UUID，旧链接马上失效：')
    vless_links(name)


def vless_off():
    state = vless_state()
    if not state.get('private_key'):
        print('VLESS 没有部署')
        return
    run(['systemctl', 'disable', '--now', vless.SERVICE], check=False)
    state['enabled'] = False
    write_json(vless.STATE, state)
    print('VLESS 已停用；密钥和 UUID 都留着，cm vless setup 重新开启后链接不变。')
    local = [i for i in infos(read_json(CONFIG, {'services': []})) if vless.is_local(i)]
    if local:
        print(f'注意：{len(local)} 条 SOCKS5 只在本机监听，现在外面连不上；要对外用：cm edit 选择器 --entry ipv4')


def deploy(mode, yes=False):
    """all: SOCKS5 + VLESS; socks5: SOCKS5 only; vless: SOCKS5 kept on 127.0.0.1, only VLESS is public."""
    config = read_json(CONFIG, {'services': []})
    managed = infos(config)
    if not managed:
        print('还没有代理：按本机现有 IP 生成' + ('（只在本机监听，经 VLESS 出去）' if mode == 'vless' else ''))
        generate(parser().parse_args(['generate'] + (['--entry', 'local'] if mode == 'vless' else [])))
        if mode != 'socks5':
            vless_setup()
        return
    public = [i for i in managed if not vless.is_local(i)]
    if mode == 'vless' and public:
        print(f'只部署 VLESS：已有 {len(public)} 条 SOCKS5 对外开着，会改成只在本机监听，外面只能经 VLESS 连。')
        print('还在直接用 SOCKS5 的客户端会断开。只想补上 VLESS、SOCKS5 照旧，请选一键部署（--mode all）。')
        if not yes:
            if not sys.stdin.isatty():
                raise ValueError('需要确认：确认无误后加 --yes 再运行')
            if input('确认改成只在本机？输入 yes：').strip() != 'yes':
                raise ValueError('已取消，没有改动')
    if mode in ('socks5', 'all'):
        print(f'已有 {len(managed)} 条 SOCKS5 代理，保持不变（新 IP 用 cm generate 补充）。')
    if mode == 'socks5':
        return
    # VLESS first: if it can't come up, the existing SOCKS5 stays reachable.
    vless_setup()
    if mode == 'vless' and public:
        names = {i['name'] for i in public}
        for service in config['services']:
            if service.get('name') in names:
                service['addr'] = '127.0.0.1:' + str(service_info(service)['port'])
        apply_config(config)
        print(f'{len(public)} 条 SOCKS5 已改成只在本机监听；VLESS 链接不变。')


def traffic(month=None, ip=None):
    settings = read_json(SETTINGS)
    db = monitor.connect()
    try:
        data = monitor.report(db, settings, month or monitor.current_month(settings), ip)
    finally:
        db.close()
    print(f'每月 {data["cycle_day"]} 日开始（北京时间） | 合计 {data["total_bytes"]/1024**3:.4f} GiB')
    print(f'周期：{data["period_start"][:10]} 00:00 至 {data["period_end"][:10]} 00:00（不含结束时刻）')
    print('配置的出口 IP                          接收 GiB      发送 GiB      合计 GiB')
    for row in data['ips']:
        print(f'{row["ip"]:38} {row["input_bytes"]/1024**3:12.4f} {row["output_bytes"]/1024**3:12.4f} {row["total_bytes"]/1024**3:12.4f}')
    print('最后采集：', data['last_success'], '；状态：', '延迟/停止' if data['stale'] else '正常')
    if data['last_error']:
        print('采集错误：', data['last_error'])
    if data['last_reset']:
        print(data['last_reset'])
    if data['legacy_warning']:
        print(data['legacy_warning'])


def configure_cycle(day):
    settings = read_json(SETTINGS)
    if day is None:
        print('当前周期起始日：每月 %d 日' % settings.get('cycle_day', 1))
        return
    if not 1 <= day <= 31:
        raise ValueError('请输入 1..31；小月没有该日期时取当月最后一天')
    old = copy.deepcopy(settings)
    settings.update(cycle_day=day, cycle_configured=True)
    write_json(SETTINGS, settings)
    try:
        run(['systemctl', 'restart', 'cm-monitor'])
        time.sleep(1)
        if not active('cm-monitor'):
            raise RuntimeError('监控启动失败')
    except Exception:
        write_json(SETTINGS, old)
        run(['systemctl', 'restart', 'cm-monitor'], check=False)
        raise
    print('已设置每月 %d 日开始；已有每日数据按新周期重新汇总，不重启 GOST。' % day)


def legacy():
    db = monitor.connect()
    try:
        print('旧版整月记录（不能准确拆分到自定义周期）：')
        for month, ip, count in db.execute('SELECT month,ip,SUM(input+output) FROM monthly GROUP BY month,ip ORDER BY month,ip'):
            print(f'{month} {ip} {count/1024**3:.4f} GiB')
    finally:
        db.close()


def query_info(reveal=False):
    s = read_json(SETTINGS)
    if s['listen'] == '127.0.0.1':
        host = s.get('public_ip') or '服务器IP'
        print(f'在你电脑运行：ssh -N -L {s["port"]}:127.0.0.1:{s["port"]} root@{host}')
        print(f'网页：http://127.0.0.1:{s["port"]}/')
        print(f'JSON：http://127.0.0.1:{s["port"]}/api/traffic?month=2026-10&ip=出口IP')
    else:
        print(f'网页：https://{s["hostname"]}:{s["port"]}/')
        print(f'JSON：https://{s["hostname"]}:{s["port"]}/api/traffic?month=YYYY-MM&ip=出口IP')
        print('用户名：cm；密码：' + (TOKEN.read_text().strip() if reveal else '运行 cm query --reveal 查看'))
        print('API 支持 Authorization: Bearer <同一密码>；不会公开代理账号密码。')


def configure_web(args):
    old = read_json(SETTINGS)
    new = copy.deepcopy(old)
    if not 1024 <= args.port <= 65535 or args.port == 19090:
        raise ValueError('查询端口需为 1024..65535，且不能为 19090')
    if args.port != old['port'] and args.port in occupied_ports():
        raise ValueError('查询端口已被占用')
    new['port'] = args.port
    if args.public:
        if not args.cert or not args.key or not args.hostname:
            raise ValueError('对外查询需要 --hostname 域名 --cert 证书 --key 私钥')
        if not re.fullmatch(r'[A-Za-z0-9.-]+', args.hostname):
            raise ValueError('域名格式错误')
        cert, key = Path(args.cert).resolve(), Path(args.key).resolve()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        tls_dir = Path('/etc/cm/tls')
        tls_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Versioned files make settings rollback preserve the previous certificate.
        tag = secrets.token_hex(6)
        cert_out, key_out = tls_dir / (tag + '.crt'), tls_dir / (tag + '.key')
        atomic_write(cert_out, cert.read_text())
        atomic_write(key_out, key.read_text())
        token = TOKEN.read_text().strip() if TOKEN.exists() else secrets.token_urlsafe(24)
        atomic_write(TOKEN, token + '\n')
        new.update(listen='0.0.0.0', hostname=args.hostname, cert=str(cert_out), key=str(key_out),
                   token_hash=hashlib.sha256(token.encode()).hexdigest())
    else:
        new['listen'] = '127.0.0.1'
    write_json(SETTINGS, new)
    try:
        run(['systemctl', 'restart', 'cm-monitor'])
        time.sleep(1)
        if not active('cm-monitor'):
            raise RuntimeError('查询服务启动失败')
    except Exception:
        write_json(SETTINGS, old)
        run(['systemctl', 'restart', 'cm-monitor'], check=False)
        raise
    query_info(reveal=True)
    if args.public:
        print(f'请在云安全组/现有防火墙中放行 TCP {args.port}；脚本不自动修改防火墙。')


def status():
    print('CM ' + VERSION)
    print('GOST：' + run(['systemctl', 'is-active', 'gost'], check=False))
    print('监控：' + run(['systemctl', 'is-active', 'cm-monitor'], check=False))
    print('VLESS：' + vless_brief())
    print(run(['systemctl', 'show', 'gost', 'cm-monitor', vless.SERVICE, '-p', 'Id', '-p', 'MemoryCurrent', '-p', 'CPUUsageNSec'], check=False))


def vless_brief():
    state = vless_state()
    if not state.get('enabled'):
        return '已停用' if state.get('private_key') else '未部署'
    return run(['systemctl', 'is-active', vless.SERVICE], check=False)


def parser():
    p = argparse.ArgumentParser(description='CM GOST 管理面板；不带参数打开交互菜单')
    subs = p.add_subparsers(dest='command')
    for name in ('init', 'status', 'scan', 'links', 'query', 'snapshot', 'legacy'):
        sub = subs.add_parser(name)
        if name == 'query':
            sub.add_argument('--reveal', action='store_true')
    sub = subs.add_parser('show')
    sub.add_argument('selector', nargs='?')
    sub.add_argument('--reveal', action='store_true')
    sub = subs.add_parser('generate')
    sub.add_argument('--v4', choices=['keep', 'fixed', 'random'], default='keep')
    sub.add_argument('--v6', choices=['sequential', 'random'], default='sequential')
    sub.add_argument('--entry', choices=['ipv4', 'ipv6', 'local'], default='ipv6',
                     help='local：只在本机监听，外面经 VLESS 连')
    sub.add_argument('--shared', action='store_true', help='交互输入共用账号密码；默认每条随机')
    sub.add_argument('--reset', action='store_true', help='重新生成托管代理；默认只补充缺失 IP')
    sub = subs.add_parser('edit')
    sub.add_argument('selector')
    sub.add_argument('--port', type=int)
    sub.add_argument('--source')
    sub.add_argument('--entry', choices=['ipv4', 'ipv6', 'local'])
    sub.add_argument('--username')
    sub.add_argument('--password', action='store_true', help='交互输入，不通过命令参数传密码')
    sub = subs.add_parser('delete')
    sub.add_argument('selector')
    sub = subs.add_parser('test')
    sub.add_argument('selector', nargs='?')
    sub = subs.add_parser('traffic')
    sub.add_argument('month', nargs='?')
    sub.add_argument('--ip')
    sub = subs.add_parser('cycle')
    sub.add_argument('day', nargs='?', type=int, help='周期起始日 1..31；小月取月末')
    sub = subs.add_parser('web')
    sub.add_argument('--public', action='store_true')
    sub.add_argument('--port', type=int, default=19091)
    sub.add_argument('--hostname')
    sub.add_argument('--cert')
    sub.add_argument('--key')
    sub = subs.add_parser('public-ip')
    sub.add_argument('ip', nargs='?')
    sub = subs.add_parser('service')
    sub.add_argument('action', choices=['start', 'stop', 'restart'])
    sub = subs.add_parser('vless', help='VLESS + REALITY 加密入口')
    sub.add_argument('action', nargs='?', choices=['status', 'setup', 'links', 'rotate', 'pick', 'off'], default='status')
    sub.add_argument('rest', nargs='*', metavar='选择器/候选',
                     help='links / rotate：服务名、端口或出口 IP；pick：scan-sni.py 打出的 IP=域名')
    sub.add_argument('--port', type=int, help='入口端口，默认 443')
    sub.add_argument('--sni', help='伪装站域名，默认 ' + vless.DEFAULT_SNI)
    sub = subs.add_parser('deploy', help='一键部署：all = SOCKS5 + VLESS，socks5，vless')
    sub.add_argument('--mode', choices=['all', 'socks5', 'vless'], default='all')
    sub.add_argument('--yes', action='store_true', help='只部署 VLESS 时，确认把对外的 SOCKS5 改成只在本机')
    return p


def dispatch(args):
    cmd = args.command
    if cmd == 'init':
        bootstrap()
    elif cmd == 'status':
        status()
    elif cmd == 'scan':
        for row in scan():
            print(row['interface'], row['ip'])
    elif cmd in ('show', 'links'):
        show(getattr(args, 'selector', None), cmd == 'links' or getattr(args, 'reveal', False))
    elif cmd == 'generate':
        generate(args)
    elif cmd == 'edit':
        edit(args)
    elif cmd == 'delete':
        config = read_json(CONFIG)
        config['services'].remove(pick(config, args.selector))
        apply_config(config)
    elif cmd == 'test':
        test_proxies(args.selector)
    elif cmd == 'traffic':
        traffic(args.month, args.ip)
    elif cmd == 'cycle':
        configure_cycle(args.day)
    elif cmd == 'legacy':
        legacy()
    elif cmd == 'query':
        query_info(args.reveal)
    elif cmd == 'web':
        configure_web(args)
    elif cmd == 'snapshot':
        db = monitor.connect()
        try:
            if not monitor.collect(db, read_json(SETTINGS)):
                raise RuntimeError('采集失败；历史数据保留')
        finally:
            db.close()
    elif cmd == 'public-ip':
        settings = read_json(SETTINGS)
        settings['public_ip'] = str(ipaddress.IPv4Address(args.ip or public_ip()))
        write_json(SETTINGS, settings)
        print('展示用公网 IPv4：' + settings['public_ip'])
    elif cmd == 'service':
        if args.action in ('stop', 'restart') and active('gost'):
            db = monitor.connect()
            try:
                monitor.collect(db, read_json(SETTINGS))
            finally:
                db.close()
        run(['systemctl', args.action, 'gost'])
    elif cmd == 'vless':
        if args.action == 'setup':
            vless_setup(args.port, args.sni)
        elif args.action == 'links':
            vless_links(args.rest[0] if args.rest else None)
        elif args.action == 'rotate':
            if not args.rest:
                raise ValueError('要换哪一条？cm vless rotate 服务名/端口/IP')
            vless_rotate(args.rest[0])
        elif args.action == 'pick':
            vless_pick(args.rest)
        elif args.action == 'off':
            vless_off()
        else:
            vless_status()
    elif cmd == 'deploy':
        deploy(args.mode, args.yes)
    else:
        menu()


def menu():
    ensure_gost()
    if not SETTINGS.exists():
        bootstrap()
    if not read_json(SETTINGS).get('cycle_configured'):
        while True:
            try:
                configure_cycle(int(input('流量周期从每月几号开始？输入 1..31 [默认 1，例如 16]：').strip() or '1'))
                break
            except ValueError as exc:
                print(exc)
    while True:
        print('\n' + '=' * 58)
        print(' CM · GOST 管理面板  ' + VERSION)
        print(' GOST：%s   监控：%s   VLESS：%s' % (run(['systemctl', 'is-active', 'gost'], False),
                                              run(['systemctl', 'is-active', 'cm-monitor'], False), vless_brief()))
        print(' 流量周期起始日：每月 %d 日' % read_json(SETTINGS).get('cycle_day', 1))
        print(' 1. 查看代理配置     2. 显示完整代理地址\n 3. 扫描本机 IP      4. 生成 / 补充代理\n 5. 修改指定代理     6. 删除指定代理\n 7. 每 IP 周期流量   8. 查询页面 / API 地址\n 9. 配置查询端口    10. 测试代理出口\n11. 启停 GOST       12. 状态与资源占用\n13. 设置周期起始日  14. 旧版整月流量\n15. VLESS 加密入口  16. 一键部署\n 0. 退出')
        try:
            choice = input('请选择：').strip()
            if choice == '0':
                return
            if choice == '1':
                show(input('端口/IP/服务名，留空查看全部：').strip() or None)
            elif choice == '2':
                show(reveal=True)
            elif choice == '3':
                dispatch(parser().parse_args(['scan']))
            elif choice == '4':
                print('只使用已有 IP。应用配置会短暂重启 GOST。')
                options = ['generate']
                if input('重新生成现有代理？输入 yes，否则仅补充缺失 IP：') == 'yes':
                    options += ['--reset']
                options += ['--v4', input('IPv4 keep/fixed/random [keep]：').strip() or 'keep']
                options += ['--v6', input('IPv6 sequential/random [sequential]：').strip() or 'sequential']
                options += ['--entry', input('入口 ipv6/ipv4/local（local = 只在本机，经 VLESS 连）[ipv6]：').strip() or 'ipv6']
                if input('共用账号密码？yes；默认每条随机：') == 'yes':
                    options += ['--shared']
                dispatch(parser().parse_args(options))
            elif choice == '5':
                options = ['edit', input('服务名/端口/IP：').strip()]
                for flag, prompt in [('--port', '新端口'), ('--source', '本机出口 IP'), ('--entry', '入口 ipv4/ipv6/local'), ('--username', '用户名')]:
                    value = input(prompt + '（留空保留）：').strip()
                    if value:
                        options += [flag, value]
                if input('修改密码？yes：') == 'yes':
                    options += ['--password']
                dispatch(parser().parse_args(options))
            elif choice == '6':
                selector = input('服务名/端口/IP：').strip()
                if input('删除代理并保留历史流量？输入 yes：') == 'yes':
                    dispatch(parser().parse_args(['delete', selector]))
            elif choice == '7':
                traffic(input('周期起始月份 YYYY-MM（默认当前周期）：').strip() or None, input('出口 IP（默认全部）：').strip() or None)
            elif choice == '8':
                query_info(reveal=True)
            elif choice == '9':
                options = ['web', '--port', input('查询端口 [19091]：').strip() or '19091']
                if input('对外开放 HTTPS？yes；默认仅本机 + SSH 隧道：') == 'yes':
                    options += ['--public', '--hostname', input('证书对应域名：').strip(), '--cert', input('证书 PEM 路径：').strip(), '--key', input('私钥 PEM 路径：').strip()]
                dispatch(parser().parse_args(options))
            elif choice == '10':
                test_proxies(input('服务名/端口/IP（默认全部）：').strip() or None)
            elif choice == '11':
                dispatch(parser().parse_args(['service', input('start / stop / restart：').strip()]))
            elif choice == '12':
                status()
            elif choice == '13':
                configure_cycle(int(input('每月几号开始？1..31：').strip()))
            elif choice == '14':
                legacy()
            elif choice == '15':
                vless_status()
                sub = input('1 部署 / 更新   2 显示完整链接   3 给某条代理换 UUID   4 停用\n'
                            '5 换伪装站（贴 scan-sni.py 的扫描结果）   0 返回：').strip()
                if sub == '1':
                    options = ['vless', 'setup']
                    port = input('入口端口（留空保留；第一次默认 443）：').strip()
                    if port:
                        options += ['--port', port]
                    sni = input('伪装站域名（留空保留；第一次默认 %s）：' % vless.DEFAULT_SNI).strip()
                    if sni:
                        options += ['--sni', sni]
                    dispatch(parser().parse_args(options))
                elif sub == '2':
                    vless_links()
                elif sub == '3':
                    vless_rotate(input('服务名/端口/IP：').strip())
                elif sub == '4' and input('停用 VLESS？输入 yes：') == 'yes':
                    vless_off()
                elif sub == '5':
                    pasted = input('贴入 scan-sni.py 打出的那一行（留空看怎么扫）：').split()
                    vless_pick([t for t in pasted if t not in ('cm', 'vless', 'pick')])
            elif choice == '16':
                print(DEPLOY_CHOICES)
                mode = DEPLOY_MODES.get(input('请选择 [1]，0 返回：').strip() or '1')
                if mode:
                    deploy(mode)
        except (ValueError, RuntimeError, OSError) as exc:
            print('操作失败：' + str(exc))
        except SystemExit:
            print('参数错误，返回菜单')


def main():
    args = parser().parse_args()
    if os.geteuid() != 0:
        raise SystemExit('请使用 sudo cm 或 root 运行')
    # A lock serializes configuration changes from different SSH sessions.
    import fcntl
    lock = open('/run/cm.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('另一个 cm 面板/命令正在运行，请先退出它')
    try:
        dispatch(args)
    except (ValueError, RuntimeError, OSError) as exc:
        raise SystemExit('失败：' + str(exc))
    except (KeyboardInterrupt, EOFError):
        print('\n已退出')


if __name__ == '__main__':
    main()
CM_EMBED_CM_PY
cat > "$WORK/install.sh" <<'CM_EMBED_INSTALL_SH'
#!/usr/bin/env bash
set -euo pipefail
umask 077
# 部署方式：--all = SOCKS5 + VLESS（已有 SOCKS5 的只补上 VLESS），--socks5，--vless；不带时交互选择。
MODE=''
MENU=1
YES=0
for arg in "$@"; do
    case $arg in
        --all) MODE=all ;;
        --socks5) MODE=socks5 ;;
        --vless) MODE=vless ;;
        --yes) YES=1 ;;
        --no-menu) MENU=0 ;;
        *) echo "未知参数：$arg（可用：--all / --socks5 / --vless / --yes / --no-menu）"; exit 1 ;;
    esac
done
[[ ${EUID} -eq 0 ]] || { echo '请使用 sudo bash install.sh'; exit 1; }
command -v systemctl >/dev/null || { echo '需要使用 systemd 的 Debian/Ubuntu 服务器'; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'systemd 未运行，不能安装服务'; exit 1; }
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for f in cm.py common.py monitor.py vless.py; do
    [[ -f "$SOURCE/$f" ]] || { echo "缺少 $f，请上传整个目录或使用 dist/cm-install.sh"; exit 1; }
done

if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
    command -v apt-get >/dev/null || { echo '请先安装 python3、curl、ca-certificates、iproute2'; exit 1; }
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 curl ca-certificates iproute2
fi
python3 -c 'import sys; assert sys.version_info >= (3,9), "需要 Python 3.9+"'
python3 -m py_compile "$SOURCE/cm.py" "$SOURCE/common.py" "$SOURCE/monitor.py" "$SOURCE/vless.py"
# 旧版 cm-socks 面板（CHIMOOO/cm-socks）也叫 cm，用同一份 /etc/gost-auto/config.json：备份后接管。
LEGACY_CM=0
if [[ -e /usr/local/bin/cm ]] && ! grep -q '/opt/cm/cm.py' /usr/local/bin/cm; then
    if grep -q 'CHIMOOO/cm-socks' /usr/local/bin/cm; then
        LEGACY_CM=1
        echo '检测到旧版 cm-socks 面板：沿用 /etc/gost-auto 里的代理，旧的 cm 备份后由新面板接管。'
    else
        echo '/usr/local/bin/cm 已属于其他程序，未覆盖'
        exit 1
    fi
fi

# Keep the previous application files if an in-place installation fails.
WORK=$(mktemp -d)
PREVIOUS=0
MONITOR_WAS_ACTIVE=0
if [[ -d /opt/cm ]]; then
    cp -a /opt/cm "$WORK/cm"
    PREVIOUS=1
fi
if systemctl is-active --quiet cm-monitor; then MONITOR_WAS_ACTIVE=1; fi
if [[ -f /etc/systemd/system/cm-monitor.service ]]; then
    cp -p /etc/systemd/system/cm-monitor.service "$WORK/cm-monitor.service"
fi
cleanup() { rm -rf -- "$WORK"; }
rollback() {
    systemctl stop cm-monitor >/dev/null 2>&1 || true
    if [[ $PREVIOUS == 1 ]]; then
        cp -a "$WORK/cm/." /opt/cm/
    fi
    if [[ -f "$WORK/cm-monitor.service" ]]; then
        cp -p "$WORK/cm-monitor.service" /etc/systemd/system/cm-monitor.service
    fi
    systemctl daemon-reload || true
    if [[ $MONITOR_WAS_ACTIVE == 1 ]]; then systemctl start cm-monitor || true; fi
    echo '安装失败。GOST 配置修改阶段会自动恢复；请保留上方错误信息。' >&2
}
trap cleanup EXIT
trap rollback ERR
systemctl stop cm-monitor >/dev/null 2>&1 || true
install -d -m 755 /opt/cm
install -d -m 700 /etc/cm /var/lib/cm
install -m 644 "$SOURCE/cm.py" "$SOURCE/common.py" "$SOURCE/monitor.py" "$SOURCE/vless.py" /opt/cm/
cat > /etc/systemd/system/cm-monitor.service <<'UNIT'
[Unit]
Description=CM GOST monthly traffic and read-only query
After=network.target gost.service

[Service]
ExecStart=/usr/bin/python3 /opt/cm/monitor.py
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/cm
CapabilityBoundingSet=
MemoryAccounting=yes
CPUAccounting=yes

[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/cm-monitor.service
systemctl daemon-reload
python3 /opt/cm/cm.py init
if [[ $LEGACY_CM == 1 ]]; then
    LEGACY_BACKUP=/etc/cm/backups/cm-socks-$(date +%Y%m%d-%H%M%S)
    install -d -m 700 /etc/cm/backups
    install -m 700 /usr/local/bin/cm "$LEGACY_BACKUP"
    echo "旧的 cm-socks 面板已备份到 $LEGACY_BACKUP"
fi
cat > /usr/local/bin/cm <<'CLI'
#!/bin/sh
exec /usr/bin/python3 /opt/cm/cm.py "$@"
CLI
chmod 755 /usr/local/bin/cm
trap - ERR
echo '安装完成：cm 打开面板，cm --help 查看命令。'
if [[ -z $MODE && $MENU == 1 && -r /dev/tty ]]; then
    echo '部署方式：'
    echo ' 1. 一键部署：SOCKS5 + VLESS（已有 SOCKS5 的只补上 VLESS）'
    echo ' 2. 只部署 SOCKS5'
    echo ' 3. 只部署 VLESS（SOCKS5 只在本机监听，对外只有 VLESS）'
    echo ' 0. 先不部署，打开面板'
    read -r -p '请选择 [1]：' CHOICE < /dev/tty || CHOICE=0
    case ${CHOICE:-1} in
        1) MODE=all ;;
        2) MODE=socks5 ;;
        3) MODE=vless ;;
        *) MODE='' ;;
    esac
fi
if [[ -n $MODE ]]; then
    ARGS=(deploy --mode "$MODE")
    if [[ $YES == 1 ]]; then ARGS+=(--yes); fi
    if [[ -r /dev/tty ]]; then
        /usr/local/bin/cm "${ARGS[@]}" < /dev/tty
    else
        /usr/local/bin/cm "${ARGS[@]}"
    fi
    echo '部署完成。以后输入 cm 打开面板；cm vless links 再看 VLESS 链接。'
elif [[ $MENU == 1 && -r /dev/tty ]]; then
    /usr/local/bin/cm < /dev/tty
fi
CM_EMBED_INSTALL_SH
bash "$WORK/install.sh" "$@"
