#!/usr/bin/env python3
"""Find REALITY camouflage sites near a server. Run this on YOUR computer, not on the server.

XTLS's RealiTLScanner README: "It is recommended to run this tool locally, as running the
scanner in the cloud may cause the VPS to be flagged." So this script scans the server's /24
from here, keeps sites that speak TLS 1.3 + HTTP/2, and prints one command to paste on the
server. The server then checks each candidate itself (its DNS, its latency) and picks one.

    python scan-sni.py 服务器IP
    python scan-sni.py 服务器IP --range 23 --threads 30
    python scan-sni.py 服务器IP --scanner /path/to/RealiTLScanner   # self-built (e.g. macOS)

Only the Python standard library; the scanner is the official release, pinned by SHA256.
"""
import argparse
import csv
import hashlib
import ipaddress
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

SCANNER_VERSION = '0.2.3'
SCANNERS = {
    ('windows', 'amd64'): ('RealiTLScanner-windows-64.exe', '03d4b8fa92cbc23e92d1af70ca74f90f650f1f51d19a5d769016dd71964559e4'),
    ('linux', 'amd64'): ('RealiTLScanner-linux-amd64', 'a55595446de9f1c2e6c5c3cd766a7320a11115947df48f101749bb62c8055592'),
    ('linux', 'arm64'): ('RealiTLScanner-linux-arm64', '27bdd3e53d4391c66c8df3391d3c3fb5eb2dc356125f2fb33ac58fcaaf8f88b3'),
}
MAX_CANDIDATES = 30
DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
# Neighbours on cheap VPS ranges are often other people's proxies; their domains give it away.
PROXY_WORDS = ('vless', 'vmess', 'trojan', 'reality', 'xray', 'v2ray', 'v2fly', 'hysteria', 'hy2', 'tuic', 'naive',
               'proxy', 'vpn', 'sing-box', 'singbox', 'hiddify', 'clash', 'shadowsocks', 'airport', 'jichang', 'warp',
               'xui', 'x-ui', '3x-ui', 'marzban', 'sspanel', 'cdn-node', 'fq', 'kexue')
PROXY_LABELS = {'ss', 'ssr', 'ws', 'grpc', 'node', 'nodes', 'sub', 'panel', 'vps', 'relay'}


def platform_key():
    system = {'Windows': 'windows', 'Linux': 'linux'}.get(platform.system())
    arch = {'AMD64': 'amd64', 'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64', 'ARM64': 'arm64'}.get(platform.machine())
    return system, arch


def fetch_scanner(folder):
    key = platform_key()
    if key not in SCANNERS:
        raise SystemExit('官方 RealiTLScanner 没有这个系统的程序（macOS 等）。先装 Go，运行\n'
                         f'  go install github.com/xtls/RealiTLScanner@v{SCANNER_VERSION}\n'
                         '再用 --scanner 指定编好的程序')
    name, digest = SCANNERS[key]
    target = Path(folder) / name
    url = f'https://github.com/XTLS/RealiTLScanner/releases/download/v{SCANNER_VERSION}/{name}'
    print(f'下载 RealiTLScanner v{SCANNER_VERSION}（{name}）…', flush=True)
    with urllib.request.urlopen(url, timeout=120) as response, target.open('wb') as out:
        shutil.copyfileobj(response, out)
    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
        raise SystemExit('RealiTLScanner SHA256 校验失败，没有运行')
    target.chmod(0o755)
    return target


def proxy_like(domain):
    labels = domain.split('.')
    return any(word in domain for word in PROXY_WORDS) or any(label in PROXY_LABELS for label in labels[:-2])


def candidates(rows, server_ip):
    """CSV rows -> [(ip, domain, issuer)]: drop the server itself, IP-only and proxy-looking names; expand wildcards."""
    found, seen = [], set()
    for row in rows:
        ip = (row.get('IP') or '').strip()
        domain = (row.get('CERT_DOMAIN') or '').strip().lower().rstrip('.')
        issuer = (row.get('CERT_ISSUER') or '').strip().strip('"')
        if not ip or ip == server_ip:
            continue
        names = [domain[2:], 'www.' + domain[2:]] if domain.startswith('*.') else [domain]
        for name in names:
            if not DOMAIN.fullmatch(name) or proxy_like(name) or (ip, name) in seen:
                continue
            seen.add((ip, name))
            found.append((ip, name, issuer))
    # Certificates from paid CAs first: big real sites rarely run on free ones.
    free = ('let\'s encrypt', 'zerossl', 'buypass')
    found.sort(key=lambda c: any(f in c[2].lower() for f in free))
    return found[:MAX_CANDIDATES]


FAKE_IP = ipaddress.ip_network('198.18.0.0/15')  # what Clash / sing-box "fake-ip" DNS hands out


def drop_borrowed(found):
    """Neighbours showing www.cloudflare.com / yahoo.com etc. are REALITY proxies borrowing a big site's
    certificate: that domain's DNS does not point at them. Returns (kept, dropped, dns_trusted)."""
    import socket
    kept, dropped = [], 0
    for ip, domain, issuer in found:
        try:
            resolved = {info[4][0] for info in socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)}
        except OSError:
            kept.append((ip, domain, issuer))
            continue
        if any(ipaddress.ip_address(a.split('%')[0]) in FAKE_IP for a in resolved):
            return found, 0, False  # local DNS is a proxy app's fake-ip: let the server judge
        if ip in resolved:
            kept.append((ip, domain, issuer))
        else:
            dropped += 1
    return kept, dropped, True


def main():
    p = argparse.ArgumentParser(description='在自己电脑上扫描服务器附近适合做 REALITY 伪装站的网站')
    p.add_argument('server', help='服务器公网 IPv4')
    p.add_argument('--range', type=int, default=24, help='扫描网段前缀，默认 24（256 个地址），可选 20..28')
    p.add_argument('--threads', type=int, default=20)
    p.add_argument('--timeout', type=int, default=5, help='每个地址的超时秒数')
    p.add_argument('--scanner', help='自己编好的 RealiTLScanner 程序路径')
    args = p.parse_args()
    try:
        server = ipaddress.IPv4Address(args.server)
    except ValueError:
        raise SystemExit('请填服务器的公网 IPv4，例如 216.167.51.1')
    if not 20 <= args.range <= 28:
        raise SystemExit('--range 只能是 20..28')
    network = ipaddress.ip_network(f'{server}/{args.range}', strict=False)
    with tempfile.TemporaryDirectory(prefix='cm-scan-') as folder:
        scanner = Path(args.scanner).resolve() if args.scanner else fetch_scanner(folder)
        out = Path(folder) / 'out.csv'
        print(f'扫描 {network}（{network.num_addresses} 个地址，{args.threads} 线程），通常几分钟…', flush=True)
        process = subprocess.Popen([str(scanner), '-addr', str(network), '-port', '443', '-thread', str(args.threads),
                                    '-timeout', str(args.timeout), '-out', str(out)],
                                   cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
        hits = 0
        for line in process.stdout:
            if 'feasible=true' in line:
                hits += 1
                print(f'  找到 {hits} 个可用站点…', end='\r', flush=True)
        if process.wait():
            raise SystemExit('RealiTLScanner 出错退出')
        print()
        rows = list(csv.DictReader(out.open(encoding='utf-8', errors='replace'))) if out.exists() else []
    picked = candidates(rows, str(server))
    print(f'扫到 {len(rows)} 个支持 TLS 1.3 + HTTP/2 的地址，按域名筛完剩 {len(picked)} 个。')
    picked, dropped, dns_trusted = drop_borrowed(picked)
    if dropped:
        print(f'其中 {dropped} 个是借用大站证书的代理（域名的 DNS 不指向它），已去掉。')
    if not dns_trusted:
        print('本机 DNS 是代理软件的 fake-ip，这一步跳过，交给服务器检查。')
    if not picked:
        print('附近没有找到合适的伪装站，服务器上继续用 www.logitech.com 就行。可以加大范围再试：--range 22')
        return
    print(f'\n候选 {len(picked)} 个（付费证书的排在前面）：')
    for ip, domain, issuer in picked:
        print(f'  {ip:15}  {domain:40}  {issuer}')
    command = 'cm vless pick ' + ' '.join(f'{ip}={domain}' for ip, domain, _ in picked)
    print('\n把下面这一行贴到服务器上运行。服务器会逐个检查（DNS 是否指回扫到的 IP、证书、网页、延迟），'
          '自动挑最合适的换上；都不合格就保持不变：\n')
    print(command)


if __name__ == '__main__':
    if os.name == 'nt':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except (AttributeError, ValueError):
            pass
    main()
