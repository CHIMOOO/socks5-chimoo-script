"""Real Xray + GOST: client --VLESS/REALITY--> CM's Xray entry --SOCKS5--> GOST --> internet.

Run on Linux with internet access (the REALITY target and an IP echo site are reached):
    python3 tests/integration_vless.py /path/to/xray /path/to/gost
Does not need root or systemd; only starts temporary local processes.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cm
import monitor
import vless


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_port(p, process, log):
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', p), timeout=0.2).close()
            return
        except OSError:
            if process.poll() is not None:
                raise RuntimeError('exited: ' + Path(log).read_text()[-2000:])
            time.sleep(0.1)
    raise RuntimeError(f'port {p} not ready')


def curl(socks_port, url):
    result = subprocess.run(['curl', '--noproxy', '', '-sS', '--max-time', '15', '-o', '-', '-w', '\n%{http_code}',
                             '--proxy', f'socks5h://127.0.0.1:{socks_port}', url], capture_output=True, text=True)
    body, _, code = result.stdout.rpartition('\n')
    return result.returncode, code, body.strip()


def main():
    xray, gost = (str(Path(p).resolve()) for p in sys.argv[1:3])
    gost_port, metric_port, entry_port, client_port, client_bad_port = port(), port(), port(), port(), port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(('1.1.1.1', 53))  # no packet sent; just asks the kernel for the outgoing IPv4
        exit_ip = probe.getsockname()[0]

    class Web(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'private')

        def log_message(self, *args):
            pass
    web = HTTPServer(('127.0.0.1', 0), Web)
    threading.Thread(target=web.serve_forever, daemon=True).start()

    processes = []
    checks = []

    def check(name, ok, detail=''):
        checks.append(ok)
        print(('PASS ' if ok else 'FAIL ') + name + (('  ' + detail) if detail else ''))

    try:
        with tempfile.TemporaryDirectory(prefix='cm-vless-') as folder:
            root = Path(folder)
            log = root / 'run.log'
            out = open(log, 'w')
            # GOST as cm writes it with --entry local: SOCKS5 only on loopback, exit bound to the server IP.
            service = dict(name='cm-test', addr=f'127.0.0.1:{gost_port}',
                           handler=dict(type='socks5', auth=dict(username='u-test', password='dummy-only')),
                           listener=dict(type='tcp'), metadata=dict(interface=exit_ip))
            gost_config = root / 'gost.json'
            gost_config.write_text(json.dumps(dict(services=[service], metrics=dict(addr=f'127.0.0.1:{metric_port}', path='/metrics'))))
            processes.append(subprocess.Popen([gost, '-C', str(gost_config)], stdout=out, stderr=out))
            wait_port(gost_port, processes[-1], log)

            private, public = vless.parse_keys(subprocess.run([xray, 'x25519'], capture_output=True, text=True, check=True).stdout)
            state = dict(port=entry_port, sni=vless.DEFAULT_SNI, short_id='0123456789abcdef',
                         private_key=private, public_key=public, enabled=True)
            vless.check_target(state['sni'])
            infos = [cm.service_info(service)]
            vless.sync_users(state, infos)
            server_config = root / 'xray.json'
            server_config.write_text(json.dumps(vless.build(state, infos, [exit_ip])))
            tested = subprocess.run([xray, 'run', '-test', '-config', str(server_config)], capture_output=True, text=True)
            check('xray -test accepts the generated config', tested.returncode == 0, tested.stdout.strip()[-80:])
            # Same as systemd StandardInput=file:… — config comes in on stdin.
            with open(server_config, 'rb') as stdin:
                processes.append(subprocess.Popen([xray, 'run', '-config', 'stdin:'], stdin=stdin, stdout=out, stderr=out))
            wait_port(entry_port, processes[-1], log)

            # Client side: what the employee's computer will build from the vless:// link.
            uri = vless.link(state, state['users']['cm-test'], '127.0.0.1', 'cm-test')
            parts = urllib.parse.urlsplit(uri)
            query = dict(urllib.parse.parse_qsl(parts.query))

            def client(listen_port, user_id):
                config = {
                    'log': {'loglevel': 'warning'},
                    'inbounds': [{'listen': '127.0.0.1', 'port': listen_port, 'protocol': 'socks', 'settings': {'udp': False}}],
                    'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': parts.hostname, 'port': parts.port,
                                   'users': [{'id': user_id, 'flow': query['flow'], 'encryption': 'none'}]}]},
                                   'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
                                       'serverName': query['sni'], 'fingerprint': query['fp'],
                                       'publicKey': query['pbk'], 'shortId': query['sid']}}}],
                }
                path = root / f'client-{listen_port}.json'
                path.write_text(json.dumps(config))
                processes.append(subprocess.Popen([xray, 'run', '-config', str(path)], stdout=out, stderr=out))
                wait_port(listen_port, processes[-1], log)
            client(client_port, parts.username)
            client(client_bad_port, vless.new_id())

            code, status, body = curl(client_port, 'https://api.ipify.org')
            try:
                seen = str(ipaddress.ip_address(body))
            except ValueError:
                seen = ''
            check('internet through VLESS -> GOST', code == 0 and status == '200' and bool(seen), f'exit seen as {seen or body[:60]}')
            code, status, _ = curl(client_port, f'http://127.0.0.1:{web.server_port}/')
            check('loopback target blocked', status != '200')
            code, status, _ = curl(client_port, f'http://localhost:{web.server_port}/')
            check('hostname resolving to loopback blocked', status != '200')
            code, status, _ = curl(client_bad_port, 'https://api.ipify.org')
            check('unknown UUID rejected', status != '200')

            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{metric_port}/metrics', timeout=5) as r:
                _, counters = monitor.parse_metrics(r.read().decode())
            moved = sum(value for service_name, _, value in counters.values() if service_name == 'cm-test')
            check('GOST counted the traffic (per-IP accounting unchanged)', moved > 0, f'{int(moved)} bytes')
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            process.wait(timeout=5)
        web.shutdown()
    print(f'{sum(checks)}/{len(checks)} passed')
    sys.exit(0 if all(checks) else 1)


if __name__ == '__main__':
    main()
