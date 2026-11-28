import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.parse import parse_qs, urlsplit, unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cm
import vless


def proxy(name, addr, ip):
    return dict(name=name, addr=addr, handler={'type': 'socks5', 'auth': {'username': 'u-' + name, 'password': 'dummy-' + name}},
                listener={'type': 'tcp'}, metadata={'interface': ip})


V6 = proxy('cm-v6', '[2001:db8::2]:41121', '2001:db8::2')
V4 = proxy('cm-v4', '0.0.0.0:41101', '203.0.113.10')
LOCAL = proxy('cm-local', '127.0.0.1:41122', '2001:db8::3')
STATE = dict(port=443, sni='www.logitech.com', short_id='0123456789abcdef',
             private_key='A' * 43, public_key='B' * 43, enabled=True)


def infos(*services):
    return [cm.service_info(s) for s in services]


class BuildTests(unittest.TestCase):
    def test_each_user_goes_out_through_its_own_proxy(self):
        state = vless.sync_users(dict(STATE), infos(V6, V4, LOCAL))
        config = vless.build(state, infos(V6, V4, LOCAL), ['203.0.113.10', '2001:db8::2', ''])
        inbound = config['inbounds'][0]
        self.assertEqual(inbound['protocol'], 'vless')
        self.assertEqual(inbound['port'], 443)
        clients = inbound['settings']['clients']
        self.assertEqual([c['email'] for c in clients], ['cm-v6', 'cm-v4', 'cm-local'])
        self.assertTrue(all(c['flow'] == 'xtls-rprx-vision' for c in clients))
        reality = inbound['streamSettings']['realitySettings']
        self.assertEqual(reality['target'], 'www.logitech.com:443')
        self.assertEqual(reality['serverNames'], ['www.logitech.com'])
        self.assertEqual(reality['shortIds'], ['0123456789abcdef'])
        # Unmatched traffic falls to the first outbound: it must be the blackhole.
        self.assertEqual(config['outbounds'][0]['protocol'], 'blackhole')
        hops = {o['tag']: o['settings']['servers'][0] for o in config['outbounds'][1:]}
        self.assertEqual(hops['to-cm-v6']['address'], '2001:db8::2')
        self.assertEqual(hops['to-cm-v4']['address'], '127.0.0.1')
        self.assertEqual(hops['to-cm-local']['address'], '127.0.0.1')
        self.assertEqual(hops['to-cm-v4']['users'], [{'user': 'u-cm-v4', 'pass': 'dummy-cm-v4'}])
        rules = config['routing']['rules']
        self.assertEqual(rules[0], {'type': 'field', 'network': 'udp', 'outboundTag': 'block'})
        self.assertEqual(rules[1]['outboundTag'], 'block')
        self.assertIn('127.0.0.0/8', rules[1]['ip'])
        self.assertIn('203.0.113.10/32', rules[1]['ip'])
        self.assertIn('2001:db8::2/128', rules[1]['ip'])
        self.assertEqual(rules[2], {'type': 'field', 'user': ['cm-v6'], 'outboundTag': 'to-cm-v6'})
        self.assertEqual(config['routing']['domainStrategy'], 'IPOnDemand')
        self.assertEqual(config['log']['access'], 'none')

    def test_user_ids_survive_resync_and_removed_proxies_lose_theirs(self):
        state = vless.sync_users(dict(STATE), infos(V6, V4))
        first = dict(state['users'])
        vless.sync_users(state, infos(V4, LOCAL))
        self.assertEqual(state['users']['cm-v4'], first['cm-v4'])
        self.assertNotIn('cm-v6', state['users'])
        self.assertNotEqual(state['users']['cm-local'], first['cm-v4'])

    def test_parse_keys_new_and_old_output(self):
        priv, pub = 'P' * 43, 'Q' * 43
        new = f'PrivateKey: {priv}\nPassword (PublicKey): {pub}\nHash32: {"H" * 43}\n'
        self.assertEqual(vless.parse_keys(new), (priv, pub))
        self.assertEqual(vless.parse_keys(f'Private key: {priv}\nPublic key: {pub}\n'), (priv, pub))
        with self.assertRaises(RuntimeError):
            vless.parse_keys('error: something\n')

    def test_link_is_standard_vless_share_link(self):
        uri = vless.link(STATE, '11111111-2222-3333-4444-555555555555', '203.0.113.10', 'cm-v4 203.0.113.10')
        parts = urlsplit(uri)
        self.assertEqual((parts.scheme, parts.username, parts.hostname, parts.port),
                         ('vless', '11111111-2222-3333-4444-555555555555', '203.0.113.10', 443))
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.assertEqual(query, dict(encryption='none', flow='xtls-rprx-vision', security='reality', sni='www.logitech.com',
                                     fp='chrome', pbk='B' * 43, sid='0123456789abcdef', type='tcp'))
        self.assertEqual(unquote(parts.fragment), 'cm-v4 203.0.113.10')
        self.assertIn('@[2001:db8::9]:443?', vless.link(STATE, 'x', '2001:db8::9'))

    def test_sni_must_be_a_domain(self):
        self.assertEqual(vless.check_sni('WWW.Logitech.com'), 'www.logitech.com')
        for bad in ('', '1.2.3.4', 'logitech', 'a b.com', 'x.com:443'):
            with self.assertRaises(ValueError):
                vless.check_sni(bad)

    def test_unit_keeps_config_root_only_and_runs_unprivileged(self):
        unit = vless.unit_text()
        self.assertIn('StandardInput=file:' + str(vless.XRAY_CONFIG), unit)
        self.assertIn('DynamicUser=yes', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_BIND_SERVICE', unit)


class EntryTests(unittest.TestCase):
    def test_generate_local_entry_listens_on_loopback_only(self):
        ips = [dict(ip='2001:db8::2', family=6)]
        args = cm.parser().parse_args(['generate', '--entry', 'local'])
        with patch('cm.read_json', side_effect=lambda p: {'services': []} if p == cm.CONFIG else {'port': 19091}), \
             patch('cm.scan', return_value=ips), patch('cm.source4', return_value='203.0.113.10'), \
             patch('cm.occupied_ports', return_value=set()), patch('cm.apply_config') as apply, patch('cm.show'):
            cm.generate(args)
        addrs = [s['addr'] for s in apply.call_args.args[0]['services']]
        self.assertEqual(addrs, ['127.0.0.1:41101', '127.0.0.1:41121'])

    def test_edit_entry_local_and_back(self):
        args = cm.parser().parse_args(['edit', 'cm-v6', '--entry', 'local'])
        with patch('cm.read_json', side_effect=lambda p: {'services': [copy.deepcopy(V6)]} if p == cm.CONFIG else {'port': 19091}), \
             patch('cm.scan', return_value=[dict(ip='2001:db8::2')]), patch('cm.apply_config') as apply:
            cm.edit(args)
        service = apply.call_args.args[0]['services'][0]
        self.assertEqual(service['addr'], '127.0.0.1:41121')
        self.assertEqual(service['metadata']['interface'], '2001:db8::2')


def cm_socks_config():
    """Exactly what CHIMOOO/cm-socks writes to /etc/gost-auto/config.json (no metrics block)."""
    def svc(port, addr, source, family):
        return {'name': f'socks-{port}', 'addr': f'{addr}:{port}',
                'handler': {'type': 'socks5', 'auth': {'username': 'olduser', 'password': 'dummy-old'}},
                'listener': {'type': 'tcp'}, 'metadata': {'interface': source}, 'resolver': family}
    return {'services': [svc(31234, '0.0.0.0', '172.16.0.5', 'ipv4'), svc(31235, '[2001:db8::7]', '2001:db8::7', 'ipv6')],
            'resolvers': [{'name': f, 'nameservers': [{'addr': '1.1.1.1:53', 'only': f}, {'addr': '8.8.8.8:53', 'only': f}]}
                          for f in ('ipv4', 'ipv6')]}


class LegacyTests(unittest.TestCase):
    def test_cm_socks_proxies_are_managed_and_get_vless_users(self):
        config = cm_socks_config()
        found = cm.infos(config)
        self.assertEqual([(i['name'], i['ip'], i['port']) for i in found],
                         [('socks-31234', '172.16.0.5', 31234), ('socks-31235', '2001:db8::7', 31235)])
        cm.ensure_metrics(config)
        self.assertEqual(config['metrics'], {'addr': '127.0.0.1:19090', 'path': '/metrics'})
        built = vless.build(vless.sync_users(dict(STATE), found), found)
        hops = [o['settings']['servers'][0]['address'] for o in built['outbounds'][1:]]
        self.assertEqual(hops, ['127.0.0.1', '2001:db8::7'])

    def test_installer_takes_over_only_cm_socks(self):
        text = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
        self.assertIn("grep -q 'CHIMOOO/cm-socks' /usr/local/bin/cm", text)
        self.assertIn('/usr/local/bin/cm 已属于其他程序，未覆盖', text)
        # The old command is backed up only after `cm init` succeeded, right before it is replaced.
        self.assertLess(text.index('python3 /opt/cm/cm.py init'), text.index('install -m 700 /usr/local/bin/cm "$LEGACY_BACKUP"'))
        self.assertLess(text.index('"$LEGACY_BACKUP"'), text.index("cat > /usr/local/bin/cm <<'CLI'"))


class DeployTests(unittest.TestCase):
    def run_deploy(self, services, mode, yes=False, tty=False):
        config = {'services': copy.deepcopy(services)}
        order = []
        with patch('cm.read_json', return_value=config), patch('cm.generate') as generate, \
             patch('cm.vless_setup', side_effect=lambda: order.append('vless')) as setup, \
             patch('cm.apply_config', side_effect=lambda c: order.append('socks-local')) as apply, \
             patch('sys.stdin.isatty', return_value=tty), patch('builtins.print'):
            cm.deploy(mode, yes)
        return generate, setup, apply, order

    def test_all_keeps_existing_socks5_and_adds_vless(self):
        generate, setup, apply, _ = self.run_deploy([V4, V6], 'all')
        generate.assert_not_called()
        apply.assert_not_called()
        setup.assert_called_once_with()

    def test_socks5_only_never_touches_vless(self):
        generate, setup, apply, _ = self.run_deploy([V4], 'socks5')
        setup.assert_not_called()
        apply.assert_not_called()

    def test_fresh_server_generates_first(self):
        generate, setup, _, _ = self.run_deploy([], 'vless')
        self.assertEqual(generate.call_args.args[0].entry, 'local')
        setup.assert_called_once_with()
        generate, setup, _, _ = self.run_deploy([], 'socks5')
        self.assertEqual(generate.call_args.args[0].entry, 'ipv6')
        setup.assert_not_called()

    def test_vless_only_needs_confirmation_before_closing_public_socks5(self):
        with self.assertRaisesRegex(ValueError, '--yes'):
            self.run_deploy([V4, LOCAL], 'vless')
        with patch('builtins.input', return_value='no'), self.assertRaisesRegex(ValueError, '已取消'):
            self.run_deploy([V4, LOCAL], 'vless', tty=True)

    def test_vless_only_brings_vless_up_before_closing_socks5(self):
        _, _, apply, order = self.run_deploy([V4, V6, LOCAL], 'vless', yes=True)
        self.assertEqual(order, ['vless', 'socks-local'])
        addrs = [s['addr'] for s in apply.call_args.args[0]['services']]
        self.assertEqual(addrs, ['127.0.0.1:41101', '127.0.0.1:41121', '127.0.0.1:41122'])


def load_scan_sni():
    import importlib.util
    spec = importlib.util.spec_from_file_location('scan_sni', Path(__file__).resolve().parents[1] / 'scan-sni.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PickTests(unittest.TestCase):
    def test_scan_results_become_candidates(self):
        scan = load_scan_sni()
        rows = [dict(IP='216.167.51.1', CERT_DOMAIN='self.example.com', CERT_ISSUER='"DigiCert Inc"'),
                dict(IP='216.167.51.7', CERT_DOMAIN='hy2.znull.top', CERT_ISSUER='"ZeroSSL"'),
                dict(IP='216.167.51.8', CERT_DOMAIN='node.example.net', CERT_ISSUER="Let's Encrypt"),
                dict(IP='216.167.51.9', CERT_DOMAIN='shop.example.org', CERT_ISSUER="Let's Encrypt"),
                dict(IP='216.167.51.10', CERT_DOMAIN='*.Example.COM', CERT_ISSUER='"DigiCert Inc"'),
                dict(IP='216.167.51.11', CERT_DOMAIN='216.167.51.11', CERT_ISSUER='"x"'),
                dict(IP='216.167.51.9', CERT_DOMAIN='shop.example.org', CERT_ISSUER="Let's Encrypt")]
        found = scan.candidates(rows, '216.167.51.1')
        self.assertEqual([(ip, d) for ip, d, _ in found],
                         [('216.167.51.10', 'example.com'), ('216.167.51.10', 'www.example.com'), ('216.167.51.9', 'shop.example.org')])
        self.assertEqual(scan.PROXY_WORDS, vless.PROXY_WORDS)
        self.assertEqual(scan.PROXY_LABELS, vless.PROXY_LABELS)

    def test_local_dns_drops_borrowed_certificates_unless_fake_ip(self):
        scan = load_scan_sni()
        found = [('216.167.51.8', 'www.cloudflare.com', 'Google Trust Services'),
                 ('216.167.51.81', 'site.example.xyz', "Let's Encrypt")]
        real = {'www.cloudflare.com': '104.16.124.96', 'site.example.xyz': '216.167.51.81'}
        with patch('socket.getaddrinfo', side_effect=lambda host, *a, **k: [(2, 1, 6, '', (real[host], 443))]):
            kept, dropped, trusted = scan.drop_borrowed(found)
        self.assertEqual((kept, dropped, trusted), ([found[1]], 1, True))
        with patch('socket.getaddrinfo', return_value=[(2, 1, 6, '', ('198.18.0.12', 443))]):
            self.assertEqual(scan.drop_borrowed(found), (found, 0, False))

    def test_parse_candidate(self):
        self.assertEqual(vless.parse_candidate('216.167.51.9=Shop.Example.org'), ('216.167.51.9', 'shop.example.org'))
        self.assertEqual(vless.parse_candidate('www.example.com'), (None, 'www.example.com'))
        for bad in ('1.2.3=example.com', '1.2.3.4=*.example.com', '1.2.3.4='):
            with self.assertRaises(ValueError):
                vless.parse_candidate(bad)

    def test_best_prefers_paid_ca_then_latency(self):
        results = [dict(ok=True, domain='a.com', issuer="Let's Encrypt", ms=5),
                   dict(ok=False, domain='b.com', issuer='DigiCert Inc', ms=1),
                   dict(ok=True, domain='c.com', issuer='Sectigo Limited', ms=40),
                   dict(ok=True, domain='d.com', issuer='DigiCert Inc', ms=12)]
        self.assertEqual(vless.best_candidate(results)['domain'], 'd.com')
        self.assertIsNone(vless.best_candidate([results[1]]))

    def test_probe_rejects_a_site_whose_dns_points_elsewhere(self):
        with patch('vless.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('104.16.1.1', 443))]):
            result = vless.probe_candidate('216.167.51.9', 'shop.example.org')
        self.assertFalse(result['ok'])
        self.assertIn('DNS', result['reason'])
        self.assertIn('代理', vless.probe_candidate('216.167.51.9', 'hy2.example.org')['reason'])

    def run_pick(self, results, current='www.logitech.com'):
        state = dict(STATE, sni=current)
        with patch('cm.vless_state', return_value=state), patch('cm.vless.probe_candidate', side_effect=results), \
             patch('cm.vless_setup') as setup, patch('builtins.print'):
            cm.vless_pick(['216.167.51.9=shop.example.org', '216.167.51.10=www.example.com'])
        return setup

    def test_pick_switches_to_the_best(self):
        setup = self.run_pick([dict(ip='216.167.51.9', domain='shop.example.org', ok=True, reason='', ms=3, issuer="Let's Encrypt"),
                               dict(ip='216.167.51.10', domain='www.example.com', ok=True, reason='', ms=9, issuer='DigiCert Inc')])
        setup.assert_called_once_with(sni='www.example.com')

    def test_pick_keeps_current_when_nothing_passes(self):
        setup = self.run_pick([dict(ip='216.167.51.9', domain='shop.example.org', ok=False, reason='首页回 404', ms=None, issuer=''),
                               dict(ip='216.167.51.10', domain='www.example.com', ok=False, reason='连不上 443', ms=None, issuer='')])
        setup.assert_not_called()


class ApplyTests(unittest.TestCase):
    def test_gost_change_resyncs_vless_and_failure_restores_both(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config_path, settings_path, unit = root / 'config.json', root / 'monitor.json', root / 'gost.service'
            state_path, xray_path = root / 'vless.json', root / 'xray.json'
            originals = {config_path: json.dumps({'services': [V4]}), settings_path: json.dumps({'port': 19091, 'services': {}}),
                         unit: 'old unit\n', state_path: json.dumps(STATE), xray_path: '{"old": true}\n'}
            for path, text in originals.items():
                path.write_text(text)

            def fake_run(args, check=True, data=None):
                return str(config_path) if args[:3] == ['systemctl', 'show', 'gost'] else ''

            def broken_sync(config, state):
                xray_path.write_text('{"half": true}\n')
                raise RuntimeError('injected xray failure')

            with patch.multiple(cm, CONFIG=config_path, SETTINGS=settings_path, UNIT=unit), \
                 patch.multiple(cm.vless, STATE=state_path, XRAY_CONFIG=xray_path), \
                 patch('cm.Path', side_effect=lambda p: root / 'backups' if p == '/etc/cm/backups' else Path(p)), \
                 patch('cm.run', side_effect=fake_run) as run, patch('cm.active', return_value=True), \
                 patch('cm.monitor.connect'), patch('cm.monitor.collect'), patch('cm.wait_metrics'), \
                 patch('cm.time.sleep'), patch('cm.write_vless', side_effect=broken_sync) as sync, patch('builtins.print'):
                with self.assertRaisesRegex(RuntimeError, 'injected'):
                    cm.apply_config({'services': [V4, V6]}, binary='/usr/local/bin/gost')
            self.assertEqual([s['name'] for s in sync.call_args.args[0]['services']], ['cm-v4', 'cm-v6'])
            for path, text in originals.items():
                self.assertEqual(path.read_text(), text)
            self.assertIn(call(['systemctl', 'restart', 'cm-xray'], check=False), run.call_args_list)


if __name__ == '__main__':
    unittest.main()
