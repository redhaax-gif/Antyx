"""Tests unitaires et essai réel hors ligne (Firefox natif sur Mint) de tools/privacy_check.py."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIVACY_CHECK_PATH = ROOT / 'tools' / 'privacy_check.py'
LAUNCHER_PATH = ROOT / 'tools' / 'launcher.py'
BRIDGE_PATH = ROOT / 'tools' / 'bridge.py'
PYTHON = ['/usr/bin/python3', '-I', '-B']


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivacyCheckUnitTests(unittest.TestCase):
    def setUp(self):
        self.pc = load_module(PRIVACY_CHECK_PATH, 'antyx_pc_test')
        self.launcher = load_module(LAUNCHER_PATH, 'antyx_launcher_test')

    def test_html_and_nonce_parsing(self):
        nonce = '0123456789abcdef'
        html = self.pc.build_test_html(nonce)
        self.assertIn(nonce, html)
        self.assertNotIn('http://', html)
        self.assertNotIn('https://', html)

        with self.assertRaises(ValueError):
            self.pc.build_test_html('bad-nonce')

        sample_tree = (
            b'  0x400001 "ANTYX_PC:0123456789abcdef:1111111100 \xe2\x80\x94 Mozilla Firefox": '
            b'("Navigator" "firefox")\n'
        )
        self.assertEqual(self.pc.parse_title_bits(sample_tree, nonce), '1111111100')
        self.assertIsNone(self.pc.parse_title_bits(sample_tree, 'fedcba9876543210'))
        self.assertIsNone(self.pc.parse_title_bits(b'ANTYX_PC:0123456789abcdef:101', nonce))

    def test_report_schema_and_no_fingerprints(self):
        bits = '1011011001'
        rep = self.pc.build_report(bits)
        self.assertEqual(set(rep.keys()), {'checks'})
        checks = rep['checks']
        self.assertGreaterEqual(len(checks), 6)
        self.assertLessEqual(len(checks), 10)
        for idx, item in enumerate(checks):
            self.assertEqual(set(item.keys()), {'name', 'passed', 'advice'})
            self.assertIsInstance(item['name'], str)
            self.assertIsInstance(item['passed'], bool)
            self.assertIsInstance(item['advice'], str)
            self.assertTrue(item['name'] and item['advice'])
            self.assertEqual(item['passed'], bits[idx] == '1')
        with self.assertRaises(ValueError):
            self.pc.build_report('101')

    def test_sandbox_command_strictly_offline_no_host_socket(self):
        if not os.access(self.pc.FIREFOX_BIN, os.X_OK):
            self.skipTest('Firefox natif absent')
        cmd = self.pc.build_sandbox_command(
            self.launcher, '99', Path('/tmp/c'), Path('/tmp/user.js'), Path('/tmp/check.html')
        )
        self.assertIn('--unshare-net', cmd)
        self.assertIn('--ro-bind', cmd)
        self.assertIn('/run/antyx/check.html', cmd)
        self.assertIn('/tmp/home/profile/user.js', cmd)
        self.assertNotIn('/run/antyx/connect', cmd)
        self.assertEqual(cmd[-1], 'file:///run/antyx/check.html')

    def test_refusal_without_display_outputs_no_fake_score(self):
        env = {'PATH': '/usr/bin:/bin'}
        r = sp.run([*PYTHON, str(PRIVACY_CHECK_PATH)], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 69)
        self.assertEqual(r.stdout.strip(), '')

    def test_extracted_sibling_layout_and_extra_arg_refusal(self):
        with tempfile.TemporaryDirectory(prefix='antyx-pc-ext-') as tmp:
            for src in (PRIVACY_CHECK_PATH, LAUNCHER_PATH, BRIDGE_PATH):
                shutil.copy2(src, Path(tmp) / src.name)
            r = sp.run(
                [*PYTHON, str(Path(tmp) / 'privacy_check.py'), '--unexpected'],
                env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 64)
            self.assertEqual(r.stdout.strip(), '')


class PrivacyCheckLiveFirefoxTests(unittest.TestCase):
    def test_live_offline_firefox_privacy_check(self):
        if not os.access('/usr/lib/firefox/firefox', os.X_OK):
            self.skipTest('Firefox natif /usr/lib/firefox/firefox absent (CI)')
        if not os.environ.get('DISPLAY'):
            self.skipTest('DISPLAY absent (lancer via xvfb-run -a)')

        # Mimic Qt extraction: copy privacy_check.py, launcher.py, bridge.py into a fresh temp dir
        with tempfile.TemporaryDirectory(prefix='antyx-pc-live-') as tmp:
            for src in (PRIVACY_CHECK_PATH, LAUNCHER_PATH, BRIDGE_PATH):
                shutil.copy2(src, Path(tmp) / src.name)
            r = sp.run(
                [*PYTHON, str(Path(tmp) / 'privacy_check.py')],
                cwd=tmp, env=dict(os.environ), capture_output=True, text=True, timeout=35,
            )
            self.assertEqual(r.returncode, 0, f'rc={r.returncode} err={r.stderr}')
            lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1, r.stdout)
            report = json.loads(lines[0])
            self.assertEqual(set(report.keys()), {'checks'})
            checks = report['checks']
            self.assertEqual(len(checks), len(self.pc_specs()))
            by_name = {c['name']: c['passed'] for c in checks}
            # Core hardened Firefox guarantees in offline profile
            self.assertTrue(by_name['WebRTC désactivé'], checks)
            self.assertTrue(by_name['Géolocalisation bloquée'], checks)
            self.assertTrue(by_name['WebGL désactivé'], checks)
            self.assertTrue(by_name['WebGPU indisponible'], checks)
            self.assertTrue(by_name['Caméra et micro bloqués'], checks)
            self.assertTrue(by_name['Signal Global Privacy Control (GPC)'], checks)
            self.assertTrue(by_name['Fuseau horaire neutre (UTC)'], checks)
            self.assertTrue(by_name['API Batterie masquée'], checks)
            self.assertIn('Notifications bloquées', by_name)
            self.assertIn('API sendBeacon absente', by_name)
            self.assertIsInstance(by_name['Notifications bloquées'], bool)
            self.assertIsInstance(by_name['API sendBeacon absente'], bool)

    def pc_specs(self):
        return load_module(PRIVACY_CHECK_PATH, 'antyx_pc_specs').CHECK_SPECS


if __name__ == '__main__':
    unittest.main()
