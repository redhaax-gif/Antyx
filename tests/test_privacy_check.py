"""Tests unitaires et essai réel hors ligne (Firefox natif sur Mint) de tools/privacy_check.py."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import select
import subprocess as sp
import tempfile
import unittest
from unittest import mock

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
        # Non-UTC TZ prevents false UTC pass when Firefox RFP is absent.
        tz_idx = cmd.index('TZ')
        self.assertEqual(cmd[tz_idx - 1], '--setenv')
        self.assertNotEqual(cmd[tz_idx + 1], 'UTC')

        # Before profile: identical offline confinement without hardening user.js.
        cmd_before = self.pc.build_sandbox_command(
            self.launcher, '99', Path('/tmp/c'), None, Path('/tmp/check.html')
        )
        self.assertIn('--unshare-net', cmd_before)
        self.assertIn('/tmp/home/profile', cmd_before)
        self.assertIn('/run/antyx/check.html', cmd_before)
        self.assertNotIn('/tmp/home/profile/user.js', cmd_before)
        self.assertNotIn('/run/antyx/connect', cmd_before)
        self.assertEqual(cmd_before[-1], 'file:///run/antyx/check.html')

    def test_compare_report_schema_and_validation(self):
        before = '0001000100'
        after = '1111111110'
        rep = self.pc.build_compare_report(before, after)
        self.assertEqual(set(rep.keys()), {'before', 'after', 'checks'})
        self.assertEqual(rep['before'], before)
        self.assertEqual(rep['after'], after)
        self.assertEqual(rep['checks'], self.pc.build_report(after)['checks'])
        for bad in ('101', '0123456789', '', None):
            with self.assertRaises(ValueError):
                self.pc.build_compare_report(bad, after)
            with self.assertRaises(ValueError):
                self.pc.build_compare_report(before, bad)

    def test_report_values_are_scoped_and_validated(self):
        nonce = '1234567890abcdef'
        bits = '1111111110'
        tree = f'ANTYX_PC:{nonce}:{bits}:4:1000:500:1:0:1 '.encode()
        self.assertEqual(self.pc.parse_local_values(tree, nonce, bits), [4,1000,500,1,0,1])
        for bad in (tree[:-3], tree.replace(b':4:', b':0:'), tree.replace(b':1000:', b':70000:'),
                    tree.replace(b':1:0:', b':7:0:'), tree.replace(nonce.encode(), b'0000000000000000')):
            with self.assertRaises(ValueError):
                self.pc.parse_local_values(bad, nonce, bits)
        self.assertNotIn('navigator.hardwareConcurrency', self.pc.build_test_html(nonce))
        html = self.pc.build_test_html(nonce, True)
        for word in ('http:', 'https:', 'fetch(', 'localStorage', 'getCurrentPosition(', 'sendBeacon('):
            self.assertNotIn(word, html)

    def test_js_checks_fail_closed_when_unmeasurable(self):
        html = self.pc.build_test_html('0123456789abcdef')
        self.assertIn('navigator.globalPrivacyControl === true', html)
        self.assertIn('return false;', html)
        self.assertNotIn('catch (e) {\n      return true;', html)

    def test_refusal_without_display_outputs_no_fake_score(self):
        env = {'PATH': '/usr/bin:/bin'}
        r = sp.run([*PYTHON, str(PRIVACY_CHECK_PATH)], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 69)
        self.assertEqual(r.stdout.strip(), '')
        rc = sp.run(
            [*PYTHON, str(PRIVACY_CHECK_PATH), '--compare'],
            env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(rc.returncode, 69)
        self.assertEqual(rc.stdout.strip(), '')

    def test_compare_fails_closed_if_either_pass_fails_or_cancelled(self):
        if not os.access(self.pc.FIREFOX_BIN, os.X_OK):
            self.skipTest('Firefox natif absent')
        fake_env = {'DISPLAY': ':99', 'PATH': '/usr/bin:/bin'}
        for seq in ([None], ['0001000100', None]):
            buf = io.StringIO()
            self.pc.stopping = False
            with mock.patch.dict(os.environ, fake_env, clear=True), \
                 mock.patch.object(os, 'access', return_value=True), \
                 mock.patch.object(self.pc, '_measure_bits', side_effect=seq) as m, \
                 mock.patch('sys.stdout', buf):
                code = self.pc.run_check(compare=True)
            self.assertEqual(code, 69)
            self.assertEqual(buf.getvalue(), '')
            self.assertEqual(m.call_count, len(seq))

        # Cancellation mid-run must also return 69 with no stdout.
        buf = io.StringIO()
        calls = {'n': 0}
        def cancel_on_second(*_args, **_kwargs):
            calls['n'] += 1
            if calls['n'] == 1:
                return '0001000100'
            self.pc.stopping = True
            return '1111111110'
        self.pc.stopping = False
        with mock.patch.dict(os.environ, fake_env, clear=True), \
             mock.patch.object(os, 'access', return_value=True), \
             mock.patch.object(self.pc, '_measure_bits', side_effect=cancel_on_second), \
             mock.patch('sys.stdout', buf):
            code = self.pc.run_check(compare=True)
        self.pc.stopping = False
        self.assertEqual(code, 69)
        self.assertEqual(buf.getvalue(), '')

    def test_extracted_sibling_layout_and_extra_arg_refusal(self):
        with tempfile.TemporaryDirectory(prefix='antyx-pc-ext-') as tmp:
            for src in (PRIVACY_CHECK_PATH, LAUNCHER_PATH, BRIDGE_PATH):
                shutil.copy2(src, Path(tmp) / src.name)
            for extra in (['--unexpected'], ['--compare', '--extra']):
                r = sp.run(
                    [*PYTHON, str(Path(tmp) / 'privacy_check.py'), *extra],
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

    def test_live_offline_firefox_compare(self):
        if not os.access('/usr/lib/firefox/firefox', os.X_OK):
            self.skipTest('Firefox natif /usr/lib/firefox/firefox absent (CI)')
        if not os.environ.get('DISPLAY'):
            self.skipTest('DISPLAY absent (lancer via xvfb-run -a)')

        pc = load_module(PRIVACY_CHECK_PATH, 'antyx_pc_cmp')
        with tempfile.TemporaryDirectory(prefix='antyx-pc-cmp-') as tmp:
            for src in (PRIVACY_CHECK_PATH, LAUNCHER_PATH, BRIDGE_PATH):
                shutil.copy2(src, Path(tmp) / src.name)
            r = sp.run(
                [*PYTHON, str(Path(tmp) / 'privacy_check.py'), '--compare'],
                cwd=tmp, env=dict(os.environ), capture_output=True, text=True, timeout=65,
            )
            self.assertEqual(r.returncode, 0, f'rc={r.returncode} err={r.stderr}')
            lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1, r.stdout)
            report = json.loads(lines[0])
            self.assertEqual(set(report.keys()), {'before', 'after', 'checks'})
            before = report['before']
            after = report['after']
            self.assertEqual(len(before), len(pc.CHECK_SPECS))
            self.assertEqual(len(after), len(pc.CHECK_SPECS))
            self.assertTrue(all(c in '01' for c in before + after))
            self.assertEqual(report['checks'], pc.build_report(after)['checks'])
            # No raw host path or profile leak in JSON output.
            self.assertNotIn(str(Path.home()), lines[0])
            self.assertNotIn('/tmp/home', lines[0])
            # Hardening must measurably improve core protections over fresh unhardened Firefox.
            for idx in (0, 1, 2, 4, 5, 6, 8):
                self.assertEqual(before[idx], '0', f'expected unhardened check {idx} to be 0: {before}')
                self.assertEqual(after[idx], '1', f'expected hardened check {idx} to be 1: {after}')

    @unittest.skipUnless(os.access('/usr/lib/firefox/firefox', os.X_OK) and os.environ.get('DISPLAY'),
                         'Mint et Firefox natif requis')
    def test_live_report_and_cancel(self):
        with tempfile.TemporaryDirectory(prefix='antyx-pc-ui-') as tmp:
            for src in (PRIVACY_CHECK_PATH, LAUNCHER_PATH, BRIDGE_PATH, ROOT / 'tools/surface.py'):
                shutil.copy2(src, Path(tmp) / src.name)
            args = [*PYTHON, str(Path(tmp) / 'privacy_check.py'), '--report']
            r = sp.run(args, cwd=tmp, capture_output=True, timeout=82)
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads(r.stdout)
            self.assertEqual(set(report), {'host','box','before','after','checks','standard','protected'})
            self.assertEqual(set(report['host']), {'files','environment','loopback','machine','resolver'})
            self.assertEqual(set(report['box']), set(report['host']))
            for name in ('files','environment','loopback'):
                self.assertIs(report['host'][name], True)
            for value in report['box'].values():
                self.assertIs(value, False)
            for key in ('standard', 'protected'):
                self.assertEqual(len(report[key]), 6)
                self.assertTrue(all(type(v) is int for v in report[key]))
            self.assertNotIn(b'/tmp/', r.stdout)
            self.assertNotIn(b'127.0.0.1', r.stdout)
            for phase in (b'STANDARD', b'HARDENED'):
                with sp.Popen(args, cwd=tmp, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0) as proc:
                    try:
                        for expected in [b'STANDARD', b'HARDENED']:
                            self.assertTrue(select.select([proc.stderr], [], [], 40)[0])
                            self.assertEqual(proc.stderr.readline().strip(), expected)
                            if phase == expected:
                                break
                        proc.terminate()
                        self.assertEqual(proc.wait(timeout=8), 69)
                        self.assertFalse(proc.stdout.read())
                    finally:
                        if proc.poll() is None:
                            proc.kill()

    def pc_specs(self):
        return load_module(PRIVACY_CHECK_PATH, 'antyx_pc_specs').CHECK_SPECS


if __name__ == '__main__':
    unittest.main()
