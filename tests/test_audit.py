"""Tests unitaires et réels hors ligne du centre d'audit tools/audit.py."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess as sp
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUDIT_PATH = ROOT / 'tools' / 'audit.py'
SIBLING_SCRIPTS = (
    'launcher.py', 'gateway.py', 'bridge.py', 'privacy_check.py', 'online_check.py', 'audit.py'
)
PYTHON = ['/usr/bin/python3', '-I', '-B']


def load_audit():
    spec = importlib.util.spec_from_file_location('antyx_audit_mod', AUDIT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AuditScoringUnitTests(unittest.TestCase):
    def setUp(self):
        self.audit = load_audit()

    def test_weights_sum_to_100(self):
        self.assertEqual(sum(self.audit.CATEGORY_WEIGHTS.values()), 100)
        self.assertEqual(len(self.audit.CATEGORY_WEIGHTS), 8)

    def test_critical_fail_and_critical_unknown_force_null_score(self):
        mk = self.audit._make_check
        # Critical fail => score None, critical True
        rep_fail = self.audit.compute_summary('full', [
            mk('c1', 'isolation_systeme', 'NS', 'fail', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c2', 'reseau', 'Net', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
        ])
        self.assertIsNone(rep_fail['score'])
        self.assertTrue(rep_fail['critical'])
        self.assertEqual(rep_fail['confidence'], 'faible')
        self.assertIn('Échec critique', rep_fail['verdict'])

        # Critical unknown => score None, critical False, non concluant
        rep_unk = self.audit.compute_summary('full', [
            mk('c1', 'isolation_systeme', 'NS', 'unknown', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c2', 'reseau', 'Net', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
        ])
        self.assertIsNone(rep_unk['score'])
        self.assertFalse(rep_unk['critical'])
        self.assertEqual(rep_unk['confidence'], 'faible')
        self.assertIn('Non concluant', rep_unk['verdict'])
        self.assertEqual(rep_unk['coverage'], 50)

    def test_weighted_score_and_na_handling(self):
        mk = self.audit._make_check
        # Firefox NA in full mode prevents 'élevée' confidence; non-critical fail prevents 'conformes'
        rep = self.audit.compute_summary('full', [
            mk('c1', 'isolation_systeme', 'NS', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c2', 'reseau', 'Net', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c3', 'navigateur', 'FF', 'na', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c4', 'materiel', 'Dev', 'fail', False, 'm', 'e', 'o', 'a', 'l'),
        ])
        # isolation(20) + reseau(20) passed, materiel(10) failed => 40/50 = 80
        self.assertEqual(rep['score'], 80)
        self.assertFalse(rep['critical'])
        self.assertEqual(rep['coverage'], 100)
        self.assertEqual(rep['confidence'], 'moyenne')
        self.assertNotIn('conformes', rep['verdict'])

        # Score >= 85 with a non-critical fail STILL prevents 'conformes'
        rep_92 = self.audit.compute_summary('deep', [
            mk('c1', 'isolation_systeme', 'NS', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c2', 'reseau', 'Net', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c3', 'navigateur', 'FF1', 'pass', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c4', 'navigateur', 'FF2', 'fail', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c5', 'donnees_personnelles', 'D', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c6', 'materiel', 'M', 'pass', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c7', 'persistance', 'P', 'pass', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c8', 'incidents', 'I', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c9', 'transparence', 'T', 'pass', False, 'm', 'e', 'o', 'a', 'l'),
        ])
        self.assertGreaterEqual(rep_92['score'], 90)
        self.assertEqual(rep_92['confidence'], 'élevée')
        self.assertNotIn('conformes', rep_92['verdict'])

        # Non-critical unknown prevents 'conformes' and 'élevée'
        rep_unk = self.audit.compute_summary('full', [
            mk('c1', 'isolation_systeme', 'NS', 'pass', True, 'm', 'e', 'o', 'a', 'l'),
            mk('c2', 'navigateur', 'FF', 'pass', False, 'm', 'e', 'o', 'a', 'l'),
            mk('c3', 'transparence', 'T', 'unknown', False, 'm', 'e', 'o', 'a', 'l'),
        ])
        self.assertNotIn('conformes', rep_unk['verdict'])
        self.assertNotEqual(rep_unk['confidence'], 'élevée')

    def test_transparency_unknown_when_no_events(self):
        runner = self.audit.AuditRunner('quick')
        runner.observed_events = []
        runner._run_transparency_hygiene_check()
        self.assertEqual(len(runner.checks), 1)
        self.assertEqual(runner.checks[0]['status'], 'unknown')

    def test_invalid_cli_args_refused(self):
        r = sp.run([*PYTHON, str(AUDIT_PATH), 'invalid'], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 64)
        self.assertEqual(r.stdout.strip(), '')


class AuditLiveIntegrationTests(unittest.TestCase):
    def _run_extracted(self, mode: str, timeout: float = 45.0):
        with tempfile.TemporaryDirectory(prefix='antyx-audit-t-') as tmp:
            for name in SIBLING_SCRIPTS:
                shutil.copy2(ROOT / 'tools' / name, Path(tmp) / name)
            r = sp.run(
                [*PYTHON, str(Path(tmp) / 'audit.py'), mode],
                cwd=tmp, env=dict(os.environ), capture_output=True, text=True, timeout=timeout,
            )
            return r

    def _assert_valid_report(self, rep: dict, expected_mode: str):
        self.assertEqual(rep['version'], '1.0')
        self.assertEqual(rep['mode'], expected_mode)
        self.assertIn(rep['confidence'], ('faible', 'moyenne', 'élevée'))
        self.assertIsInstance(rep['coverage'], int)
        self.assertGreaterEqual(rep['coverage'], 0)
        self.assertLessEqual(rep['coverage'], 100)
        self.assertIsInstance(rep['critical'], bool)
        self.assertIsInstance(rep['verdict'], str)
        self.assertTrue(rep['verdict'])
        if rep['score'] is not None:
            self.assertIsInstance(rep['score'], int)
            self.assertGreaterEqual(rep['score'], 0)
            self.assertLessEqual(rep['score'], 100)
        required_keys = {
            'id', 'category', 'name', 'status', 'critical',
            'method', 'expected', 'observed', 'advice', 'limits', 'duration_ms',
        }
        for chk in rep['checks']:
            self.assertEqual(set(chk.keys()), required_keys)
            self.assertIn(chk['status'], ('pass', 'fail', 'unknown', 'na'))
            self.assertIsInstance(chk['duration_ms'], int)

    def test_quick_mode_real_offline(self):
        r = self._run_extracted('quick', timeout=25.0)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        rep = json.loads(lines[0])
        self._assert_valid_report(rep, 'quick')
        self.assertFalse(rep['critical'], rep)
        self.assertIsNotNone(rep['score'], rep)
        by_id = {c['id']: c['status'] for c in rep['checks']}
        self.assertEqual(by_id['sys_namespaces'], 'pass')
        self.assertEqual(by_id['sys_fs_readonly'], 'pass')
        self.assertEqual(by_id['net_offline_isolation'], 'pass')
        self.assertEqual(by_id['net_gateway_pre_dns_refusal'], 'pass')
        self.assertEqual(by_id['data_home_env_fd_blocked'], 'pass')
        self.assertEqual(by_id['deep_repeat_consistency'], 'na')

    def test_full_mode_real_offline(self):
        r = self._run_extracted('full', timeout=50.0)
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = json.loads(r.stdout.strip())
        self._assert_valid_report(rep, 'full')
        self.assertFalse(rep['critical'], rep)
        self.assertIsNotNone(rep['score'], rep)
        by_id = {c['id']: c['status'] for c in rep['checks']}
        self.assertEqual(by_id['net_socks5_remote_no_fallback'], 'pass')
        self.assertEqual(by_id['inc_gateway_drop_closes_box'], 'pass')
        self.assertEqual(by_id['inc_socks5_drop_exit_69'], 'pass')
        self.assertEqual(by_id['data_private_display_isolation'], 'pass')
        if os.access('/usr/lib/firefox/firefox', os.X_OK) and os.environ.get('DISPLAY'):
            self.assertEqual(by_id['nav_firefox_core'], 'pass')
            self.assertEqual(by_id['mat_firefox_gpu_media'], 'pass')
            self.assertIn(by_id['nav_firefox_surfaces'], ('pass', 'fail'))
            if by_id['nav_firefox_surfaces'] == 'fail':
                surf = next(c for c in rep['checks'] if c['id'] == 'nav_firefox_surfaces')
                self.assertIn('aucun envoi démontré', surf['observed'])
                self.assertNotIn('conformes', rep['verdict'])

    def test_deep_mode_real_offline(self):
        r = self._run_extracted('deep', timeout=60.0)
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = json.loads(r.stdout.strip())
        self._assert_valid_report(rep, 'deep')
        self.assertFalse(rep['critical'], rep)
        self.assertIsNotNone(rep['score'], rep)
        by_id = {c['id']: c['status'] for c in rep['checks']}
        self.assertEqual(by_id['deep_repeat_consistency'], 'pass')
        self.assertEqual(by_id['deep_gateway_sigterm_under_load'], 'pass')

    def test_sigterm_cancels_cleanly_without_json(self):
        with tempfile.TemporaryDirectory(prefix='antyx-audit-sig-') as tmp:
            for name in SIBLING_SCRIPTS:
                shutil.copy2(ROOT / 'tools' / name, Path(tmp) / name)
            proc = sp.Popen(
                [*PYTHON, str(Path(tmp) / 'audit.py'), 'deep'],
                cwd=tmp, env=dict(os.environ),
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            try:
                time.sleep(0.4)
                proc.terminate()
                out, _ = proc.communicate(timeout=6.0)
                self.assertIn(proc.returncode, (69, -signal.SIGTERM))
                self.assertEqual(out.strip(), b'')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == '__main__':
    unittest.main()
