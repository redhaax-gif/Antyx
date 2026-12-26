"""Offline regression checks. CI never contacts BrowserLeaks."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

script = Path(__file__).resolve().parents[1] / 'tools' / 'online_check.py'
spec = importlib.util.spec_from_file_location('online_check', script)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class OnlineCheck(unittest.TestCase):
    def test_explicit_opt_in(self):
        for args in ([], ['--other'], ['--observe']):
            r = subprocess.run([sys.executable, '-I', '-B', str(script), *args],
                               capture_output=True, timeout=5)
            self.assertEqual(r.returncode, 64)
            self.assertFalse(r.stdout)

    def test_scope_and_missing_data(self):
        self.assertEqual(len(audit.PAGES), 24)
        for host in audit.HOSTS:
            self.assertTrue(host == 'browserleaks.com' or host.endswith('.browserleaks.com'))
        for page in audit.PAGES:
            self.assertEqual(audit.classify(page, ''), 'unknown')
            self.assertEqual(audit.classify(page, 'Loading...'), 'unknown')

    def test_no_raw_values(self):
        self.assertEqual(audit.classify('ip', 'IP Address\t192.0.2.1'), 'visible')
        self.assertEqual(audit.classify('fonts', 'Fingerprint\t' + 'a' * 32), 'signature')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\tfalse'), 'disabled')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\t✖ false'), 'disabled')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\ttrue'), 'unknown')
        self.assertEqual(audit.classify('dns', 'DNS Error'), 'error')


if __name__ == '__main__':
    unittest.main()
