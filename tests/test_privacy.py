"""Profile invariants and fail-closed SOCKS session on a private Xvfb display."""
import importlib.util
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Privacy(unittest.TestCase):
    def test_profile(self):
        bridge = load(ROOT / 'tools/bridge.py')
        for port in (None, 12345):
            prefs = bridge.preferences(port)
            for key in ('privacy.resistFingerprinting', 'privacy.globalprivacycontrol.enabled',
                        'webgl.disabled', 'privacy.trackingprotection.enabled'):
                self.assertIs(prefs[key], True)
            for key in ('media.peerconnection.enabled', 'geo.enabled', 'media.navigator.enabled',
                        'dom.webgpu.enabled', 'network.proxy.failover_direct'):
                self.assertIs(prefs[key], False)
            for key in ('camera', 'microphone', 'geo'):
                self.assertEqual(prefs['permissions.default.' + key], 2)
            if port is None:
                self.assertNotIn('network.proxy.ssl', prefs)
            else:
                self.assertEqual(prefs['network.proxy.ssl'], '127.0.0.1')
                self.assertEqual(prefs['network.proxy.ssl_port'], port)

    def test_proxy_loss_stops_session(self):
        self.assertTrue(os.environ.get('DISPLAY'), 'run via xvfb-run')
        proxy = load(ROOT / 'tests/test_socks.py').EphemeralSocks5Server()
        target = '/usr/bin/xclock'
        env = dict(os.environ, ANTYX_ALLOW='example.org', ANTYX_PROXY_APP=target,
                   ANTYX_SOCKS5=f'127.0.0.1:{proxy.port}')
        cmd = [sys.executable, '-I', '-B', str(ROOT / 'tools/launcher.py'), target]
        try:
            with sp.Popen(cmd, env=env, stdout=sp.PIPE) as proc:
                try:
                    self.assertTrue(select.select([proc.stdout], [], [], 14)[0])
                    self.assertEqual(proc.stdout.readline(), b'READY\n')
                    start = time.monotonic()
                    proxy.stop()
                    self.assertEqual(proc.wait(timeout=9), 69)
                    print('Proxy coupé, session fermée en %.2f s' % (time.monotonic() - start))
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=6)
            # Even with a valid allowlist, no degraded launch when the proxy is unavailable.
            fail = sp.run(cmd, env=env, capture_output=True, timeout=9)
            self.assertEqual(fail.returncode, 69)
            self.assertNotIn(b'READY', fail.stdout)
        finally:
            proxy.stop()


if __name__ == '__main__':
    unittest.main()
