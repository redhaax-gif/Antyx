"""Local integration of the launcher, private display, gateway and SOCKS5 failover."""
import importlib.util
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fixture', HERE / 'test_socks.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class RelaySession(unittest.TestCase):
    def relay(self):
        relay = fixture.EphemeralSocks5Server()
        self.addCleanup(relay.stop)
        return relay

    def start(self, endpoints):
        target = '/usr/bin/xclock'
        env = dict(os.environ, ANTYX_ALLOW='example.org', ANTYX_PROXY_APP=target,
                   ANTYX_SOCKS5=','.join(endpoints), ANTYX_SCREEN='1024x700')
        proc = sp.Popen([sys.executable, '-I', '-B', str(HERE.parent / 'tools/launcher.py'), target],
                        env=env, stdout=sp.PIPE, bufsize=0)

        def stop():
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=6)
            proc.stdout.close()

        self.addCleanup(stop)
        self.proc = proc
        self.lines = set()

    def expect(self, *expected):
        deadline = time.monotonic() + 14
        while not set(expected).issubset(self.lines):
            delay = deadline - time.monotonic()
            self.assertTrue(delay > 0 and select.select([self.proc.stdout], [], [], delay)[0], self.lines)
            line = self.proc.stdout.readline().strip()
            self.assertTrue(line, self.lines)
            self.assertNotIn(b'127.0.0.1', line)
            self.lines.add(line)
        self.assertIsNone(self.proc.poll())

    def test_running_then_exhaustion(self):
        first, second = self.relay(), self.relay()
        self.start([f'127.0.0.1:{relay.port}' for relay in (first, second)])
        self.expect(b'READY', b'EVENT RELAY active 1 2')
        first.stop()
        self.expect(b'EVENT RELAY switching 1 2', b'EVENT RELAY active 2 2')
        self.assertGreater(second.probes, 0)
        second.stop()
        self.assertEqual(self.proc.wait(timeout=12), 69)

    def test_cancel_stalled_probe(self):
        with socket.socket() as stalled:
            stalled.bind(('127.0.0.1', 0))
            stalled.listen()
            stalled.settimeout(5)
            self.start([f'127.0.0.1:{stalled.getsockname()[1]}', '127.0.0.1:1'])
            with stalled.accept()[0] as peer:
                peer.settimeout(3)
                self.assertEqual(peer.recv(3, socket.MSG_WAITALL), b'\x05\x01\x00')
                self.proc.terminate()
                self.proc.wait(timeout=3)
                self.assertNotIn(b'READY', self.proc.stdout.read())
                self.assertEqual(peer.recv(1), b'')

    def test_reject_entire_list(self):
        good = self.relay()
        self.start([f'127.0.0.1:{good.port}', '192.168.0.1:1080'])
        self.assertEqual(self.proc.wait(timeout=6), 69)
        self.assertNotIn(b'READY', self.proc.stdout.read())
        self.assertEqual(good.probes, 0)


if __name__ == '__main__':
    unittest.main()
