"""Contrôle indépendant de la sonde GUI, sans connexion au bureau."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]
PROBE = 'tools/probe_gui.py'
SYSTEM = Path('/usr/bin/Xvfb')
DIGEST = '4adf27968d6f78f329f88beb71cbd3d181fa2018850a95ae3716afae2ae236c9'

RUNNER = """
import importlib.util
import sys
path, token, source = sys.argv[1:]
sys.argv = [path, token]
spec = importlib.util.spec_from_file_location('probe_gui', path)
probe = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = probe
spec.loader.exec_module(probe)
if probe.XVFB_SOURCE != '/usr/bin/Xvfb':
    raise RuntimeError('source Xvfb par défaut inattendue')
probe.XVFB_SOURCE = source
code = probe.main(sys.argv)
if type(code) is not int:
    raise TypeError('code de retour non entier')
sys.exit(code)
"""


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('clé JSON dupliquée')
    return result


class Gui(unittest.TestCase):
    def source(self, directory):
        if SYSTEM.exists():
            return SYSTEM
        source = os.environ.get('ANTYX_TEST_XVFB')
        self.assertTrue(source, 'Xvfb absent et ANTYX_TEST_XVFB non défini')
        private = directory / 'Xvfb'
        with open(source, 'rb') as original, private.open('xb') as copy:
            data = original.read(16 * 1024 * 1024 + 1)
            self.assertLessEqual(len(data), 16 * 1024 * 1024)
            copy.write(data)
        self.assertEqual(hashlib.sha256(private.read_bytes()).hexdigest(), DIGEST)
        private.chmod(0o500)
        return private

    def quiet(self):
        self.assertFalse(select.select([self.listener], [], [], 0.1)[0],
                         'connexion au témoin Unix hôte')

    def invoke(self, source):
        command = ['/usr/bin/python3', '-I', '-B', '-c', RUNNER,
                   PROBE, self.token, str(source)]
        env = dict(DISPLAY=':96', XAUTHORITY=str(self.auth), ANTYX_CANARY=self.token)
        with subprocess.Popen(command, cwd=ROOT, env=env, start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, close_fds=True) as proc:
            try:
                out, err = proc.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2)
                self.fail('délai de la sonde dépassé')
        self.quiet()
        self.assertEqual(self.auth.read_bytes(), self.token.encode('ascii'))
        self.assertTrue(self.address.is_socket())
        return proc.returncode, out, err

    def test_gui(self):
        self.token = secrets.token_hex(16)
        data = self.token.encode('ascii')
        self.auth = Path('/tmp') / ('.antyx-' + self.token)
        self.address = Path('/tmp') / ('.antyx-socket-' + self.token)
        with ExitStack() as stack:
            temporary = tempfile.TemporaryDirectory()
            directory = Path(temporary.name)
            stack.callback(self.check_cleanup, directory)
            stack.enter_context(temporary)
            source = self.source(directory)
            with self.auth.open('xb') as stream:
                stack.callback(self.auth.unlink)
                self.auth.chmod(0o600)
                stream.write(data)
            self.assertEqual(self.auth.read_bytes(), data)
            self.listener = stack.enter_context(socket.socket(socket.AF_UNIX))
            self.listener.settimeout(2)
            self.listener.bind(str(self.address))
            stack.callback(self.address.unlink)
            self.address.chmod(0o600)
            self.listener.listen(4)
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2)
                client.connect(str(self.address))
                client.sendall(data)
                with self.listener.accept()[0] as peer:
                    peer.settimeout(2)
                    self.assertEqual(peer.recv(32, socket.MSG_WAITALL), data)
            self.quiet()
            self.assertTrue((ROOT / PROBE).is_file(), 'sonde GUI absente')
            code, out, err = self.invoke(directory / 'absent')
            self.assertEqual(code, 69, err)
            self.assertEqual(out, b'')
            code, out, err = self.invoke(source)
            self.assertEqual(code, 0, err)
            report = json.loads(out.decode('utf-8'), object_pairs_hook=unique)
            self.assertIsInstance(report, dict)
            self.assertEqual(set(report), {'token', 'map_state', 'netns',
                                           'host_blocked', 'clean'})
            self.assertEqual(report['token'], self.token)
            self.assertEqual(report['map_state'], 'IsViewable')
            self.assertIs(report['host_blocked'], True)
            self.assertIs(report['clean'], True)
            self.assertIsInstance(report['netns'], str)
            self.assertRegex(report['netns'], r'\Anet:\[[1-9][0-9]*\]\Z')
            self.assertNotEqual(report['netns'], os.readlink('/proc/self/ns/net'))

    def check_cleanup(self, directory):
        for path in (self.auth, self.address, directory):
            self.assertFalse(os.path.lexists(path), path)


if __name__ == '__main__':
    unittest.main()
