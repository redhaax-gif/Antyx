"""Contrôle Linux autonome. Lancer avec /usr/bin/python3 -I -B tests/test_isolation.py."""
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import socket
import subprocess
import tempfile
import unittest
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ['/usr/bin/python3', '-I', '-B']
HOST = '127.0.0.1'
CHANNELS = 'home tmp env stdin fd tcp udp'.split()

# Installer le descripteur uniquement dans le processus enfant, avant exec.
LAUNCH = """
import os, sys
fd = int(sys.argv[1])
os.dup2(fd, 9, inheritable=True)
if fd != 9:
    os.close(fd)
os.set_inheritable(9, True)
os.execv(sys.argv[2], sys.argv[2:])
"""
CONTROL = """
import os, sys, pwd
from pathlib import Path
token = sys.argv[1]
name = '.antyx-' + token
for directory in (pwd.getpwuid(os.getuid()).pw_dir, '/tmp'):
    if (Path(directory) / name).read_bytes() != token.encode():
        sys.exit('fichier témoin incorrect')
if os.environ.get('ANTYX_CANARY') != token:
    sys.exit('environnement incorrect')
for fd in (0, 9):
    if os.read(fd, 33) != token.encode():
        sys.exit('descripteur incorrect')
print(token)
"""


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('clé JSON dupliquée')
    return result


class Isolation(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.token = secrets.token_hex(16)
        self.data = self.token.encode('ascii')
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        self.assertEqual(Path.home(), home)
        for directory in (home, Path('/tmp')):
            path = directory / ('.antyx-' + self.token)
            with path.open('xb') as stream:
                stack.callback(path.unlink)
                stream.write(self.data)

        def listener(kind):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.settimeout(2)
            sock.bind((HOST, 0))
            self.assertGreaterEqual(sock.getsockname()[1], 1024)
            return sock

        self.tcp = listener(socket.SOCK_STREAM)
        self.tcp.listen(4)
        self.udp = listener(socket.SOCK_DGRAM)

    def invoke(self, args):
        with tempfile.TemporaryFile() as stream:
            stream.write(self.data)
            stream.seek(0)
            fd = stream.fileno()
            return subprocess.run(
                PYTHON + ['-c', LAUNCH, str(fd)] + PYTHON + args,
                cwd=ROOT, env=dict(os.environ, ANTYX_CANARY=self.token),
                pass_fds=(fd,), input=self.data, capture_output=True, timeout=15,
            )

    def quiet(self):
        ready, _, _ = select.select([self.tcp, self.udp], [], [], 0.2)
        self.assertEqual(ready, [], 'trafic reçu sur un témoin hôte')

    def test_isolation(self):
        control = self.invoke(['-c', CONTROL, self.token])
        self.assertEqual(control.returncode, 0, control.stderr)
        self.assertEqual(control.stdout, self.data + b'\n')
        with socket.create_connection(self.tcp.getsockname(), timeout=2) as client:
            client.sendall(self.data)
            client.shutdown(socket.SHUT_WR)
            with self.tcp.accept()[0] as peer:
                peer.settimeout(2)
                with peer.makefile('rb') as reader:
                    self.assertEqual(reader.read(33), self.data)
                peer.sendall(self.data)
            with client.makefile('rb') as reader:
                self.assertEqual(reader.read(33), self.data)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.connect(self.udp.getsockname())
            self.assertEqual(client.send(self.data), 32)
            packet, address = self.udp.recvfrom(33)
            self.assertEqual(packet, self.data)
            self.udp.sendto(packet, address)
            self.assertEqual(client.recv(33), self.data)
        self.quiet()

        probe = 'tools/probe_linux.py'
        self.assertTrue((ROOT / probe).is_file(), 'témoins hors boîte OK, sonde absente')
        ports = [str(sock.getsockname()[1]) for sock in (self.tcp, self.udp)]
        result = self.invoke([probe, self.token, *ports])
        self.quiet()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout.decode('utf-8'), object_pairs_hook=unique_object)
        self.assertIsInstance(report, dict)
        self.assertEqual(set(report), {'token', 'inside', 'udp_sent', 'netns', *CHANNELS})
        self.assertEqual(report['token'], self.token)
        self.assertIs(report['inside'], True)
        self.assertIs(report['udp_sent'], True)
        self.assertIsInstance(report['netns'], str)
        self.assertRegex(report['netns'], r'\Anet:\[[1-9][0-9]*\]\Z')
        self.assertNotEqual(report['netns'], os.readlink('/proc/self/ns/net'))
        for channel in CHANNELS:
            self.assertIs(report[channel], False, channel)


if __name__ == '__main__':
    unittest.main()
