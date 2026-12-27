"""Linux Mint, real host-to-box traffic on loopback only."""
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import unittest
from test_linux_launcher import load_launcher, LAUNCHER_PATH, PYTHON

PROBE = """
import os, socket, sys
assert not os.path.exists(sys.argv[1])
assert not os.path.exists('/run/user')
assert os.path.exists('/etc/resolv.conf')
assert 'HOST_MARKER' not in os.environ
assert 'CapEff:\\t0000000000000000' in open('/proc/self/status').read()
peer=socket.socket(socket.AF_UNIX)
try:
    peer.connect(chr(0)+sys.argv[2])
except PermissionError:
    pass
else:
    raise RuntimeError('abstract socket accessible')
with socket.create_connection(('127.0.0.1',int(sys.argv[3])),timeout=4) as outgoing:
    with socket.socket() as incoming:
        incoming.bind(('127.0.0.1',0))
        incoming.listen()
        incoming.settimeout(4)
        outgoing.sendall(str(incoming.getsockname()[1]).encode()+b'\\n')
        client,_=incoming.accept()
        with client:
            client.settimeout(4)
            assert client.recv(1)==b'A'
            client.sendall(b'B')
"""

class Direct(unittest.TestCase):
    def test_explicit_and_exclusive(self):
        launcher=load_launcher()
        target=str(Path('/usr/bin/python3').resolve())
        self.assertIn('--unshare-net',launcher.command(target,None,None))
        for env in ({'ANTYX_SOCKS5':'127.0.0.1:1080'}, {'ANTYX_ALLOW':'example.com'},
                    {'ANTYX_PROXY_APP':target},{'ANTYX_DEKTES':'1'}):
            result=sp.run(PYTHON+[str(LAUNCHER_PATH),'--direct',target],env=env,timeout=5)
            self.assertEqual(result.returncode,69)

    def test_direct_and_confinement(self):
        launcher=load_launcher()
        target=str(Path('/usr/bin/python3').resolve())
        name='antyx-test-'+os.urandom(8).hex()
        with tempfile.NamedTemporaryFile() as marker, socket.socket() as server, socket.socket(socket.AF_UNIX) as abstract:
            abstract.bind(chr(0)+name)
            abstract.listen()
            server.bind(('127.0.0.1',0))
            server.listen()
            server.settimeout(6)
            args=launcher.command(target,None,None,direct=True)
            args+=['-I','-B','-c',PROBE,marker.name,name,str(server.getsockname()[1])]
            with sp.Popen(args,env={'HOST_MARKER':'private'},preexec_fn=launcher.direct_guard) as child:
                conn,_=server.accept()
                with conn:
                    conn.settimeout(4)
                    port=int(conn.makefile('rb').readline(10))
                with socket.create_connection(('127.0.0.1',port),timeout=4) as inbound:
                    inbound.sendall(b'A')
                    self.assertEqual(inbound.recv(1),b'B')
                self.assertEqual(child.wait(timeout=5),0)

if __name__=='__main__':
    unittest.main()
