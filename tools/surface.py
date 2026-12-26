"""Compare the same local resource probes on Mint and inside the launcher."""
import json
from pathlib import Path
import socket
import subprocess as sp
import tempfile


# Fixed code, no user commands or data, only synthetic markers and access checks.
PROBE = r"""
import errno, json, os, socket, sys
marker, port = sys.argv[1:]
def readable(path):
    try:
        # Never read the machine ID or DNS configuration.
        with open(path, 'rb'):
            return True
    except (FileNotFoundError, PermissionError):
        return False

with socket.socket() as client:
    client.settimeout(1)
    rc = client.connect_ex(('127.0.0.1', int(port)))
    if rc not in (0, errno.ECONNREFUSED, errno.ENETUNREACH):
        sys.exit(69)
print(json.dumps(dict(
    files=readable(marker),
    machine=readable('/etc/machine-id'),
    resolver=readable('/etc/resolv.conf'),
    environment=os.environ.get('ANTYX_CONTROL') == 'sample',
    loopback=rc == 0,
)))
"""
KEYS = {'files', 'machine', 'resolver', 'environment', 'loopback'}


def compare(launcher, display, cookie):
    base = launcher.command('/usr/lib/firefox/firefox', display, cookie)
    if base[-2:] != ['--', '/usr/lib/firefox/firefox'] or '--unshare-net' not in base:
        raise ValueError('invalid sandbox command')
    with tempfile.TemporaryDirectory(prefix='antyx-proof-', dir='/tmp') as tmp, socket.socket() as server:
        marker = Path(tmp) / 'sample'
        marker.touch(mode=0o600)
        server.bind(('127.0.0.1', 0))
        server.listen(2)
        server.settimeout(1)
        cmd = ['/usr/bin/python3', '-I', '-B', '-c', PROBE, str(marker), str(server.getsockname()[1])]
        def measure(args):
            proc = sp.run(args, cwd=tmp, env={'ANTYX_CONTROL': 'sample'}, close_fds=True,
                          stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                          timeout=5, check=True, preexec_fn=launcher.child_guard)
            record = json.loads(proc.stdout)
            if set(record) != KEYS or not all(type(v) is bool for v in record.values()):
                raise ValueError('invalid measurement')
            return record
        host = measure(cmd)
        if not (host['loopback'] and host['files'] and host['environment']):
            raise ValueError('missing host witness')
        server.accept()[0].close()
        box = measure(base[:-2] + ['--', *cmd])
        server.setblocking(False)
        try:
            server.accept()[0].close()
            box['loopback'] = True
        except BlockingIOError:
            pass
        return {'host': host, 'box': box}
