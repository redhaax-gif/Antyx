"""One fixed X11 client per disposable Linux session. No host display in the box."""
import ctypes
import os
from pathlib import Path
import select
import signal
import struct
import subprocess as sp
import sys
import tempfile
import time

APPS = {'xclock': 'Horloge', 'xcalc': 'Calculatrice', 'xeyes': 'Yeux', 'xedit': 'Éditeur'}
PARENT = os.getpid()
LIBC = ctypes.CDLL(None, use_errno=True)
stopping = False


def request_stop(*_):
    global stopping
    stopping = True


def child_guard():
    # Linux PR_SET_PDEATHSIG. This helper is single threaded.
    if LIBC.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != PARENT:
        os._exit(69)


def auth_file(path):
    # FamilyWild and empty display number match the number allocated by -displayfd.
    # This cookie is generated for one private display only.
    with path.open('xb') as f:
        f.write(struct.pack('>H', 65535))
        for field in (b'', b'', b'MIT-MAGIC-COOKIE-1', os.urandom(16)):
            f.write(struct.pack('>H', len(field)) + field)


def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=1)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def command(app, display, cookie):
    sock = '/tmp/.X11-unix/X' + display
    args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-net', '--unshare-ipc',
            '--unshare-pid', '--unshare-uts', '--die-with-parent', '--new-session',
            '--clearenv', '--ro-bind', '/usr', '/usr']
    for path in ('/bin', '/lib', '/lib64'):
        if os.path.islink(path):
            args.extend(['--symlink', os.readlink(path), path])
        elif os.path.isdir(path):
            args.extend(['--ro-bind', path, path])
    for path in ('/etc/fonts', '/etc/ld.so.cache', '/etc/X11/app-defaults'):
        args.extend(['--ro-bind-try', path, path])
    return args + ['--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                   '--dir', '/tmp/home', '--chdir', '/tmp/home',
                   '--ro-bind', sock, sock, '--ro-bind', str(cookie), '/run/auth',
                   '--setenv', 'DISPLAY', ':' + display, '--setenv', 'XAUTHORITY', '/run/auth',
                   '--setenv', 'HOME', '/tmp/home', '--setenv', 'LANG', 'C.UTF-8',
                   '--', '/usr/bin/' + app]


def run(app):
    if app not in APPS or not os.environ.get('DISPLAY'):
        return 69
    for exe in (app, 'Xephyr', 'bwrap', 'xwininfo'):
        if not os.access('/usr/bin/' + exe, os.X_OK):
            return 69
    host = {k: os.environ[k] for k in ('DISPLAY', 'XAUTHORITY', 'HOME') if k in os.environ}
    host.update(PATH='/usr/bin:/bin', LANG='C.UTF-8')
    with tempfile.TemporaryDirectory(prefix='antyx-', dir='/tmp') as tmp:
        cookie = Path(tmp) / 'auth'
        auth_file(cookie)
        server = client = None
        try:
            server = sp.Popen(['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                               '-screen', '800x560', '-nolisten', 'tcp', '-noreset',
                               '-no-host-grab', '-extension', 'MIT-SHM',
                               '-title', 'Antyx — ' + APPS[app] + ' (hors ligne)'],
                              env=host, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                              preexec_fn=child_guard)
            until = time.monotonic() + 8
            while not select.select([server.stdout], [], [], .08)[0]:
                if stopping or time.monotonic() >= until:
                    return 69
            display = server.stdout.readline(12).strip().decode('ascii')
            if not display.isdecimal() or server.poll() is not None or stopping:
                return 69
            sock = Path('/tmp/.X11-unix/X' + display)
            if not sock.is_socket() or sock.stat().st_uid != os.getuid():
                return 69
            client = sp.Popen(command(app, display, cookie), env={}, cwd=tmp,
                              stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                              preexec_fn=child_guard)
            ready = False
            while not stopping and server.poll() is None and client.poll() is None:
                if not ready:
                    if time.monotonic() >= until:
                        return 69
                    listing = sp.run(['/usr/bin/xwininfo', '-root', '-tree'],
                                     env={'DISPLAY': ':' + display, 'XAUTHORITY': str(cookie)},
                                     stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=1, check=True)
                    for line in listing.stdout.splitlines():
                        parts = line.split()
                        if not parts or not parts[0].startswith(b'0x') or app.encode() not in line.lower():
                            continue
                        win = sp.run(['/usr/bin/xwininfo', '-id', parts[0]],
                                     env={'DISPLAY': ':' + display, 'XAUTHORITY': str(cookie)},
                                     stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=1)
                        if b'Map State: IsViewable' in win.stdout:
                            ready = True
                            print('READY', flush=True)
                            break
                time.sleep(.1)
            if stopping:
                return 0
            if not ready or server.poll() is not None:
                return 69
            return 0 if client.returncode == 0 else 69
        finally:
            stop(client)
            stop(server)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        sys.exit(run(sys.argv[1]) if len(sys.argv) == 2 else 64)
    except (OSError, ValueError, sp.SubprocessError):
        sys.exit(69)
