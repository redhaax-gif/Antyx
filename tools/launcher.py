"""One isolated X11 ELF client per disposable Linux session."""
import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import pwd
import select
import signal
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time

APPS = {'xclock': 'Horloge', 'xcalc': 'Calculatrice', 'xeyes': 'Yeux', 'xedit': 'Éditeur'}
BLOCKED_NAMES = frozenset({
    'bwrap', 'xephyr', 'xvfb', 'sudo', 'su', 'pkexec',
    'mount', 'umount', 'fusermount', 'fusermount3',
    'passwd', 'chsh', 'newgrp', 'gpasswd',
})
SANDBOX_TARGET = '/run/antyx/target'
SANDBOX_HOSTNAME = 'antyx-box'
PARENT = os.getpid()
LIBC = ctypes.CDLL(None, use_errno=True)
stopping = False


@dataclass(frozen=True)
class Target:
    host_path: str
    sandbox_exe: str
    bind_single: bool
    label: str
    alias: str = ''


def request_stop(*_):
    global stopping
    stopping = True


def child_guard():
    # Linux PR_SET_PDEATHSIG. This helper is single threaded.
    if LIBC.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != PARENT:
        os._exit(69)


def _is_strictly_under(path: Path, root: Path) -> bool:
    if path == root:
        return False
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _real_home() -> Path:
    pw_dir = pwd.getpwuid(os.getuid()).pw_dir
    real = os.path.realpath(pw_dir)
    if not real.startswith('/') or real == '/':
        raise ValueError('invalid home directory')
    return Path(real)


def _safe_label(name: str) -> str:
    cleaned = ''.join(c for c in name if c.isascii() and (c.isalnum() or c in '._-'))[:32]
    return cleaned or 'Application'


def _open_verified_elf(path: str) -> int:
    if os.path.basename(path).lower() in BLOCKED_NAMES:
        raise ValueError('blocked executable')
    lst = os.lstat(path)
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError('not a regular file')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('not a regular file')
        if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError('setuid/setgid executable refused')
        if st.st_mode & stat.S_IWOTH:
            raise ValueError('world-writable executable refused')
        if (st.st_mode & 0o111) == 0 or not os.access(path, os.X_OK):
            raise ValueError('file is not executable')
        hdr = os.read(fd, 20)
        if len(hdr) < 18 or hdr[:4] != b'\x7fELF':
            raise ValueError('not an ELF binary')
        endian = hdr[5]
        if endian not in (1, 2):
            raise ValueError('invalid ELF endianness')
        e_type = struct.unpack('<H' if endian == 1 else '>H', hdr[16:18])[0]
        if e_type not in (2, 3):  # ET_EXEC or ET_DYN
            raise ValueError('ELF is not an executable')
        return fd
    except Exception:
        os.close(fd)
        raise


def open_target(raw_arg: str, home_dir=None):
    if not isinstance(raw_arg, str) or not raw_arg or len(raw_arg) > 4096:
        raise ValueError('invalid target argument')
    if raw_arg.startswith('-') or any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw_arg):
        raise ValueError('unsafe target argument')

    usr_root = Path('/usr')
    opt_root = Path('/opt')
    home_root = Path(os.path.realpath(str(home_dir))) if home_dir is not None else _real_home()

    if raw_arg in APPS:
        resolved = os.path.realpath('/usr/bin/' + raw_arg)
        if not _is_strictly_under(Path(resolved), usr_root):
            raise ValueError('alias escaped /usr')
        fd = _open_verified_elf(resolved)
        os.close(fd)
        return Target(host_path=resolved, sandbox_exe=resolved,
                      bind_single=False, label=APPS[raw_arg], alias=raw_arg), None

    if not raw_arg.startswith('/'):
        raise ValueError('absolute canonical path required')
    if os.path.normpath(raw_arg) != raw_arg or os.path.realpath(raw_arg) != raw_arg:
        raise ValueError('path must be canonical without symlinks')

    target_path = Path(raw_arg)
    in_usr = _is_strictly_under(target_path, usr_root)
    in_opt = _is_strictly_under(target_path, opt_root)
    in_home = home_root != Path('/') and _is_strictly_under(target_path, home_root)
    if not (in_usr or in_opt or in_home):
        raise ValueError('path outside allowed perimeter (/usr, /opt, home)')

    fd = _open_verified_elf(raw_arg)
    if in_usr:
        os.close(fd)
        return Target(host_path=raw_arg, sandbox_exe=raw_arg,
                      bind_single=False, label=_safe_label(target_path.name)), None
    return Target(host_path=raw_arg, sandbox_exe=SANDBOX_TARGET,
                  bind_single=True, label=_safe_label(target_path.name)), fd


def resolve_target(raw_arg: str, home_dir=None) -> Target:
    target, fd = open_target(raw_arg, home_dir=home_dir)
    if fd is not None:
        os.close(fd)
    return target


def auth_file(path):
    # FamilyWild and empty display number match the number allocated by -displayfd.
    # This cookie is generated for one private display only.
    with path.open('xb') as f:
        f.write(struct.pack('>H', 65535))
        for field in (b'', b'', b'MIT-MAGIC-COOKIE-1', os.urandom(16)):
            f.write(struct.pack('>H', len(field)) + field)
    path.chmod(0o600)


def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=1)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def command(target, display, cookie, target_fd=None):
    if isinstance(target, str):
        target = resolve_target(target)
    sock = '/tmp/.X11-unix/X' + display
    args = [
        '/usr/bin/bwrap',
        '--unshare-user', '--unshare-net', '--unshare-ipc',
        '--unshare-pid', '--unshare-uts', '--unshare-cgroup-try',
        '--disable-userns', '--assert-userns-disabled',
        '--cap-drop', 'ALL',
        '--hostname', SANDBOX_HOSTNAME,
        '--die-with-parent', '--new-session', '--clearenv',
        '--ro-bind', '/usr', '/usr',
    ]
    for path in ('/bin', '/lib', '/lib64'):
        if os.path.islink(path):
            args.extend(['--symlink', os.readlink(path), path])
        elif os.path.isdir(path):
            args.extend(['--ro-bind', path, path])
    for path in ('/etc/fonts', '/etc/ld.so.cache', '/etc/X11/app-defaults'):
        args.extend(['--ro-bind-try', path, path])
    args.extend([
        '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
        '--dir', '/tmp/home', '--chdir', '/tmp/home',
    ])
    if target.bind_single:
        src = f'/proc/self/fd/{target_fd}' if target_fd is not None else target.host_path
        args.extend(['--dir', '/run/antyx', '--ro-bind', src, target.sandbox_exe])
    args.extend([
        '--ro-bind', sock, sock,
        '--ro-bind', str(cookie), '/run/auth',
        '--setenv', 'DISPLAY', ':' + display,
        '--setenv', 'XAUTHORITY', '/run/auth',
        '--setenv', 'HOME', '/tmp/home',
        '--setenv', 'LANG', 'C.UTF-8',
        '--setenv', 'PATH', '/usr/bin:/bin',
        '--setenv', 'TMPDIR', '/tmp',
        '--', target.sandbox_exe,
    ])
    return args


def filtered_command(args, endpoint, custom_exe=None):
    if custom_exe is not None and not (
            custom_exe == SANDBOX_TARGET or custom_exe.startswith('/usr/')):
        raise ValueError('invalid sandbox target')
    if args[-2:] != ['--', custom_exe or '/usr/lib/firefox/firefox']:
        raise ValueError('unsupported client')
    return args[:-2] + [
        '--dir', '/run/antyx', '--ro-bind', str(endpoint), '/run/antyx/connect',
        '--ro-bind', str(Path(__file__).with_name('bridge.py')), '/run/antyx/bridge.py',
        '--', '/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py'] + ([custom_exe] if custom_exe else [])


def run(raw_arg):
    allow = os.environ.get('ANTYX_ALLOW', '')
    gateway_env = {'ANTYX_ALLOW': allow}
    if 'ANTYX_SOCKS5' in os.environ:
        if not allow or not os.environ['ANTYX_SOCKS5']:
            return 69
        gateway_env['ANTYX_SOCKS5'] = os.environ['ANTYX_SOCKS5']
    size = os.environ.get('ANTYX_SCREEN', '1024x700')
    if size not in ('1024x700', '1280x800', '1600x900'):
        return 69
    custom = os.environ.get('ANTYX_PROXY_APP', '')
    if custom and (not allow or not custom.startswith('/') or custom != raw_arg
                   or custom == '/usr/lib/firefox/firefox'):
        return 69
    if allow and not custom and raw_arg != '/usr/lib/firefox/firefox':
        return 69
    if not os.environ.get('DISPLAY'):
        return 69
    for exe in ('Xephyr', 'bwrap', 'xwininfo'):
        if not os.access('/usr/bin/' + exe, os.X_OK):
            return 69
    try:
        target, target_fd = open_target(raw_arg)
    except (OSError, ValueError):
        return 69
    host = {k: os.environ[k] for k in ('DISPLAY', 'XAUTHORITY', 'HOME') if k in os.environ}
    host.update(PATH='/usr/bin:/bin', LANG='C.UTF-8')
    try:
        with tempfile.TemporaryDirectory(prefix='antyx-', dir='/tmp') as tmp:
            os.chmod(tmp, 0o700)
            cookie = Path(tmp) / 'auth'
            auth_file(cookie)
            server = client = gateway = None
            try:
                if allow:
                    if stat.S_ISFIFO(os.fstat(1).st_mode):
                        os.set_blocking(1, False)
                    endpoint = Path(tmp) / 'connect'
                    gateway = sp.Popen(
                        ['/usr/bin/python3', '-I', '-B', str(Path(__file__).with_name('gateway.py')),
                         str(endpoint)], env=gateway_env, stdin=sp.DEVNULL,
                        stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0, preexec_fn=child_guard)
                    if (not select.select([gateway.stdout], [], [], 4)[0]
                            or gateway.stdout.readline(32).strip() != b'LISTENING'
                            or not endpoint.is_socket()):
                        return 69
                    os.set_blocking(gateway.stdout.fileno(), False)
                    pending = b''
                server = sp.Popen(['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                                   '-screen', size, '-resizeable', '-nolisten', 'tcp', '-noreset',
                                   '-no-host-grab', '-extension', 'MIT-SHM',
                                   '-title', 'Antyx — ' + target.label + (' (filtré)' if allow else ' (hors ligne)')],
                                  env=host, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                                  close_fds=True, preexec_fn=child_guard)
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
                pass_fds = (target_fd,) if target_fd is not None else ()
                args = command(target, display, cookie, target_fd=target_fd)
                if gateway:
                    args = filtered_command(args, endpoint, target.sandbox_exe if custom else None)
                elif target.sandbox_exe == '/usr/lib/firefox/firefox':
                    args = args[:-2] + [
                        '--dir', '/run/antyx', '--ro-bind',
                        str(Path(__file__).with_name('bridge.py')), '/run/antyx/bridge.py',
                        '--', '/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py', '--offline']
                client = sp.Popen(args,
                                  env={}, cwd=tmp, pass_fds=pass_fds,
                                  stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                                  close_fds=True, preexec_fn=child_guard)
                if target_fd is not None:
                    os.close(target_fd)
                    target_fd = None
                ready = False
                while not stopping and server.poll() is None and client.poll() is None:
                    if gateway:
                        if gateway.poll() is not None:
                            return 69
                        chunk = gateway.stdout.read(4096)
                        if chunk == b'':
                            return 69
                        if chunk:
                            *records, pending = (pending + chunk).split(b'\n')
                            if len(pending) > 512:
                                return 69
                            for record in records:
                                if not record.startswith(b'EVENT ') or len(record) > 512:
                                    return 69
                                print(record.decode('ascii'), flush=True)
                    if not ready:
                        if time.monotonic() >= until:
                            return 69
                        listing = sp.run(['/usr/bin/xwininfo', '-root', '-tree'],
                                         env={'DISPLAY': ':' + display, 'XAUTHORITY': str(cookie)},
                                         stdout=sp.PIPE, stderr=sp.DEVNULL, close_fds=True,
                                         timeout=1, check=True)
                        for line in listing.stdout.splitlines():
                            parts = line.split()
                            if not parts or not parts[0].startswith(b'0x'):
                                continue
                            if target.alias and target.alias.encode() not in line.lower():
                                continue
                            win = sp.run(['/usr/bin/xwininfo', '-id', parts[0]],
                                         env={'DISPLAY': ':' + display, 'XAUTHORITY': str(cookie)},
                                         stdout=sp.PIPE, stderr=sp.DEVNULL, close_fds=True, timeout=1)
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
                stop(gateway)
                stop(client)
                stop(server)
    finally:
        if target_fd is not None:
            os.close(target_fd)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        sys.exit(run(sys.argv[1]) if len(sys.argv) == 2 else 64)
    except (OSError, ValueError, sp.SubprocessError):
        sys.exit(69)
