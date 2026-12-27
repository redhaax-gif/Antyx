"""One isolated X11 ELF client per disposable Linux session."""
import ctypes
import json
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

_X11_IS_VIEWABLE = 2
_X11_STRUCTURE_MASK = 1 << 17
_X11_SUBSTRUCTURE_MASK = 1 << 19
_X11_ANY_PROPERTY_TYPE = 0
_X11_SECONDARY_TYPES = (
    b'_NET_WM_WINDOW_TYPE_DIALOG',
    b'_NET_WM_WINDOW_TYPE_MENU',
    b'_NET_WM_WINDOW_TYPE_POPUP_MENU',
    b'_NET_WM_WINDOW_TYPE_DROPDOWN_MENU',
    b'_NET_WM_WINDOW_TYPE_TOOLTIP',
    b'_NET_WM_WINDOW_TYPE_UTILITY',
    b'_NET_WM_WINDOW_TYPE_NOTIFICATION',
    b'_NET_WM_WINDOW_TYPE_COMBO',
    b'_NET_WM_WINDOW_TYPE_SPLASH',
)


class _XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ('x', ctypes.c_int),
        ('y', ctypes.c_int),
        ('width', ctypes.c_int),
        ('height', ctypes.c_int),
        ('border_width', ctypes.c_int),
        ('depth', ctypes.c_int),
        ('visual', ctypes.c_void_p),
        ('root', ctypes.c_ulong),
        ('c_class', ctypes.c_int),
        ('bit_gravity', ctypes.c_int),
        ('win_gravity', ctypes.c_int),
        ('backing_store', ctypes.c_int),
        ('backing_planes', ctypes.c_ulong),
        ('backing_pixel', ctypes.c_ulong),
        ('save_under', ctypes.c_int),
        ('colormap', ctypes.c_ulong),
        ('map_installed', ctypes.c_int),
        ('map_state', ctypes.c_int),
        ('all_event_masks', ctypes.c_long),
        ('your_event_mask', ctypes.c_long),
        ('do_not_propagate_mask', ctypes.c_long),
        ('override_redirect', ctypes.c_int),
        ('screen', ctypes.c_void_p),
    ]


_X11_ERR_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
_X11_IGNORE_ERR = _X11_ERR_CB(lambda _dpy, _ev: 0)


def _load_libx11():
    try:
        x11 = ctypes.CDLL('libX11.so.6')
    except OSError:
        return None
    x11.XSetErrorHandler.argtypes = [_X11_ERR_CB]
    x11.XSetErrorHandler.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.restype = ctypes.c_int
    x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
    x11.XDefaultScreen.restype = ctypes.c_int
    x11.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDisplayWidth.restype = ctypes.c_int
    x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDisplayHeight.restype = ctypes.c_int
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XSelectInput.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_long]
    x11.XSelectInput.restype = ctypes.c_int
    x11.XPending.argtypes = [ctypes.c_void_p]
    x11.XPending.restype = ctypes.c_int
    x11.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    x11.XNextEvent.restype = ctypes.c_int
    x11.XGetWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_XWindowAttributes)]
    x11.XGetWindowAttributes.restype = ctypes.c_int
    x11.XQueryTree.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)), ctypes.POINTER(ctypes.c_uint),
    ]
    x11.XQueryTree.restype = ctypes.c_int
    x11.XFree.argtypes = [ctypes.c_void_p]
    x11.XFree.restype = ctypes.c_int
    x11.XGetTransientForHint.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    x11.XGetTransientForHint.restype = ctypes.c_int
    x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x11.XInternAtom.restype = ctypes.c_ulong
    x11.XGetWindowProperty.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_long, ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    x11.XGetWindowProperty.restype = ctypes.c_int
    x11.XMoveResizeWindow.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
    ]
    x11.XMoveResizeWindow.restype = ctypes.c_int
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XFlush.restype = ctypes.c_int
    x11.XSetErrorHandler(_X11_IGNORE_ERR)
    return x11


def _auto_screen_size(x11):
    """Compute an automatic initial Xephyr size adapted to the host desktop."""
    default_w, default_h = 1180, 740
    if x11 is None:
        return f'{default_w}x{default_h}'
    dpy = x11.XOpenDisplay(None)
    if not dpy:
        return f'{default_w}x{default_h}'
    try:
        scr = x11.XDefaultScreen(dpy)
        dw = x11.XDisplayWidth(dpy, scr)
        dh = x11.XDisplayHeight(dpy, scr)
        if dw <= 0 or dh <= 0:
            return f'{default_w}x{default_h}'
        max_w = max(640, min(1600, dw - 48))
        max_h = max(480, min(960, dh - 88))
        w = max(640, min(max_w, int(dw * 0.82)))
        h = max(480, min(max_h, int(dh * 0.82)))
        return f'{w}x{h}'
    finally:
        x11.XCloseDisplay(dpy)


class _PrivateDisplayFit:
    """Connects exclusively to the private Xephyr display and fits the main window."""

    def __init__(self, x11, display, cookie):
        self.x11 = x11
        self.dpy = None
        self.root = 0
        self.main_win = 0
        self._last_fit = None
        self._fit_attempts = 0
        self._wm_type_atom = 0
        self._secondary_atoms = set()
        if x11 is None:
            return
        prev_auth = os.environ.get('XAUTHORITY')
        os.environ['XAUTHORITY'] = str(cookie)
        try:
            self.dpy = x11.XOpenDisplay((':' + display).encode('ascii'))
        finally:
            if prev_auth is None:
                os.environ.pop('XAUTHORITY', None)
            else:
                os.environ['XAUTHORITY'] = prev_auth
        if not self.dpy:
            return
        self.root = x11.XDefaultRootWindow(self.dpy)
        x11.XSelectInput(self.dpy, self.root, _X11_STRUCTURE_MASK | _X11_SUBSTRUCTURE_MASK)
        self._wm_type_atom = x11.XInternAtom(self.dpy, b'_NET_WM_WINDOW_TYPE', 0)
        for name in _X11_SECONDARY_TYPES:
            atom = x11.XInternAtom(self.dpy, name, 0)
            if atom:
                self._secondary_atoms.add(atom)
        x11.XFlush(self.dpy)

    def _is_secondary(self, win):
        transient = ctypes.c_ulong(0)
        if self.x11.XGetTransientForHint(self.dpy, win, ctypes.byref(transient)) and transient.value:
            return True
        if not self._wm_type_atom or not self._secondary_atoms:
            return False
        actual_type = ctypes.c_ulong(0)
        actual_fmt = ctypes.c_int(0)
        nitems = ctypes.c_ulong(0)
        bytes_after = ctypes.c_ulong(0)
        prop_ptr = ctypes.c_void_p(0)
        rc = self.x11.XGetWindowProperty(
            self.dpy, win, self._wm_type_atom, 0, 16, 0, _X11_ANY_PROPERTY_TYPE,
            ctypes.byref(actual_type), ctypes.byref(actual_fmt),
            ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr),
        )
        if rc != 0 or not prop_ptr.value:
            return False
        try:
            if actual_fmt.value == 32 and nitems.value > 0:
                atoms = ctypes.cast(prop_ptr, ctypes.POINTER(ctypes.c_ulong))
                for i in range(nitems.value):
                    if atoms[i] in self._secondary_atoms:
                        return True
        finally:
            self.x11.XFree(prop_ptr)
        return False

    def sync(self):
        if not self.dpy:
            return False
        ev = (ctypes.c_long * 24)()
        while self.x11.XPending(self.dpy) > 0:
            self.x11.XNextEvent(self.dpy, ctypes.byref(ev))
        root_attr = _XWindowAttributes()
        if not self.x11.XGetWindowAttributes(self.dpy, self.root, ctypes.byref(root_attr)):
            return False
        rw, rh = root_attr.width, root_attr.height
        if rw <= 0 or rh <= 0:
            return False

        r_ret = ctypes.c_ulong(0)
        p_ret = ctypes.c_ulong(0)
        children = ctypes.POINTER(ctypes.c_ulong)()
        nchildren = ctypes.c_uint(0)
        if not self.x11.XQueryTree(
            self.dpy, self.root, ctypes.byref(r_ret), ctypes.byref(p_ret),
            ctypes.byref(children), ctypes.byref(nchildren),
        ):
            return False
        candidates = []
        try:
            for i in range(nchildren.value):
                win = children[i]
                attr = _XWindowAttributes()
                if not self.x11.XGetWindowAttributes(self.dpy, win, ctypes.byref(attr)):
                    continue
                if attr.map_state != _X11_IS_VIEWABLE or attr.override_redirect:
                    continue
                if self._is_secondary(win):
                    continue
                candidates.append((win, attr))
        finally:
            if children:
                self.x11.XFree(children)

        if not candidates:
            self.main_win = 0
            return False

        chosen = None
        for win, attr in candidates:
            if win == self.main_win:
                chosen = (win, attr)
                break
        if chosen is None:
            chosen = max(candidates, key=lambda pair: pair[1].width * pair[1].height)
            self.main_win = chosen[0]
            self._last_fit = None
            self._fit_attempts = 0

        win, attr = chosen
        fit_key = (win, rw, rh)
        if attr.x != 0 or attr.y != 0 or attr.width != rw or attr.height != rh:
            if self._last_fit != fit_key:
                self._last_fit = fit_key
                self._fit_attempts = 0
            if self._fit_attempts < 3:
                self.x11.XMoveResizeWindow(self.dpy, win, 0, 0, rw, rh)
                self.x11.XFlush(self.dpy)
                self._fit_attempts += 1
        else:
            self._last_fit = fit_key
        return True

    def close(self):
        if self.dpy:
            self.x11.XCloseDisplay(self.dpy)
            self.dpy = None


def _watch_private_display(display, cookie):
    """Xlib can terminate its process on disconnect. Keep the supervisor independent."""
    fit = _PrivateDisplayFit(_load_libx11(), display, cookie)
    if not fit.dpy:
        return 69
    # Wait for changes to the private root window rather than inspecting every
    # client every 80 ms. A periodic refresh also recovers missed notifications.
    fit.x11.XConnectionNumber.argtypes = [ctypes.c_void_p]
    fit.x11.XConnectionNumber.restype = ctypes.c_int
    fd = fit.x11.XConnectionNumber(fit.dpy)
    ready = False
    while True:
        if fit.sync() and not ready:
            print('READY', flush=True)
            ready = True
        if not fit.x11.XPending(fit.dpy):
            select.select([fd], [], [], 1 if ready else 0.1)
        time.sleep(0.02)


def _start_display_watcher(display, cookie, tmp):
    # This internal entry point inherits no host display, application or proxy settings.
    code = ("import runpy,sys; watch=runpy.run_path(sys.argv[1])['_watch_private_display'];"
            "sys.exit(watch(sys.argv[2], sys.argv[3]))")
    return sp.Popen(['/usr/bin/python3', '-I', '-B', '-c', code,
                     str(Path(__file__).resolve()), display, str(cookie)],
                    cwd=tmp, env={'LANG': 'C.UTF-8'}, stdin=sp.DEVNULL,
                    stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0,
                    close_fds=True, preexec_fn=child_guard)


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
    if p is None:
        return
    try:
        if p.poll() is None:
            try:
                p.terminate()
            except OSError:
                pass
            try:
                p.wait(timeout=1.5)
            except sp.TimeoutExpired:
                try:
                    p.kill()
                except OSError:
                    pass
                try:
                    p.wait(timeout=2)
                except sp.TimeoutExpired:
                    pass
    finally:
        for stream in (getattr(p, 'stdout', None), getattr(p, 'stderr', None)):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _write_stdout_line(text: str) -> bool:
    data = (text + '\n').encode('ascii')
    view = memoryview(data)
    written = 0
    deadline = time.monotonic() + 2.0
    while written < len(data):
        try:
            n = os.write(1, view[written:])
            if n <= 0:
                return False
            written += n
        except BlockingIOError:
            if stopping or time.monotonic() >= deadline:
                return False
            select.select([], [1], [], 0.05)
        except OSError:
            return False
    return True


def _drain_gateway(gateway, pending: bytes):
    """Drain available non-blocking bytes from gateway.stdout.
    Returns (ok, new_pending, eof).
    """
    eof = False
    # Keep cancellation and display monitoring responsive even if the pipe never goes idle.
    for _ in range(16):
        if stopping:
            break
        try:
            chunk = gateway.stdout.read(4096)
        except BlockingIOError:
            break
        except OSError:
            return False, pending, True
        if chunk is None:
            break
        if chunk == b'':
            eof = True
            break
        *records, pending = (pending + chunk).split(b'\n')
        if len(pending) > 512:
            return False, pending, eof
        for record in records:
            if not record.startswith(b'EVENT ') or not record.isascii() or len(record) > 512:
                return False, pending, eof
            if not _write_stdout_line(record.decode('ascii')):
                return False, pending, eof
    return True, pending, eof


def direct_guard():
    """Keep host abstract Unix sockets (including X11) outside the shared IP network."""
    child_guard()
    # Linux Landlock ABI 6, 64-bit syscall numbers on these architectures.
    if os.uname().machine not in ('x86_64', 'aarch64', 'riscv64') or ctypes.sizeof(ctypes.c_void_p) != 8:
        os._exit(69)
    if LIBC.syscall(444, None, 0, 1) < 6:
        os._exit(69)
    rules = (ctypes.c_uint64 * 3)(0, 0, 1)  # LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
    fd = LIBC.syscall(444, ctypes.byref(rules), ctypes.sizeof(rules), 0)
    if fd < 0 or LIBC.prctl(38, 1, 0, 0, 0) != 0 or LIBC.syscall(446, fd, 0) != 0:
        os._exit(69)
    os.close(fd)


def command(target, display, cookie, target_fd=None, *, direct=False):
    if isinstance(target, str):
        target = resolve_target(target)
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
    if direct:
        args.remove('--unshare-net')
        args.extend(['--ro-bind', '/etc/resolv.conf', '/etc/resolv.conf',
                     '--ro-bind-try', '/etc/ssl/certs', '/etc/ssl/certs',
                     '--setenv', 'ANTYX_DIRECT', '1'])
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
    if display is not None:
        sock = '/tmp/.X11-unix/X' + display
        # XCB first tries an abstract socket. Give the filesystem socket a
        # private alias so the host Xephyr's abstract socket isn't selected.
        alias = '29721' if direct else display
        args.extend(['--ro-bind', sock, '/tmp/.X11-unix/X' + alias, '--ro-bind', str(cookie), '/run/auth',
                     '--setenv', 'DISPLAY', ':' + alias, '--setenv', 'XAUTHORITY', '/run/auth'])
    args.extend([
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


def network_limit(control, allowed):
    if control in (1, 2, 3):
        name = ('api.ipify.org', 'api6.ipify.org', 'api64.ipify.org')[control-1]
        if name not in allowed:
            return f'{name} hors liste. Adresse de sortie non mesurée.'
    if control in (4, 5, 6):
        return 'DNS non observé. La sonde nécessite des sous-domaines aléatoires de test.dnscheck.tools, hors liste stricte.'
    if control in (12, 13, 14, 54, 55) and not allowed.intersection({'api.ipquery.io', 'api.ipapi.is'}):
        return 'api.ipquery.io et api.ipapi.is hors liste. Aucune information de réseau reçue.'
    return None


def _scan_profile(target, tmp, gateway, endpoint, pending, direct, phase):
    allowed = set(os.environ.get('ANTYX_ALLOW', '').lower().split(','))
    bundle = Path(__file__).with_name('dektes')
    args = command(target, None, None, direct=direct)[:-2]
    args.extend(['--dir', '/run/antyx', '--ro-bind', str(bundle), '/run/antyx/dektes',
                 '--ro-bind', str(bundle / 'hosts'), '/etc/hosts',
                 '--ro-bind', str(bundle.parent / 'bridge.py'), '/run/antyx/bridge.py',
                 '--setenv', 'ANTYX_DEKTES', '1'])
    args.extend(['--setenv', 'ANTYX_PHASE', phase])
    live = (direct or endpoint is not None) and os.environ.get('ANTYX_MEASURE') == 'network'
    if endpoint is not None:
        args.extend(['--ro-bind', str(endpoint), '/run/antyx/connect'])
    if live:
        args.extend(['--setenv', 'ANTYX_MEASURE', 'network'])
    args.extend(['--', '/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py'])
    if endpoint is None:
        args.append('--direct' if direct else '--offline')
    child = sp.Popen(args, env={}, cwd=tmp, stdin=sp.DEVNULL, stdout=sp.PIPE,
                     stderr=sp.DEVNULL, close_fds=True, preexec_fn=direct_guard if direct else child_guard)
    try:
        deadline = time.monotonic() + (170 if live else 65)
        data = bytearray()
        while not stopping and time.monotonic() < deadline:
            if gateway:
                ok, pending, eof = _drain_gateway(gateway, pending)
                if not ok or eof or gateway.poll() is not None:
                    return None
            if not select.select([child.stdout], [], [], .08)[0]:
                continue
            chunk = os.read(child.stdout.fileno(), 16384)
            if chunk:
                data.extend(chunk)
                if len(data) > 560000:
                    return None
                continue
            if child.wait(timeout=2) != 0:
                return None
            report = json.loads(data)
            if not isinstance(report, dict):
                return None
            if report.get('live') is not live or type(report.get('secure')) is not bool:
                return None
            for key in (('before', 'after') if phase == 'both' else (phase,)):
                rows = report.get(key)
                if not isinstance(rows, list) or len(rows) != 127:
                    return None
                for index, row in enumerate(rows):
                    if (not isinstance(row, list) or len(row) != 2 or
                            row[0] not in ('visible','info','absent','blocked','skip','unknown','lab') or
                            not isinstance(row[1], str) or len(row[1]) > 512):
                        return None
                    if not direct and report.get('live') and row[0] == 'unknown':
                        row[1] = network_limit(index + 1, allowed) or row[1]
            return report, pending
        return None
    finally:
        stop(child)


def measure_dektes(target, tmp, gateway, endpoint, pending, direct=False, compare=False):
    if not _write_stdout_line('READY'):
        return 69
    if compare:
        # The gateway is checked first, but its socket is never mounted in the baseline.
        if not _write_stdout_line('STAGE before'):
            return 69
        first = _scan_profile(target, tmp, gateway, None, pending, True, 'before')
        if not first or stopping:
            return 69
        baseline, pending = first
        if not _write_stdout_line('STAGE after'):
            return 69
    if stopping:
        return 69
    final = _scan_profile(target, tmp, gateway, endpoint, pending, direct,
                          'after' if compare else 'both')
    if not final or stopping:
        return 69
    report, _ = final
    if compare:
        if baseline['secure'] != report['secure']:
            return 69
        report['before'] = baseline['before']
    for i, pair in enumerate(zip(report['before'], report['after'])):
        if not _write_stdout_line('ROW ' + json.dumps([i, *pair])):
            return 69
    return 0 if _write_stdout_line('DONE ' + ('HTTPS' if report['secure'] else 'HTTP')) else 69


def run(raw_arg, on_display=None, *, direct=False, compare=False):
    dektes = os.environ.get('ANTYX_DEKTES') == '1'
    if compare and (not dektes or os.environ.get('ANTYX_MEASURE') != 'network'):
        return 69
    if dektes and raw_arg != '/usr/lib/firefox/firefox':
        return 69
    allow = os.environ.get('ANTYX_ALLOW', '')
    if direct and (allow or 'ANTYX_SOCKS5' in os.environ or 'ANTYX_PROXY_APP' in os.environ
                   or (dektes and os.environ.get('ANTYX_MEASURE') != 'network')):
        return 69
    gateway_env = {'ANTYX_ALLOW': allow}
    if dektes and allow and os.environ.get('ANTYX_MEASURE') == 'network':
        gateway_env['ANTYX_DEKTES'] = '1'
    if 'ANTYX_SOCKS5' in os.environ:
        if not allow or not os.environ['ANTYX_SOCKS5']:
            return 69
        gateway_env['ANTYX_SOCKS5'] = os.environ['ANTYX_SOCKS5']
    x11 = None if dektes else _load_libx11()
    raw_screen = os.environ.get('ANTYX_SCREEN', '')
    if raw_screen:
        if raw_screen not in ('1024x700', '1280x800', '1600x900'):
            return 69
        size = raw_screen
    else:
        size = None if dektes else _auto_screen_size(x11)
    custom = os.environ.get('ANTYX_PROXY_APP', '')
    if custom and (not allow or not custom.startswith('/') or custom != raw_arg
                   or custom == '/usr/lib/firefox/firefox'):
        return 69
    if allow and not custom and raw_arg != '/usr/lib/firefox/firefox':
        return 69
    if not dektes and not os.environ.get('DISPLAY'):
        return 69
    for exe in (('bwrap', 'node') if dektes else ('Xephyr', 'bwrap', 'xwininfo')):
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
            server = client = gateway = fit = None
            try:
                if allow:
                    if compare and not _write_stdout_line('STAGE gateway'):
                        return 69
                    if stat.S_ISFIFO(os.fstat(1).st_mode):
                        os.set_blocking(1, False)
                    endpoint = Path(tmp) / 'connect'
                    gateway = sp.Popen(
                        ['/usr/bin/python3', '-I', '-B', str(Path(__file__).with_name('gateway.py')),
                         str(endpoint)], env=gateway_env, cwd=tmp, stdin=sp.DEVNULL,
                        stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0,
                        close_fds=True, preexec_fn=child_guard)
                    # Allow bounded sequential probes without making cancellation wait for a dead relay.
                    count = min(64, 1 + gateway_env.get('ANTYX_SOCKS5', '').count(','))
                    until = time.monotonic() + (4 if count == 1 else 5 + 3 * count)
                    while not select.select([gateway.stdout], [], [], 0.1)[0]:
                        if stopping or gateway.poll() is not None or time.monotonic() >= until:
                            return 69
                    if (stopping or gateway.stdout.readline(32).strip() != b'LISTENING'
                            or not endpoint.is_socket()):
                        return 69
                    os.set_blocking(gateway.stdout.fileno(), False)
                    pending = b''
                if dektes:
                    return measure_dektes(target, tmp, gateway, endpoint if gateway else None,
                                          pending if gateway else b'', direct=direct, compare=compare)
                title = target.label + (' — réseau direct' if direct else ' — isolé (filtré)' if allow else ' — isolé')
                server = sp.Popen(['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                                   '-screen', size, '-resizeable', '-nolisten', 'tcp', '-noreset',
                                   '-no-host-grab', '-extension', 'MIT-SHM',
                                   '-title', title],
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
                if x11:
                    fit = _start_display_watcher(display, cookie, tmp)
                pass_fds = (target_fd,) if target_fd is not None else ()
                args = command(target, display, cookie, target_fd=target_fd, direct=direct)
                if gateway:
                    args = filtered_command(args, endpoint, target.sandbox_exe if custom else None)
                elif target.sandbox_exe == '/usr/lib/firefox/firefox':
                    args = args[:-2] + [
                        '--dir', '/run/antyx', '--ro-bind',
                        str(Path(__file__).with_name('bridge.py')), '/run/antyx/bridge.py',
                        '--', '/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py', '--direct' if direct else '--offline']
                client = sp.Popen(args,
                                  env={}, cwd=tmp, pass_fds=pass_fds,
                                  stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                                  close_fds=True, preexec_fn=direct_guard if direct else child_guard)
                if target_fd is not None:
                    os.close(target_fd)
                    target_fd = None
                if on_display is not None:
                    on_display(display, cookie)
                ready = False
                while not stopping and server.poll() is None and client.poll() is None:
                    if gateway:
                        ok_gw, pending, gw_eof = _drain_gateway(gateway, pending)
                        if not ok_gw or gw_eof or gateway.poll() is not None:
                            return 69
                    if fit is not None:
                        if fit.poll() is not None:
                            return 69
                        if not ready and select.select([fit.stdout], [], [], 0)[0]:
                            if fit.stdout.readline(16).strip() != b'READY' or not _write_stdout_line('READY'):
                                return 69
                            ready = True
                    elif not ready:
                        if time.monotonic() >= until:
                            return 69
                        xenv = {
                            'DISPLAY': ':' + display,
                            'XAUTHORITY': str(cookie),
                            'LANG': 'C.UTF-8',
                            'LC_ALL': 'C.UTF-8',
                        }
                        listing = sp.run(['/usr/bin/xwininfo', '-root', '-tree'],
                                         env=xenv, stdout=sp.PIPE, stderr=sp.DEVNULL,
                                         close_fds=True, timeout=1)
                        if listing.returncode == 0:
                            for line in listing.stdout.splitlines():
                                parts = line.split()
                                if not parts or not parts[0].startswith(b'0x'):
                                    continue
                                if target.alias and target.alias.encode() not in line.lower():
                                    continue
                                win = sp.run(['/usr/bin/xwininfo', '-id', parts[0]],
                                             env=xenv, stdout=sp.PIPE, stderr=sp.DEVNULL,
                                             close_fds=True, timeout=1)
                                if win.returncode == 0 and b'Map State: IsViewable' in win.stdout:
                                    ready = True
                                    if not _write_stdout_line('READY'):
                                        return 69
                                    break
                    if not ready and time.monotonic() >= until:
                        return 69
                    time.sleep(.08)
                if gateway and not stopping:
                    _drain_gateway(gateway, pending)
                if stopping:
                    return 0
                if not ready or server.poll() is not None:
                    return 69
                return 0 if client.returncode == 0 else 69
            finally:
                stop(gateway)
                stop(client)
                stop(fit)
                stop(server)
    finally:
        if target_fd is not None:
            os.close(target_fd)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        if len(sys.argv) == 3 and sys.argv[1] in ('--compare', '--compare-direct'):
            sys.exit(run(sys.argv[2], direct=sys.argv[1] == '--compare-direct', compare=True))
        if len(sys.argv) == 3 and sys.argv[1] == '--direct':
            sys.exit(run(sys.argv[2], direct=True))
        sys.exit(run(sys.argv[1]) if len(sys.argv) == 2 else 64)
    except (OSError, ValueError, sp.SubprocessError):
        sys.exit(69)
