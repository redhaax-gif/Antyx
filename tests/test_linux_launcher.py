"""Tests unitaires et réels (Xvfb) du lanceur Linux tools/launcher.py."""
from contextlib import ExitStack
import ctypes
import importlib.util
import os
from pathlib import Path
import pwd
import select
import shutil
import signal
import stat
import subprocess as sp
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER_PATH = ROOT / 'tools' / 'launcher.py'
PYTHON = ['/usr/bin/python3', '-I', '-B']


def load_launcher():
    spec = importlib.util.spec_from_file_location('antyx_launcher', LAUNCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LinuxLauncherUnitTests(unittest.TestCase):
    def setUp(self):
        self.launcher = load_launcher()
        self.real_home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))

    def test_aliases_and_usr_elf(self):
        for alias in ('xclock', 'xcalc', 'xeyes', 'xedit'):
            if os.access('/usr/bin/' + alias, os.X_OK):
                t = self.launcher.resolve_target(alias)
                self.assertEqual(t.alias, alias)
                self.assertFalse(t.bind_single)
                self.assertTrue(t.sandbox_exe.startswith('/usr/'))

        if os.access('/usr/bin/xclock', os.X_OK):
            t = self.launcher.resolve_target('/usr/bin/xclock')
            self.assertEqual(t.alias, '')
            self.assertFalse(t.bind_single)
            self.assertEqual(t.sandbox_exe, '/usr/bin/xclock')

    def test_home_single_file_mount_and_hardened_bwrap(self):
        with ExitStack() as stack:
            home_tmp = Path(tempfile.mkdtemp(prefix='.antyx-test-', dir=str(self.real_home)))
            stack.callback(shutil.rmtree, home_tmp, True)
            custom_elf = home_tmp / 'my_clock'
            shutil.copy2('/usr/bin/xclock', custom_elf)
            custom_elf.chmod(0o500)

            t, fd = self.launcher.open_target(str(custom_elf))
            self.assertIsNotNone(fd)
            try:
                self.assertTrue(t.bind_single)
                self.assertEqual(t.host_path, str(custom_elf))
                self.assertEqual(t.sandbox_exe, '/run/antyx/target')

                cmd = self.launcher.command(t, '99', Path('/tmp/fake-cookie'), target_fd=fd)
                self.assertIn('--unshare-net', cmd)
                self.assertIn('--unshare-user', cmd)
                self.assertIn('--disable-userns', cmd)
                self.assertIn('--assert-userns-disabled', cmd)
                self.assertIn('--cap-drop', cmd)
                self.assertIn('ALL', cmd)
                self.assertIn('--hostname', cmd)
                self.assertIn('antyx-box', cmd)
                self.assertIn('--clearenv', cmd)
                self.assertIn('--new-session', cmd)
                # Validated fd mounted read-only via /proc/self/fd/N (no TOCTOU, no home mount)
                idx = cmd.index('--ro-bind', cmd.index('/run/antyx'))
                self.assertEqual(cmd[idx + 1:idx + 3], [f'/proc/self/fd/{fd}', '/run/antyx/target'])
                self.assertNotIn(str(self.real_home), cmd)
                # Strictly no extra arguments after '--'
                sep = cmd.index('--')
                self.assertEqual(cmd[sep + 1:], ['/run/antyx/target'])
            finally:
                os.close(fd)

    def test_refusals(self):
        with ExitStack() as stack:
            home_tmp = Path(tempfile.mkdtemp(prefix='.antyx-refuse-', dir=str(self.real_home)))
            stack.callback(shutil.rmtree, home_tmp, True)
            ext_tmp = Path(tempfile.mkdtemp(prefix='antyx-ext-', dir='/tmp'))
            stack.callback(shutil.rmtree, ext_tmp, True)

            # Outside perimeter (/tmp)
            ext_elf = ext_tmp / 'clock_ext'
            shutil.copy2('/usr/bin/xclock', ext_elf)
            ext_elf.chmod(0o500)
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(ext_elf))

            # Spoofed HOME env var must NOT widen perimeter to /tmp
            old_home = os.environ.get('HOME')
            os.environ['HOME'] = '/tmp'
            try:
                with self.assertRaises(ValueError):
                    self.launcher.resolve_target(str(ext_elf))
            finally:
                if old_home is None:
                    os.environ.pop('HOME', None)
                else:
                    os.environ['HOME'] = old_home

            # Symlink pointing outside perimeter & symlink to /usr
            sym_out = home_tmp / 'link_out'
            sym_out.symlink_to(ext_elf)
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(sym_out))

            sym_usr = home_tmp / 'link_usr'
            sym_usr.symlink_to('/usr/bin/xclock')
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(sym_usr))

            # Non-canonical paths, relative paths, control chars, leading '-'
            for bad in (
                '', '-h', 'not_an_alias', './xclock',
                '/usr/bin/../bin/xclock', '/usr//bin/xclock',
                '/usr/bin/xclock\n', '/usr/bin',
                '/usr/bin/bwrap', '/usr/bin/Xephyr',
            ):
                with self.assertRaises(ValueError, msg=bad):
                    self.launcher.resolve_target(bad)

            # Shell script (#!) inside home
            script = home_tmp / 'evil.sh'
            script.write_text('#!/bin/sh\necho pwn\n', encoding='utf-8')
            script.chmod(0o700)
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(script))

            # Non-executable ELF
            noexec = home_tmp / 'noexec_elf'
            shutil.copy2('/usr/bin/xclock', noexec)
            noexec.chmod(0o400)
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(noexec))

            # World-writable ELF
            ww = home_tmp / 'world_writable'
            shutil.copy2('/usr/bin/xclock', ww)
            ww.chmod(0o777)
            with self.assertRaises(ValueError):
                self.launcher.resolve_target(str(ww))

            # FIFO inside home
            fifo = home_tmp / 'pipe'
            os.mkfifo(fifo, 0o700)
            with self.assertRaises((ValueError, OSError)):
                self.launcher.resolve_target(str(fifo))

            # Setuid binary on system (e.g. /usr/bin/passwd or /usr/bin/sudo)
            for suid_cand in ('/usr/bin/passwd', '/usr/bin/sudo', '/usr/bin/su'):
                if os.path.exists(suid_cand):
                    st = os.lstat(suid_cand)
                    if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                        with self.assertRaises(ValueError, msg=suid_cand):
                            self.launcher.resolve_target(suid_cand)
                        break

    def test_stop_closes_pipes_on_running_and_exited_child(self):
        # Running process: stop() terminates and closes stdout/stderr pipes cleanly
        p_run = sp.Popen([*PYTHON, '-c', 'import time; time.sleep(10)'],
                         stdout=sp.PIPE, stderr=sp.PIPE)
        self.launcher.stop(p_run)
        self.assertIsNotNone(p_run.poll())
        self.assertTrue(p_run.stdout.closed)
        self.assertTrue(p_run.stderr.closed)

        # Already-exited process: stop() must still close stdout/stderr pipes (no FD leak)
        p_done = sp.Popen([*PYTHON, '-c', 'pass'], stdout=sp.PIPE, stderr=sp.PIPE)
        p_done.wait(timeout=5)
        self.launcher.stop(p_done)
        self.assertTrue(p_done.stdout.closed)
        self.assertTrue(p_done.stderr.closed)


EXEC_WRAPPER = (
    "import os, sys; "
    "print(f'LAUNCHER_PID:{os.getpid()}', flush=True); "
    "os.execv(sys.argv[1], sys.argv[1:])"
)


def _session_processes(sid):
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            stat_txt = Path(f'/proc/{pid}/stat').read_text(encoding='ascii', errors='replace')
            rparen = stat_txt.rfind(')')
            if rparen < 0:
                continue
            comm = stat_txt[stat_txt.find('(') + 1:rparen]
            fields = stat_txt[rparen + 2:].split()
            if len(fields) >= 4 and int(fields[3]) == sid:
                found.append((pid, comm))
        except OSError:
            continue
    return found


class LinuxLauncherLiveXvfbTests(unittest.TestCase):
    def setUp(self):
        self.real_home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
        local_bin = ROOT / 'build' / 'qt' / 'usr' / 'bin'
        path_parts = []
        if local_bin.is_dir():
            path_parts.append(str(local_bin))
        if os.environ.get('PATH'):
            path_parts.append(os.environ['PATH'])
        path_parts.append('/usr/bin')
        self.search_path = os.pathsep.join(path_parts)
        self.xvfb_run = shutil.which('xvfb-run', path=self.search_path)
        self.assertTrue(self.xvfb_run, 'xvfb-run introuvable (build/qt/usr/bin ou PATH/CI)')

    def _run_under_xvfb(self, args, expect_ready=False):
        env = dict(os.environ)
        env['PATH'] = self.search_path
        cmd = [self.xvfb_run, '-a', *PYTHON, '-c', EXEC_WRAPPER,
               *PYTHON, str(LAUNCHER_PATH), *args]
        proc = sp.Popen(cmd, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                        start_new_session=True)
        sid = proc.pid
        try:
            if not expect_ready:
                out, err = proc.communicate(timeout=15)
                self._assert_no_orphans(sid)
                return proc.returncode, out, err

            deadline = time.monotonic() + 18
            buf = b''
            ready = False
            launcher_pid = None
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                r, _, _ = select.select([proc.stdout], [], [], 0.2)
                if r:
                    chunk = os.read(proc.stdout.fileno(), 256)
                    if not chunk:
                        break
                    buf += chunk
                    for line in buf.splitlines():
                        if line.startswith(b'LAUNCHER_PID:'):
                            launcher_pid = int(line.split(b':', 1)[1])
                        elif line == b'READY':
                            ready = True
                    if ready and launcher_pid is not None:
                        break
            self.assertTrue(ready and launcher_pid is not None,
                            f'READY/PID non reçu (rc={proc.poll()}, out={buf!r})')
            # Signal the real launcher directly (SIGTERM -> clean shutdown of bwrap, Xephyr, Xvfb)
            os.kill(launcher_pid, signal.SIGTERM)
            out, err = proc.communicate(timeout=10)
            self._assert_no_orphans(sid)
            return proc.returncode, buf + out, err
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def _assert_no_orphans(self, sid):
        deadline = time.monotonic() + 3.0
        leftover = _session_processes(sid)
        while leftover and time.monotonic() < deadline:
            time.sleep(0.1)
            leftover = _session_processes(sid)
        self.assertEqual(leftover, [], f'processus orphelins détectés : {leftover}')

    def test_live_refusal_extra_args_and_script_no_host_exec(self):
        # Extra arguments rejected (exit 64)
        rc, out, _ = self._run_under_xvfb(['xclock', '--extra'], expect_ready=False)
        self.assertEqual(rc, 64)
        self.assertNotIn(b'READY', out)

        # Script inside home refused (exit 69) and NEVER executed on host
        with ExitStack() as stack:
            home_tmp = Path(tempfile.mkdtemp(prefix='.antyx-live-ref-', dir=str(self.real_home)))
            stack.callback(shutil.rmtree, home_tmp, True)
            canary = home_tmp / 'executed'
            script = home_tmp / 'canary.sh'
            script.write_text(f'#!/bin/sh\ntouch "{canary}"\n', encoding='utf-8')
            script.chmod(0o700)

            rc, out, _ = self._run_under_xvfb([str(script)], expect_ready=False)
            self.assertEqual(rc, 69)
            self.assertNotIn(b'READY', out)
            self.assertFalse(canary.exists(), 'le script refusé ne doit jamais être exécuté')

    def test_live_launch_alias_xclock(self):
        rc, out, _ = self._run_under_xvfb(['xclock'], expect_ready=True)
        self.assertIn(b'READY', out)
        self.assertEqual(rc, 0)

    def test_live_launch_custom_elf_in_home(self):
        with ExitStack() as stack:
            home_tmp = Path(tempfile.mkdtemp(prefix='.antyx-live-elf-', dir=str(self.real_home)))
            stack.callback(shutil.rmtree, home_tmp, True)
            custom_elf = home_tmp / 'custom_clock_bin'
            shutil.copy2('/usr/bin/xclock', custom_elf)
            custom_elf.chmod(0o500)

            rc, out, _ = self._run_under_xvfb([str(custom_elf)], expect_ready=True)
            self.assertIn(b'READY', out)
            self.assertEqual(rc, 0)

    def test_xephyr_unexpected_exit_stops_client_without_orphans(self):
        """Killing Xephyr mid-session must exit 69 cleanly and leave zero orphan processes."""
        env = dict(os.environ)
        env['PATH'] = self.search_path
        cmd = [self.xvfb_run, '-a', *PYTHON, '-c', EXEC_WRAPPER,
               *PYTHON, str(LAUNCHER_PATH), 'xclock']
        proc = sp.Popen(cmd, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                        bufsize=0, start_new_session=True)
        sid = proc.pid
        try:
            deadline = time.monotonic() + 18
            buf = b''
            ready = False
            while time.monotonic() < deadline and proc.poll() is None:
                r, _, _ = select.select([proc.stdout], [], [], 0.2)
                if r:
                    chunk = os.read(proc.stdout.fileno(), 256)
                    if not chunk:
                        break
                    buf += chunk
                    if b'READY' in buf.splitlines():
                        ready = True
                        break
            self.assertTrue(ready, f'READY non reçu (out={buf!r})')
            xephyr_pids = [pid for pid, comm in _session_processes(sid) if comm == 'Xephyr']
            self.assertTrue(xephyr_pids, 'Xephyr introuvable dans la session')
            for xp in xephyr_pids:
                os.kill(xp, signal.SIGTERM)
            rc = proc.wait(timeout=8)
            self.assertEqual(rc, 69)
            self._assert_no_orphans(sid)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_private_display_fit_and_secondary_preserved(self):
        launcher = load_launcher()
        if not os.environ.get('DISPLAY'):
            self.skipTest('DISPLAY requis pour le test Xephyr')
        x11 = launcher._load_libx11()
        self.assertIsNotNone(x11)
        auto_sz = launcher._auto_screen_size(x11)
        w_s, h_s = auto_sz.split('x')
        self.assertTrue(w_s.isdecimal() and h_s.isdecimal())
        self.assertGreaterEqual(int(w_s), 640)
        self.assertGreaterEqual(int(h_s), 480)

        x11.XCreateSimpleWindow.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
            ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong,
        ]
        x11.XCreateSimpleWindow.restype = ctypes.c_ulong
        x11.XMapWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XMapWindow.restype = ctypes.c_int
        x11.XSetTransientForHint.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
        x11.XSetTransientForHint.restype = ctypes.c_int
        x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XSync.restype = ctypes.c_int

        with tempfile.TemporaryDirectory(prefix='antyx-fit-', dir='/tmp') as tmp:
            cookie = Path(tmp) / 'auth'
            launcher.auth_file(cookie)
            xephyr = sp.Popen(
                ['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                 '-screen', '800x520', '-resizeable', '-nolisten', 'tcp',
                 '-noreset', '-no-host-grab', '-extension', 'MIT-SHM'],
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
            )
            fit = None
            client_dpy = None
            try:
                self.assertTrue(select.select([xephyr.stdout], [], [], 6)[0])
                disp = xephyr.stdout.readline(12).strip().decode('ascii')
                self.assertTrue(disp.isdecimal())
                fit = launcher._PrivateDisplayFit(x11, disp, cookie)
                self.assertIsNotNone(fit.dpy)

                prev_auth = os.environ.get('XAUTHORITY')
                os.environ['XAUTHORITY'] = str(cookie)
                try:
                    client_dpy = x11.XOpenDisplay((':' + disp).encode('ascii'))
                finally:
                    if prev_auth is None:
                        os.environ.pop('XAUTHORITY', None)
                    else:
                        os.environ['XAUTHORITY'] = prev_auth
                self.assertTrue(client_dpy)
                root = x11.XDefaultRootWindow(client_dpy)
                main_win = x11.XCreateSimpleWindow(client_dpy, root, 40, 30, 200, 150, 0, 0, 0)
                dlg_win = x11.XCreateSimpleWindow(client_dpy, root, 100, 100, 240, 140, 0, 0, 0)
                x11.XSetTransientForHint(client_dpy, dlg_win, main_win)
                x11.XMapWindow(client_dpy, main_win)
                x11.XMapWindow(client_dpy, dlg_win)
                x11.XSync(client_dpy, 0)

                self.assertTrue(fit.sync())
                x11.XSync(client_dpy, 0)
                main_attr = launcher._XWindowAttributes()
                dlg_attr = launcher._XWindowAttributes()
                self.assertTrue(x11.XGetWindowAttributes(client_dpy, main_win, ctypes.byref(main_attr)))
                self.assertTrue(x11.XGetWindowAttributes(client_dpy, dlg_win, ctypes.byref(dlg_attr)))
                self.assertEqual((main_attr.x, main_attr.y, main_attr.width, main_attr.height), (0, 0, 800, 520))
                self.assertEqual((dlg_attr.x, dlg_attr.y, dlg_attr.width, dlg_attr.height), (100, 100, 240, 140))
            finally:
                if client_dpy:
                    x11.XCloseDisplay(client_dpy)
                if fit is not None:
                    fit.close()
                launcher.stop(xephyr)
                xephyr.stdout.close()


if __name__ == '__main__':
    unittest.main()
