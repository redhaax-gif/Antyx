"""Intégration réelle gateway.py + launcher.command / filtered_command sous Xvfb.

Compatible ubuntu-24.04 CI, sans Firefox installé ni aucun accès Internet.
Lancer avec : xvfb-run -a /usr/bin/python3 -I -B tests/test_filtered.py
"""
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER_PATH = ROOT / 'tools' / 'launcher.py'
GATEWAY_PATH = ROOT / 'tools' / 'gateway.py'
PYTHON = ['/usr/bin/python3', '-I', '-B']


def load_launcher():
    spec = importlib.util.spec_from_file_location('antyx_launcher', LAUNCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Executed inside the real Bubblewrap sandbox by replacing /run/antyx/bridge.py with -c CODE.
OBSERVER_CODE = r"""
import asyncio
import json
import os
import socket
import sys

sys.path.insert(0, '/run/antyx')
import bridge

async def probe_proxy(port, payload):
    r, w = await asyncio.open_connection('127.0.0.1', port)
    try:
        try:
            w.write(payload)
            await w.drain()
            data = await asyncio.wait_for(r.read(4096), timeout=3.0)
            return data.decode('ascii', errors='replace')
        except OSError:
            return ''
    finally:
        w.close()
        try:
            await w.wait_closed()
        except OSError:
            pass

async def main():
    mode = os.environ.get('ANTYX_OBS_MODE', 'live')
    report = {}
    report['netns'] = os.readlink('/proc/self/ns/net')
    ifaces = []
    if os.path.isdir('/sys/class/net'):
        ifaces = sorted(os.listdir('/sys/class/net'))
    else:
        with open('/proc/net/dev', 'r', encoding='ascii') as f:
            for line in f.readlines()[2:]:
                if ':' in line:
                    ifaces.append(line.split(':', 1)[0].strip())
        ifaces.sort()
    report['ifaces'] = ifaces
    report['resolv_exists'] = os.path.exists('/etc/resolv.conf')
    report['system_bus_exists'] = os.path.exists('/run/dbus/system_bus_socket')
    report['user_bus_exists'] = os.path.exists(f'/run/user/{os.getuid()}/bus')

    # Direct external TCP connection must fail inside isolated network namespace.
    direct_ok = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            s.connect(('192.0.2.1', 443))
            direct_ok = True
        except OSError:
            direct_ok = False
        finally:
            s.close()
    except OSError:
        direct_ok = False
    report['direct_external_ok'] = direct_ok

    server = await asyncio.start_server(bridge.relay, '127.0.0.1', 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        if mode == 'live':
            report['deny_domain'] = await probe_proxy(
                port, b'CONNECT forbidden.example.net:443 HTTP/1.1\r\nHost: forbidden.example.net:443\r\n\r\n')
            report['deny_port'] = await probe_proxy(
                port, b'CONNECT example.org:80 HTTP/1.1\r\n\r\n')
            report['deny_ip'] = await probe_proxy(
                port, b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n')
            report['deny_method'] = await probe_proxy(
                port, b'GET https://example.org/secret HTTP/1.1\r\n\r\n')
        else:
            # Gateway stopped on host: bridge relay must close without fallback.
            report['after_stop'] = await probe_proxy(
                port, b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')

    print(json.dumps(report), flush=True)

asyncio.run(main())
"""


class FilteredIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.launcher = load_launcher()
        self.assertTrue(os.environ.get('DISPLAY'), 'DISPLAY requis (lancer via xvfb-run -a)')

    def test_filtered_command_and_launcher_refusals(self):
        # filtered_command refuses non-Firefox targets
        fake_xclock = self.launcher.Target('/usr/bin/xclock', '/usr/bin/xclock', False, 'Horloge', 'xclock')
        base_args = self.launcher.command(fake_xclock, '99', Path('/tmp/fake-cookie'))
        with self.assertRaises(ValueError):
            self.launcher.filtered_command(base_args, Path('/tmp/fake-sock'))

        # Invalid ANTYX_SCREEN refused by launcher.py
        env_bad_screen = dict(os.environ, ANTYX_SCREEN='800x600')
        env_bad_screen.pop('ANTYX_ALLOW', None)
        r = sp.run([*PYTHON, str(LAUNCHER_PATH), 'xclock'], env=env_bad_screen,
                   capture_output=True, timeout=10)
        self.assertEqual(r.returncode, 69)

        # Non-Firefox target with ANTYX_ALLOW set refused by launcher.py
        env_non_ff = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_ALLOW='example.org')
        r2 = sp.run([*PYTHON, str(LAUNCHER_PATH), 'xclock'], env=env_non_ff,
                    capture_output=True, timeout=10)
        self.assertEqual(r2.returncode, 69)

    def test_real_gateway_bridge_and_sandbox_isolation(self):
        host_netns = os.readlink('/proc/self/ns/net')
        firefox_target = self.launcher.Target(
            '/usr/lib/firefox/firefox', '/usr/lib/firefox/firefox', False, 'firefox'
        )

        with tempfile.TemporaryDirectory(prefix='antyx-filt-') as tmp:
            os.chmod(tmp, 0o700)
            cookie = Path(tmp) / 'auth'
            self.launcher.auth_file(cookie)
            endpoint = Path(tmp) / 'connect'

            # Start real Xephyr on Xvfb DISPLAY
            host_env = {k: os.environ[k] for k in ('DISPLAY', 'XAUTHORITY', 'HOME') if k in os.environ}
            host_env.update(PATH='/usr/bin:/bin', LANG='C.UTF-8')
            xephyr = sp.Popen(
                ['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                 '-screen', '1024x700', '-nolisten', 'tcp', '-noreset',
                 '-no-host-grab', '-extension', 'MIT-SHM'],
                env=host_env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL, close_fds=True,
            )
            gateway = None
            try:
                self.assertTrue(select.select([xephyr.stdout], [], [], 5.0)[0], 'Xephyr timeout')
                display = xephyr.stdout.readline(12).strip().decode('ascii')
                self.assertTrue(display.isdecimal(), display)

                # Start real gateway.py with allowlist example.org (no Internet accessed)
                gateway = sp.Popen(
                    [*PYTHON, str(GATEWAY_PATH), str(endpoint)],
                    env={'ANTYX_ALLOW': 'example.org'},
                    stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0, close_fds=True,
                )
                self.assertTrue(select.select([gateway.stdout], [], [], 5.0)[0], 'gateway timeout')
                self.assertEqual(gateway.stdout.readline(64).strip(), b'LISTENING')
                self.assertTrue(endpoint.is_socket())

                # Build real command + filtered_command, replace last arg with -c OBSERVER_CODE
                base_cmd = self.launcher.command(firefox_target, display, cookie)
                filt_cmd = self.launcher.filtered_command(base_cmd, endpoint)
                self.assertEqual(filt_cmd[-4:], ['/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py'])
                obs_cmd = filt_cmd[:-1] + ['-c', OBSERVER_CODE]

                # Pass 1: live gateway running -> verify isolation & real refusals via bridge
                obs = sp.run(obs_cmd, env={}, cwd=tmp, capture_output=True, text=True, timeout=15)
                self.assertEqual(obs.returncode, 0, obs.stderr)
                rep = json.loads(obs.stdout)

                self.assertNotEqual(rep['netns'], host_netns)
                self.assertEqual(rep['ifaces'], ['lo'])
                self.assertFalse(rep['resolv_exists'])
                self.assertFalse(rep['system_bus_exists'])
                self.assertFalse(rep['user_bus_exists'])
                self.assertFalse(rep['direct_external_ok'])

                self.assertIn('403 Forbidden', rep['deny_domain'])
                self.assertIn('403 Forbidden', rep['deny_port'])
                self.assertIn('403 Forbidden', rep['deny_ip'])
                self.assertIn('405 Method Not Allowed', rep['deny_method'])

                # Verify real gateway emitted exact EVENT DENY lines (no secrets)
                gw_events = []
                for _ in range(4):
                    self.assertTrue(select.select([gateway.stdout], [], [], 3.0)[0])
                    gw_events.append(gateway.stdout.readline(256).decode('ascii').strip())
                self.assertEqual(gw_events, [
                    'EVENT DENY forbidden.example.net 0 0',
                    'EVENT DENY example.org 0 0',
                    'EVENT DENY 127.0.0.1 0 0',
                    'EVENT DENY invalid 0 0',
                ])

                # Stop gateway on host -> verify NO connections succeed and NO fallback
                gateway.terminate()
                self.assertEqual(gateway.wait(timeout=5), 0)
                gateway.stdout.close()
                gateway.stderr.close()
                gateway = None

                # Keep a dead socket file path for --ro-bind if gateway unlinked it:
                # create an unconnected unix socket to simulate a dead gateway endpoint.
                dead_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                dead_sock.bind(str(endpoint))
                dead_sock.close()

                # Inject ANTYX_OBS_MODE=stopped inside bwrap (--setenv before '--')
                sep = obs_cmd.index('--')
                obs_stopped_cmd = obs_cmd[:sep] + ['--setenv', 'ANTYX_OBS_MODE', 'stopped'] + obs_cmd[sep:]
                obs2 = sp.run(obs_stopped_cmd, env={}, cwd=tmp, capture_output=True, text=True, timeout=15)
                self.assertEqual(obs2.returncode, 0, obs2.stderr)
                rep2 = json.loads(obs2.stdout)
                self.assertEqual(rep2['after_stop'], '')
                self.assertFalse(rep2['direct_external_ok'])
            finally:
                for p in (gateway, xephyr):
                    if p is not None:
                        if p.poll() is None:
                            p.terminate()
                            try:
                                p.wait(timeout=3)
                            except sp.TimeoutExpired:
                                p.kill()
                                p.wait(timeout=3)
                        if p.stdout:
                            p.stdout.close()
                        if p.stderr:
                            p.stderr.close()


if __name__ == '__main__':
    unittest.main()
