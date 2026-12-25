"""Intégration réelle gateway.py + launcher.command / filtered_command sous Xvfb.

Compatible ubuntu-24.04 CI, sans Firefox installé ni aucun accès Internet.
Lancer avec : xvfb-run -a /usr/bin/python3 -I -B tests/test_filtered.py
"""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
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


CUSTOM_ELF_CPP = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static std::string getenv_str(const char* k) {
    const char* v = std::getenv(k);
    return v ? std::string(v) : std::string();
}

static std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\r') out += "\\r";
        else if (c == '\n') out += "\\n";
        else if (c >= 0x20 && c < 0x7f) out.push_back(static_cast<char>(c));
    }
    return out;
}

int main() {
    const std::string p1 = getenv_str("HTTPS_PROXY");
    const std::string p2 = getenv_str("https_proxy");
    const std::string p3 = getenv_str("HTTP_PROXY");
    const std::string p4 = getenv_str("http_proxy");

    char nsbuf[128] = {};
    ssize_t n = readlink("/proc/self/ns/net", nsbuf, sizeof(nsbuf) - 1);
    std::string netns = (n > 0) ? std::string(nsbuf, static_cast<size_t>(n)) : "";
    bool resolv_exists = (access("/etc/resolv.conf", F_OK) == 0);

    bool direct_ok = false;
    int ds = socket(AF_INET, SOCK_STREAM, 0);
    if (ds >= 0) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(443);
        inet_pton(AF_INET, "192.0.2.1", &addr.sin_addr);
        if (connect(ds, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            direct_ok = true;
        }
        close(ds);
    }

    std::string proxy_resp;
    const std::string prefix = "http://127.0.0.1:";
    if (p1.rfind(prefix, 0) == 0) {
        int port = std::atoi(p1.substr(prefix.size()).c_str());
        if (port > 0 && port < 65536) {
            int ps = socket(AF_INET, SOCK_STREAM, 0);
            if (ps >= 0) {
                sockaddr_in paddr{};
                paddr.sin_family = AF_INET;
                paddr.sin_port = htons(static_cast<uint16_t>(port));
                inet_pton(AF_INET, "127.0.0.1", &paddr.sin_addr);
                if (connect(ps, reinterpret_cast<sockaddr*>(&paddr), sizeof(paddr)) == 0) {
                    const char* req =
                        "CONNECT forbidden.example.net:443 HTTP/1.1\r\n"
                        "Host: forbidden.example.net:443\r\n\r\n";
                    if (send(ps, req, std::strlen(req), 0) > 0) {
                        char rbuf[1024] = {};
                        ssize_t r = recv(ps, rbuf, sizeof(rbuf) - 1, 0);
                        if (r > 0) proxy_resp.assign(rbuf, static_cast<size_t>(r));
                    }
                }
                close(ps);
            }
        }
    }

    std::printf(
        "{\"HTTPS_PROXY\":\"%s\",\"https_proxy\":\"%s\",\"HTTP_PROXY\":\"%s\",\"http_proxy\":\"%s\","
        "\"netns\":\"%s\",\"resolv_exists\":%s,\"direct_external_ok\":%s,\"proxy_resp\":\"%s\"}\n",
        json_escape(p1).c_str(), json_escape(p2).c_str(),
        json_escape(p3).c_str(), json_escape(p4).c_str(),
        json_escape(netns).c_str(),
        resolv_exists ? "true" : "false",
        direct_ok ? "true" : "false",
        json_escape(proxy_resp).c_str());
    std::fflush(stdout);
    return 0;
}
"""


class FilteredIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.launcher = load_launcher()
        self.assertTrue(os.environ.get('DISPLAY'), 'DISPLAY requis (lancer via xvfb-run -a)')

    def test_filtered_command_and_launcher_refusals(self):
        # filtered_command refuses non-Firefox targets when custom_exe is None
        fake_xclock = self.launcher.Target('/usr/bin/xclock', '/usr/bin/xclock', False, 'Horloge', 'xclock')
        base_args = self.launcher.command(fake_xclock, '99', Path('/tmp/fake-cookie'))
        with self.assertRaises(ValueError):
            self.launcher.filtered_command(base_args, Path('/tmp/fake-sock'))
        # filtered_command refuses custom_exe that does not match args[-1]
        with self.assertRaises(ValueError):
            self.launcher.filtered_command(base_args, Path('/tmp/fake-sock'), custom_exe='/run/antyx/other')

        # Invalid ANTYX_SCREEN refused by launcher.py
        env_bad_screen = dict(os.environ, ANTYX_SCREEN='800x600')
        env_bad_screen.pop('ANTYX_ALLOW', None)
        r = sp.run([*PYTHON, str(LAUNCHER_PATH), 'xclock'], env=env_bad_screen,
                   capture_output=True, timeout=10)
        self.assertEqual(r.returncode, 69)

        # Fixed aliases remain strictly offline: refused when ANTYX_ALLOW is set
        env_non_ff = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_ALLOW='example.org')
        for alias in ('xclock', 'xcalc', 'xeyes', 'xedit'):
            r2 = sp.run([*PYTHON, str(LAUNCHER_PATH), alias], env=env_non_ff,
                        capture_output=True, timeout=10)
            self.assertEqual(r2.returncode, 69, alias)

        # ANTYX_PROXY_APP strict matching refusals via CLI launcher.py
        # 1. Mismatched path between ANTYX_PROXY_APP and argv[1]
        env_mismatch = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_ALLOW='example.org',
                            ANTYX_PROXY_APP='/usr/bin/xeyes')
        r3 = sp.run([*PYTHON, str(LAUNCHER_PATH), '/usr/bin/xclock'], env=env_mismatch,
                    capture_output=True, timeout=10)
        self.assertEqual(r3.returncode, 69)

        # 2. Custom path with ANTYX_ALLOW but missing ANTYX_PROXY_APP
        env_no_optin = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_ALLOW='example.org')
        env_no_optin.pop('ANTYX_PROXY_APP', None)
        r4 = sp.run([*PYTHON, str(LAUNCHER_PATH), '/usr/bin/xclock'], env=env_no_optin,
                    capture_output=True, timeout=10)
        self.assertEqual(r4.returncode, 69)

        # 3. ANTYX_PROXY_APP set without ANTYX_ALLOW (offline default)
        env_no_allow = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_PROXY_APP='/usr/bin/xclock')
        env_no_allow.pop('ANTYX_ALLOW', None)
        r5 = sp.run([*PYTHON, str(LAUNCHER_PATH), '/usr/bin/xclock'], env=env_no_allow,
                    capture_output=True, timeout=10)
        self.assertEqual(r5.returncode, 69)

        # 4. ANTYX_PROXY_APP set to alias (non-absolute) or Firefox path
        for bad_proxy_app, arg in (('xclock', 'xclock'), ('/usr/lib/firefox/firefox', '/usr/lib/firefox/firefox')):
            env_bad = dict(os.environ, ANTYX_SCREEN='1024x700', ANTYX_ALLOW='example.org',
                           ANTYX_PROXY_APP=bad_proxy_app)
            r6 = sp.run([*PYTHON, str(LAUNCHER_PATH), arg], env=env_bad,
                        capture_output=True, timeout=10)
            self.assertEqual(r6.returncode, 69, bad_proxy_app)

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

    def test_custom_elf_filtered_proxy_env_and_refusal(self):
        """Real Bubblewrap + Xvfb + gateway.py test of a compiled custom ELF mounted
        read-only via validated target_fd and launched by bridge.py with proxy env vars."""
        host_netns = os.readlink('/proc/self/ns/net')
        real_home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
        home_tmp = Path(tempfile.mkdtemp(prefix='.antyx-celf-', dir=str(real_home)))
        try:
            src = home_tmp / 'probe.cpp'
            custom_elf = home_tmp / 'custom_probe'
            src.write_text(CUSTOM_ELF_CPP, encoding='utf-8')
            comp = sp.run(
                ['/usr/bin/g++', '-std=c++17', '-O1', str(src), '-o', str(custom_elf)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            custom_elf.chmod(0o500)

            target, target_fd = self.launcher.open_target(str(custom_elf))
            self.assertTrue(target.bind_single)
            self.assertEqual(target.sandbox_exe, '/run/antyx/target')
            self.assertIsNotNone(target_fd)

            with tempfile.TemporaryDirectory(prefix='antyx-cfilt-') as tmp:
                os.chmod(tmp, 0o700)
                cookie = Path(tmp) / 'auth'
                self.launcher.auth_file(cookie)
                endpoint = Path(tmp) / 'connect'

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

                    gateway = sp.Popen(
                        [*PYTHON, str(GATEWAY_PATH), str(endpoint)],
                        env={'ANTYX_ALLOW': 'example.org'},
                        stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0, close_fds=True,
                    )
                    self.assertTrue(select.select([gateway.stdout], [], [], 5.0)[0], 'gateway timeout')
                    self.assertEqual(gateway.stdout.readline(64).strip(), b'LISTENING')
                    self.assertTrue(endpoint.is_socket())

                    base_cmd = self.launcher.command(target, display, cookie, target_fd=target_fd)
                    filt_cmd = self.launcher.filtered_command(
                        base_cmd, endpoint, custom_exe=target.sandbox_exe
                    )
                    self.assertEqual(
                        filt_cmd[-5:],
                        ['/usr/bin/python3', '-I', '-B', '/run/antyx/bridge.py', '/run/antyx/target'],
                    )

                    proc = sp.run(
                        filt_cmd, env={}, cwd=tmp, pass_fds=(target_fd,),
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    rep = json.loads(proc.stdout)

                    proxy_val = rep['HTTPS_PROXY']
                    self.assertRegex(proxy_val, r'^http://127\.0\.0\.1:[1-9][0-9]*$')
                    self.assertEqual(rep['https_proxy'], proxy_val)
                    self.assertEqual(rep['HTTP_PROXY'], proxy_val)
                    self.assertEqual(rep['http_proxy'], proxy_val)

                    self.assertNotEqual(rep['netns'], host_netns)
                    self.assertFalse(rep['resolv_exists'])
                    self.assertFalse(rep['direct_external_ok'])
                    self.assertIn('403 Forbidden', rep['proxy_resp'])

                    self.assertTrue(select.select([gateway.stdout], [], [], 3.0)[0])
                    gw_ev = gateway.stdout.readline(256).decode('ascii').strip()
                    self.assertEqual(gw_ev, 'EVENT DENY forbidden.example.net 0 0')
                finally:
                    if target_fd is not None:
                        os.close(target_fd)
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
        finally:
            shutil.rmtree(home_tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
