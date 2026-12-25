"""Tests unitaires et réels (socket UNIX locale, sans Internet) de tools/gateway.py."""
import asyncio
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess as sp
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
GATEWAY_PATH = ROOT / 'tools' / 'gateway.py'
PYTHON = ['/usr/bin/python3', '-I', '-B']


def load_gateway():
    spec = importlib.util.spec_from_file_location('antyx_gateway', GATEWAY_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def send_unix_http(sock_path: str, payload: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(sock_path)
        s.sendall(payload)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b'\r\n\r\n' in b''.join(chunks):
                break
        return b''.join(chunks)


class GatewayValidationTests(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def test_parse_allow_valid(self):
        self.assertEqual(self.gw.parse_allow(''), frozenset())
        self.assertEqual(self.gw.parse_allow('example.org'), frozenset({'example.org'}))
        sixteen = ','.join(f'd{i}.example.org' for i in range(16))
        self.assertEqual(len(self.gw.parse_allow(sixteen)), 16)

    def test_full_domain_in_events(self):
        prefix = ('a' * 63 + '.') * 2
        for domain in (prefix + 'one.org', prefix + 'two.org'):
            self.assertIn(domain, self.gw.parse_allow(domain))
            self.assertEqual(self.gw.sanitize_event_domain(domain), domain)
        self.assertEqual(self.gw.sanitize_event_domain('example.org/private'), 'invalid')

    def test_parse_allow_refusals(self):
        seventeen = ','.join(f'd{i}.example.org' for i in range(17))
        for bad in (
            ' ',
            'example.org,',
            ',example.org',
            'example.org,,mozilla.org',
            'Example.org',
            'example.org:443',
            'https://example.org',
            '*.example.org',
            'example.org.',
            '.example.org',
            'localhost',
            'foo.localhost',
            'printer.local',
            'box.internal',
            'router.lan',
            'site.onion',
            '1.2.3.4',
            '127.0.0.1',
            '::1',
            'bad_host.org',
            '-bad.org',
            'bad-.org',
            'a..b.org',
            'foo.123',
            seventeen,
        ):
            with self.assertRaises(ValueError, msg=bad):
                self.gw.parse_allow(bad)

    def test_is_public_ipv4(self):
        self.assertTrue(self.gw.is_public_ipv4('93.184.216.34'))
        self.assertTrue(self.gw.is_public_ipv4('1.1.1.1'))
        for bad_ip in (
            '0.0.0.0', '0.1.2.3', '10.0.0.1', '100.64.0.1', '127.0.0.1',
            '169.254.1.1', '172.16.0.1', '192.0.0.1', '192.0.2.1',
            '192.168.1.1', '198.18.0.1', '198.51.100.1', '203.0.113.1',
            '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255',
            '::1', '2001:4860:4860::8888', 'not-an-ip',
        ):
            self.assertFalse(self.gw.is_public_ipv4(bad_ip), msg=bad_ip)


class GatewayAsyncSecurityTests(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def test_pre_dns_denial_and_private_ip_rejection_and_tunnel_counters(self):
        async def scenario():
            with tempfile.TemporaryDirectory(prefix='antyx-gw-') as tmp:
                sock_path = os.path.join(tmp, 'gw.sock')
                events = []
                resolver_calls = []
                connector_calls = []
                received_by_upstream = bytearray()

                async def fake_resolver(domain, port):
                    resolver_calls.append((domain, port))
                    if domain == 'rebinding.example.org':
                        return ['93.184.216.34', '127.0.0.1']
                    if domain == 'private.example.org':
                        return ['10.0.0.5']
                    if domain == 'ok.example.org':
                        return ['93.184.216.34']
                    return []

                # Local echo server ONLY for verifying tunnel byte relay without Internet.
                async def echo_handler(reader, writer):
                    data = await reader.read(4096)
                    received_by_upstream.extend(data)
                    writer.write(b'PONG:' + data)
                    await writer.drain()
                    writer.close()
                    await writer.wait_closed()

                echo_srv = await asyncio.start_server(echo_handler, '127.0.0.1', 0)
                echo_port = echo_srv.sockets[0].getsockname()[1]

                async def fake_connector(ip_addr, port):
                    connector_calls.append((ip_addr, port))
                    return await asyncio.open_connection('127.0.0.1', echo_port)

                server = self.gw.ConnectGateway(
                    allowlist=frozenset({'ok.example.org', 'rebinding.example.org', 'private.example.org'}),
                    emit=events.append,
                    resolver=fake_resolver,
                    connector=fake_connector,
                )
                await server.start(sock_path)
                try:
                    self.assertEqual(events[0], 'LISTENING')
                    mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
                    self.assertEqual(mode, 0o600)

                    async def raw_req(req: bytes):
                        r, w = await asyncio.open_unix_connection(sock_path)
                        w.write(req)
                        await w.drain()
                        resp = await r.read(4096)
                        w.close()
                        await w.wait_closed()
                        return resp

                    # 1. Domain NOT in allowlist -> refused BEFORE DNS
                    resp = await raw_req(b'CONNECT evil.example.net:443 HTTP/1.1\r\nHost: evil.example.net:443\r\n\r\n')
                    self.assertIn(b'403 Forbidden', resp)
                    self.assertEqual(resolver_calls, [])
                    self.assertEqual(connector_calls, [])
                    self.assertIn('EVENT DENY evil.example.net 0 0', events)

                    # 2. Non-443 port -> refused BEFORE DNS
                    resp = await raw_req(b'CONNECT ok.example.org:80 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'403 Forbidden', resp)
                    self.assertEqual(resolver_calls, [])

                    # 3. IP literal -> refused BEFORE DNS
                    resp = await raw_req(b'CONNECT 93.184.216.34:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'403 Forbidden', resp)
                    self.assertEqual(resolver_calls, [])

                    # 4. Non-CONNECT HTTP method -> refused BEFORE DNS
                    resp = await raw_req(b'GET https://ok.example.org/secret?tok=abc HTTP/1.1\r\n\r\n')
                    self.assertIn(b'405 Method Not Allowed', resp)
                    self.assertEqual(resolver_calls, [])
                    self.assertFalse(any('secret' in e or 'tok=' in e for e in events))

                    # 5. Private IP returned by DNS -> refused BEFORE connect
                    resp = await raw_req(b'CONNECT private.example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'403 Forbidden', resp)
                    self.assertEqual(connector_calls, [])
                    self.assertIn('EVENT DENY private.example.org 0 0', events)

                    # 6. Mixed public + loopback IP (DNS rebinding) -> refused BEFORE connect
                    resp = await raw_req(b'CONNECT rebinding.example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'403 Forbidden', resp)
                    self.assertEqual(connector_calls, [])
                    self.assertIn('EVENT DENY rebinding.example.org 0 0', events)

                    # 7. Allowed domain -> connects using validated IPv4 literal, relays NO headers, counts bytes
                    r, w = await asyncio.open_unix_connection(sock_path)
                    w.write(
                        b'CONNECT ok.example.org:443 HTTP/1.1\r\n'
                        b'Host: ok.example.org:443\r\n'
                        b'Proxy-Authorization: Basic c2VjcmV0\r\n\r\n'
                    )
                    await w.drain()
                    head = await r.readuntil(b'\r\n\r\n')
                    self.assertIn(b'200 Connection Established', head)
                    w.write(b'HELLO-TLS')
                    await w.drain()
                    w.write_eof()
                    body = await r.read(4096)
                    w.close()
                    await w.wait_closed()
                    await asyncio.sleep(0.05)

                    self.assertEqual(body, b'PONG:HELLO-TLS')
                    # Connector received validated IPv4 string, never hostname
                    self.assertEqual(connector_calls, [('93.184.216.34', 443)])
                    # Upstream received ONLY tunnel payload, NO HTTP headers or secrets
                    self.assertEqual(bytes(received_by_upstream), b'HELLO-TLS')
                    self.assertFalse(any('c2VjcmV0' in e for e in events))
                    self.assertIn('EVENT ALLOW ok.example.org 0 0', events)
                    self.assertIn('EVENT FLOW ok.example.org 9 14', events)
                finally:
                    await server.close(sock_path)
                    echo_srv.close()
                    await echo_srv.wait_closed()

        asyncio.run(scenario())

    def test_keepalive_small_transfer_periodic_flow_and_fast_close(self):
        """Regression: small transfer emits FLOW within 500ms while tunnel stays open,
        no duplicate FLOW when idle, and close() terminates immediately under active tunnel."""
        async def scenario():
            with tempfile.TemporaryDirectory(prefix='antyx-gw-ka-') as tmp:
                sock_path = os.path.join(tmp, 'ka.sock')
                events = []
                upstream_hold = asyncio.Event()

                async def fake_resolver(domain, port):
                    return ['93.184.216.34']

                async def keepalive_echo(reader, writer):
                    try:
                        data = await reader.read(64)
                        if data:
                            writer.write(b'ACK:' + data)
                            await writer.drain()
                        await upstream_hold.wait()
                    except (OSError, asyncio.CancelledError):
                        pass
                    finally:
                        writer.close()

                srv = await asyncio.start_server(keepalive_echo, '127.0.0.1', 0)
                port = srv.sockets[0].getsockname()[1]

                async def fake_connector(ip_addr, p):
                    return await asyncio.open_connection('127.0.0.1', port)

                gw = self.gw.ConnectGateway(
                    allowlist=frozenset({'keepalive.example.org'}),
                    emit=events.append,
                    resolver=fake_resolver,
                    connector=fake_connector,
                )
                await gw.start(sock_path)
                c_writer = None
                try:
                    c_reader, c_writer = await asyncio.open_unix_connection(sock_path)
                    c_writer.write(b'CONNECT keepalive.example.org:443 HTTP/1.1\r\n\r\n')
                    await c_writer.drain()
                    head = await c_reader.readuntil(b'\r\n\r\n')
                    self.assertIn(b'200 Connection Established', head)

                    # Small transfer (5 bytes up, 9 bytes down), tunnel kept OPEN
                    c_writer.write(b'SMALL')
                    await c_writer.drain()
                    reply = await c_reader.readexactly(9)
                    self.assertEqual(reply, b'ACK:SMALL')

                    # Periodic 500ms reporter must emit FLOW even without closing or new packets
                    await asyncio.sleep(0.75)
                    flows = [e for e in events if e.startswith('EVENT FLOW keepalive.example.org ')]
                    self.assertEqual(flows, ['EVENT FLOW keepalive.example.org 5 9'])

                    # Staying idle another interval must NOT emit duplicate FLOW
                    await asyncio.sleep(0.65)
                    flows2 = [e for e in events if e.startswith('EVENT FLOW keepalive.example.org ')]
                    self.assertEqual(flows2, ['EVENT FLOW keepalive.example.org 5 9'])

                    # Shutdown while tunnel is still open must finish promptly with zero leaked tasks
                    t0 = time.monotonic()
                    await gw.close(sock_path)
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 1.5, f'close() took too long: {elapsed:.2f}s')
                    self.assertEqual(len(gw._tasks), 0)
                    self.assertFalse(os.path.exists(sock_path))
                finally:
                    upstream_hold.set()
                    if c_writer is not None:
                        c_writer.close()
                    srv.close()
                    await srv.wait_closed()

        asyncio.run(scenario())


class GatewaySubprocessTests(unittest.TestCase):
    def test_real_subprocess_refusals_without_internet(self):
        with ExitStack() as stack:
            tmp = tempfile.TemporaryDirectory(prefix='antyx-gw-sub-')
            stack.enter_context(tmp)
            sock_path = os.path.join(tmp.name, 'gateway.sock')

            # Invalid ANTYX_ALLOW fails fast with exit 64
            bad = sp.run([*PYTHON, str(GATEWAY_PATH), sock_path],
                         env={'ANTYX_ALLOW': 'localhost'}, capture_output=True, timeout=10)
            self.assertEqual(bad.returncode, 64)

            # Real subprocess in offline/allowlist mode: only tests refusals (zero Internet)
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 5.0)
                self.assertTrue(ready, 'gateway did not emit LISTENING')
                first = proc.stdout.readline().decode('ascii').strip()
                self.assertEqual(first, 'LISTENING')
                self.assertEqual(stat.S_IMODE(os.lstat(sock_path).st_mode), 0o600)

                # Non-allowlisted domain refused before DNS (no Internet needed)
                r1 = send_unix_http(sock_path, b'CONNECT forbidden.invalid:443 HTTP/1.1\r\n\r\n')
                self.assertIn(b'403 Forbidden', r1)
                ev1 = proc.stdout.readline().decode('ascii').strip()
                self.assertEqual(ev1, 'EVENT DENY forbidden.invalid 0 0')

                # Non-443 port refused before DNS
                r2 = send_unix_http(sock_path, b'CONNECT example.org:8443 HTTP/1.1\r\n\r\n')
                self.assertIn(b'403 Forbidden', r2)
                ev2 = proc.stdout.readline().decode('ascii').strip()
                self.assertEqual(ev2, 'EVENT DENY example.org 0 0')

                # IP literal refused before DNS
                r3 = send_unix_http(sock_path, b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n')
                self.assertIn(b'403 Forbidden', r3)
                ev3 = proc.stdout.readline().decode('ascii').strip()
                self.assertEqual(ev3, 'EVENT DENY 127.0.0.1 0 0')

                proc.terminate()
                self.assertEqual(proc.wait(timeout=5), 0)
                self.assertFalse(os.path.exists(sock_path))
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_parent_death_stops_gateway(self):
        with tempfile.TemporaryDirectory(prefix='antyx-gw-pd-') as tmp:
            sock_path = os.path.join(tmp, 'pd.sock')
            helper = (
                "import os, select, subprocess as sp, sys; "
                "p = sp.Popen(sys.argv[1:], env={'ANTYX_ALLOW': 'example.org'}, "
                "stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL); "
                "select.select([p.stdout], [], [], 5.0); "
                "line = p.stdout.readline().decode('ascii').strip(); "
                "print(f'{p.pid}:{line}', flush=True); "
                "os._exit(0)"
            )
            r = sp.run(
                [*PYTHON, '-c', helper, *PYTHON, str(GATEWAY_PATH), sock_path],
                capture_output=True, text=True, timeout=10, check=True,
            )
            pid_str, status = r.stdout.strip().split(':', 1)
            self.assertEqual(status, 'LISTENING')
            gw_pid = int(pid_str)
            deadline = time.monotonic() + 3.0
            alive = True
            while time.monotonic() < deadline:
                try:
                    os.kill(gw_pid, 0)
                    time.sleep(0.1)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, 'gateway did not stop after parent death')

    def test_sigterm_under_blocked_dns_and_active_client_exits_fast(self):
        """Regression: SIGTERM must exit 0 promptly and unlink socket even if a DNS
        executor thread is blocked and a client socket is held open."""
        with tempfile.TemporaryDirectory(prefix='antyx-gw-sig-') as tmp:
            sock_path = os.path.join(tmp, 'sig.sock')
            runner = (
                "import asyncio, importlib.util, sys, time\n"
                "spec = importlib.util.spec_from_file_location('gw', sys.argv[1])\n"
                "gw = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(gw)\n"
                "async def blocked_dns(domain, port):\n"
                "    loop = asyncio.get_running_loop()\n"
                "    return await loop.run_in_executor(None, lambda: (time.sleep(30), ['93.184.216.34'])[1])\n"
                "gw.default_resolver = blocked_dns\n"
                "sys.exit(gw.main([sys.argv[1], sys.argv[2]]))\n"
            )
            proc = sp.Popen(
                [*PYTHON, '-c', runner, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            client = None
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5.0)[0])
                self.assertEqual(proc.stdout.readline().decode('ascii').strip(), 'LISTENING')

                # Trigger a blocked DNS lookup in executor and keep client socket open
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.connect(sock_path)
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                time.sleep(0.15)

                t0 = time.monotonic()
                proc.terminate()
                rc = proc.wait(timeout=3.0)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 0)
                self.assertLess(elapsed, 2.5, f'SIGTERM took too long: {elapsed:.2f}s')
                self.assertFalse(os.path.exists(sock_path))
            finally:
                if client is not None:
                    client.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == '__main__':
    unittest.main()
