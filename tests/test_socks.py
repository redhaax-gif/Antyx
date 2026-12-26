"""Tests réels SOCKS5 (serveur SOCKS5 local éphémère, zéro Internet, zéro DNS local)."""
import asyncio
import importlib.util
import os
from pathlib import Path
import select
import socket
import struct
import subprocess as sp
import tempfile
import threading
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


class EphemeralSocks5Server:
    """Minimal local RFC 1928 SOCKS5 server running in a background thread for testing."""
    def __init__(self, mode='ok'):
        self.mode = mode  # 'ok', 'require_auth', 'bad_proto', 'reply_refused'
        self.requests = []  # list of (atyp, host, port)
        self.probes = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._clients = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._clients.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, conn):
        conn.settimeout(5.0)
        try:
            hdr = self._recv_exact(conn, 2)
            if not hdr or hdr[0] != 5:
                return
            methods = self._recv_exact(conn, hdr[1])
            if not methods:
                return
            if self.mode == 'require_auth':
                conn.sendall(b'\x05\x02')
                return
            if self.mode == 'bad_proto':
                conn.sendall(b'\x04\x00')
                return
            conn.sendall(b'\x05\x00')

            req_hdr = self._recv_exact(conn, 4)
            if not req_hdr:
                # Handshake-only health probe
                self.probes += 1
                return
            ver, cmd, _rsv, atyp = req_hdr[0], req_hdr[1], req_hdr[2], req_hdr[3]
            if ver != 5 or cmd != 1:
                return
            if atyp == 3:
                dlen_b = self._recv_exact(conn, 1)
                if not dlen_b:
                    return
                host_b = self._recv_exact(conn, dlen_b[0])
                host = host_b.decode('ascii', errors='replace') if host_b else ''
            elif atyp == 1:
                ip_b = self._recv_exact(conn, 4)
                host = socket.inet_ntoa(ip_b) if ip_b else ''
            else:
                return
            port_b = self._recv_exact(conn, 2)
            if not port_b:
                return
            port = struct.unpack('!H', port_b)[0]
            self.requests.append((atyp, host, port))

            if self.mode == 'reply_refused':
                conn.sendall(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
                return
            if self.mode == 'bad_reply':
                conn.sendall(b'\x05\x00\x99\x09\x00\x00')
                return

            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', self.port))
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                conn.sendall(b'SOCKS5-ECHO:' + data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        for c in list(self._clients):
            try:
                c.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


class Socks5ValidationTests(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def test_parse_socks5_valid_and_invalid(self):
        self.assertIsNone(self.gw.parse_socks5(''))
        self.assertEqual(self.gw.parse_socks5('127.0.0.1:1080'), ('127.0.0.1', 1080))
        self.assertEqual(self.gw.parse_socks5('127.0.0.2:9050'), ('127.0.0.2', 9050))
        self.assertEqual(self.gw.parse_socks5('93.184.216.34:1080'), ('93.184.216.34', 1080))

        for bad in (
            ' ',
            'localhost:1080',
            'proxy.example.org:1080',
            'socks5://127.0.0.1:1080',
            'user:pass@127.0.0.1:1080',
            '127.0.0.1',
            '127.0.0.1:0',
            '127.0.0.1:65536',
            '127.0.0.1:01080',
            '127.0.0.1:-1',
            '127.1:1080',
            '[::1]:1080',
            '0.0.0.0:1080',
            '10.0.0.1:1080',
            '172.16.0.1:1080',
            '192.168.1.1:1080',
            '169.254.1.1:1080',
            '100.64.0.1:1080',
            '224.0.0.1:1080',
            '255.255.255.255:1080',
        ):
            with self.assertRaises(ValueError, msg=bad):
                self.gw.parse_socks5(bad)


class Socks5IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def test_socks5_domain_atyp_zero_local_dns_and_allowlist_refusal(self):
        """Allowed domain goes through SOCKS5 with ATYP=0x03 (domain), zero local DNS,
        zero direct connector, and non-allowlisted domain is denied before touching proxy."""
        srv = EphemeralSocks5Server(mode='ok')
        try:
            async def scenario():
                with tempfile.TemporaryDirectory(prefix='antyx-s5-') as tmp:
                    sock_path = os.path.join(tmp, 'gw.sock')
                    events = []
                    dns_called = []
                    direct_called = []

                    async def forbidden_dns(domain, port):
                        dns_called.append((domain, port))
                        raise AssertionError('local DNS must never be called in SOCKS5 mode')

                    async def forbidden_direct(ip, port):
                        direct_called.append((ip, port))
                        raise AssertionError('direct connector must never be called in SOCKS5 mode')

                    gw = self.gw.ConnectGateway(
                        allowlist=frozenset({'ok.example.org'}),
                        emit=events.append,
                        resolver=forbidden_dns,
                        connector=forbidden_direct,
                        socks5=('127.0.0.1', srv.port),
                        socks5_probe_interval=10.0,
                    )
                    await gw.start(sock_path)
                    try:
                        self.assertEqual(events[0], 'LISTENING')

                        # 1. Disallowed domain refused BEFORE proxy or DNS
                        r, w = await asyncio.open_unix_connection(sock_path)
                        w.write(b'CONNECT denied.example.net:443 HTTP/1.1\r\n\r\n')
                        await w.drain()
                        resp = await r.read(4096)
                        w.close()
                        await w.wait_closed()
                        self.assertIn(b'403 Forbidden', resp)
                        self.assertEqual(srv.requests, [])
                        self.assertEqual(dns_called, [])

                        # 2. Allowed domain routed via SOCKS5 ATYP=3 (domain), port 443
                        r, w = await asyncio.open_unix_connection(sock_path)
                        w.write(b'CONNECT ok.example.org:443 HTTP/1.1\r\n\r\n')
                        await w.drain()
                        head = await r.readuntil(b'\r\n\r\n')
                        self.assertIn(b'200 Connection Established', head)
                        w.write(b'PING')
                        await w.drain()
                        w.write_eof()
                        body = await r.read(4096)
                        w.close()
                        await w.wait_closed()
                        await asyncio.sleep(0.05)

                        self.assertEqual(body, b'SOCKS5-ECHO:PING')
                        self.assertEqual(srv.requests, [(3, 'ok.example.org', 443)])
                        self.assertEqual(dns_called, [])
                        self.assertEqual(direct_called, [])
                        self.assertIn('EVENT ALLOW ok.example.org 0 0', events)
                        self.assertIn('EVENT FLOW ok.example.org 4 16', events)
                    finally:
                        await gw.close(sock_path)

            asyncio.run(scenario())
        finally:
            srv.stop()

    def test_startup_precheck_fails_before_listening(self):
        with tempfile.TemporaryDirectory(prefix='antyx-s5-pre-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')

            # 1. Unreachable port -> exit 69, never prints LISTENING
            probe_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_s.bind(('127.0.0.1', 0))
            dead_port = probe_s.getsockname()[1]
            probe_s.close()

            r = sp.run(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{dead_port}'},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r.returncode, 69)
            self.assertNotIn('LISTENING', r.stdout)
            self.assertFalse(os.path.exists(sock_path))

            # 2. Proxy requiring authentication -> exit 69, never prints LISTENING
            auth_srv = EphemeralSocks5Server(mode='require_auth')
            try:
                r2 = sp.run(
                    [*PYTHON, str(GATEWAY_PATH), sock_path],
                    env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{auth_srv.port}'},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(r2.returncode, 69)
                self.assertNotIn('LISTENING', r2.stdout)
            finally:
                auth_srv.stop()

            # 3. Invalid ANTYX_SOCKS5 syntax -> exit 64
            r3 = sp.run(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': '192.168.1.1:1080'},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r3.returncode, 64)

    def test_proxy_drop_during_session_triggers_immediate_exit_69(self):
        srv = EphemeralSocks5Server(mode='ok')
        with tempfile.TemporaryDirectory(prefix='antyx-s5-drop-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{srv.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            client = None
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5.0)[0])
                self.assertEqual(proc.stdout.readline().decode('ascii').strip(), 'LISTENING')

                # Open an active tunnel through SOCKS5
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(3.0)
                client.connect(sock_path)
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                head = client.recv(4096)
                self.assertIn(b'200 Connection Established', head)
                client.sendall(b'HI')
                self.assertEqual(client.recv(4096), b'SOCKS5-ECHO:HI')

                # Drop the SOCKS5 proxy while gateway & tunnel are active
                t0 = time.monotonic()
                srv.stop()
                rc = proc.wait(timeout=6.0)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 69)
                self.assertLess(elapsed, 5.5)
                self.assertFalse(os.path.exists(sock_path))
            finally:
                srv.stop()
                if client is not None:
                    client.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_protocol_error_on_connect_exits_69_no_fallback(self):
        srv = EphemeralSocks5Server(mode='bad_reply')
        with tempfile.TemporaryDirectory(prefix='antyx-s5-proto-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{srv.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            client = None
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5.0)[0])
                self.assertEqual(proc.stdout.readline().decode('ascii').strip(), 'LISTENING')

                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(3.0)
                client.connect(sock_path)
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                resp = client.recv(4096)
                self.assertIn(b'502 Bad Gateway', resp)

                rc = proc.wait(timeout=4.0)
                self.assertEqual(rc, 69)
                self.assertFalse(os.path.exists(sock_path))
            finally:
                srv.stop()
                if client is not None:
                    client.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_socks5_reply_error_returns_502_and_denies_without_fallback(self):
        srv = EphemeralSocks5Server(mode='reply_refused')
        with tempfile.TemporaryDirectory(prefix='antyx-s5-rep-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{srv.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                start_new_session=True,
            )
            client = None
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5.0)[0])
                self.assertEqual(proc.stdout.readline().decode('ascii').strip(), 'LISTENING')

                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(3.0)
                client.connect(sock_path)
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                resp = client.recv(4096)
                self.assertIn(b'502 Bad Gateway', resp)
                self.assertTrue(select.select([proc.stdout], [], [], 3.0)[0])
                ev = proc.stdout.readline().decode('ascii').strip()
                self.assertEqual(ev, 'EVENT DENY example.org 0 0')
                self.assertEqual(srv.requests, [(3, 'example.org', 443)])

                proc.terminate()
                self.assertEqual(proc.wait(timeout=4.0), 0)
            finally:
                srv.stop()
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
