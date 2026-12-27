"""Tests réels de continuité / bascule multi-SOCKS5 (127.0.0.1 uniquement, zéro Internet)."""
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
    spec = importlib.util.spec_from_file_location('antyx_gw_failover', GATEWAY_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TaggedSocks5Server:
    """Local RFC 1928 SOCKS5 test relay on 127.0.0.1 with configurable tag and behavior."""
    def __init__(self, tag: bytes, mode: str = 'ok'):
        self.tag = tag
        self.mode = mode  # 'ok', 'reply_refused', 'require_auth', 'hang'
        self.requests = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._conns = []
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
            self._conns.append(conn)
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
        conn.settimeout(4.0)
        try:
            if self.mode == 'hang':
                self._stop.wait(5.0)
                return
            hdr = self._recv_exact(conn, 2)
            if not hdr or hdr[0] != 5:
                return
            if not self._recv_exact(conn, hdr[1]):
                return
            if self.mode == 'require_auth':
                conn.sendall(b'\x05\x02')
                return
            conn.sendall(b'\x05\x00')

            req = self._recv_exact(conn, 4)
            if not req:
                return
            atyp = req[3]
            if atyp == 3:
                ln = self._recv_exact(conn, 1)
                if not ln:
                    return
                host_b = self._recv_exact(conn, ln[0])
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

            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', self.port))
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                conn.sendall(self.tag + b':' + data)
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
        for c in list(self._conns):
            try:
                c.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


def _unused_loopback_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _read_lines_until(proc, predicate, timeout=8.0):
    lines = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        ready, _, _ = select.select([proc.stdout], [], [], min(0.2, rem))
        if ready:
            raw = proc.stdout.readline()
            if not raw:
                break
            line = raw.decode('ascii', errors='replace').strip()
            lines.append(line)
            if predicate(lines):
                return lines
        elif proc.poll() is not None:
            break
    return lines


class FailoverParseTests(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def test_parse_socks5_stays_strict_mono_and_list_rules(self):
        # parse_socks5 remains strictly mono
        self.assertEqual(self.gw.parse_socks5('127.0.0.1:1080'), ('127.0.0.1', 1080))
        with self.assertRaises(ValueError):
            self.gw.parse_socks5('127.0.0.1:1080,127.0.0.1:1081')

        # parse_socks5_list accepts 0 (empty) or 1..64 unique valid entries
        self.assertEqual(self.gw.parse_socks5_list(''), ())
        self.assertEqual(
            self.gw.parse_socks5_list('127.0.0.1:1080,127.0.0.1:1081'),
            (('127.0.0.1', 1080), ('127.0.0.1', 1081)),
        )
        sixteen = ','.join(f'127.0.0.1:{2000 + i}' for i in range(16))
        self.assertEqual(len(self.gw.parse_socks5_list(sixteen)), 16)

        for size in (17,50,64):
            entries = ','.join(f'127.0.0.1:{2000 + i}' for i in range(size))
            self.assertEqual(len(self.gw.parse_socks5_list(entries)), size)
        too_many = ','.join(f'127.0.0.1:{2000 + i}' for i in range(65))
        for bad in (
            '127.0.0.1:1080, 127.0.0.1:1081',
            '127.0.0.1:1080,127.0.0.1:1080',
            '127.0.0.1:1080,',
            ',127.0.0.1:1080',
            '127.0.0.1:1080,192.168.1.1:1080',
            '127.0.0.1:1080,localhost:1081',
            too_many,
        ):
            with self.assertRaises(ValueError, msg=bad):
                self.gw.parse_socks5_list(bad)

    def test_explicit_empty_proxy_does_not_enable_direct_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = sp.run([*PYTHON, str(GATEWAY_PATH), os.path.join(tmp, 'gw.sock')],
                            env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': ''},
                            capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 64)
            self.assertNotIn(b'LISTENING', result.stdout)

    def test_pending_connect_aborted_before_backup(self):
        async def run(path):
            pending = asyncio.Event()
            disconnected = asyncio.Event()
            ready = asyncio.Event()

            async def accept(reader, writer):
                try:
                    await reader.readexactly(3)
                    writer.write(bytes([5, 0]))
                    await writer.drain()
                    if await reader.read(512):
                        # Keep the SOCKS CONNECT request pending through watchdog failure.
                        pending.set()
                        if not await reader.read(1):
                            disconnected.set()
                except ConnectionError:
                    disconnected.set()
                finally:
                    writer.close()

            def event(line):
                if line == 'EVENT RELAY active 2 2':
                    ready.set()

            async with await asyncio.start_server(accept, '127.0.0.1', 0) as primary, \
                    await asyncio.start_server(accept, '127.0.0.1', 0) as backup:
                routes = tuple(s.sockets[0].getsockname() for s in (primary, backup))
                gw = self.gw.ConnectGateway({'example.org'}, emit=event, socks5=routes,
                                            socks5_probe_interval=0.15)
                await gw.start(path)
                reader, writer = await asyncio.open_unix_connection(path)
                try:
                    writer.write(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    await writer.drain()
                    await asyncio.wait_for(pending.wait(), 2)
                    primary.close()
                    await asyncio.wait_for(ready.wait(), 2)
                    await asyncio.wait_for(disconnected.wait(), 0.6)
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                finally:
                    writer.close()
                    await gw.close(path)

        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(os.path.join(tmp, 'gateway.sock')))

    def test_cancel_during_socks5_connect_closes_writer_and_failover_error_triggers_fatal(self):
        # 1. CancelledError during socks5_connect_domain must close/abort upstream writer (no leak)
        hang_srv = TaggedSocks5Server(b'H', mode='hang')
        try:
            async def check_cancel():
                task = asyncio.create_task(
                    self.gw.socks5_connect_domain('127.0.0.1', hang_srv.port, 'example.org', 443, timeout=5.0)
                )
                await asyncio.sleep(0.15)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

                # 2. Unexpected error inside _run_failover must trigger fatal shutdown (never silent)
                fatal_called = []
                gw = self.gw.ConnectGateway(
                    allowlist=frozenset({'example.org'}),
                    emit=lambda _line: None,
                    socks5=(('127.0.0.1', 1080), ('127.0.0.1', 1081)),
                    on_fatal=lambda: fatal_called.append(True),
                )
                async def boom():
                    raise RuntimeError('unexpected failover failure')
                gw._abort_client_sessions = boom
                gw._start_failover(0)
                self.assertTrue(gw._switching)
                await asyncio.sleep(0.05)
                self.assertEqual(fatal_called, [True])
                self.assertTrue(gw._closing)

            asyncio.run(check_cancel())
        finally:
            hang_srv.stop()


class FailoverLiveTests(unittest.TestCase):
    def test_startup_selection_skips_dead_relay_and_emits_active_index(self):
        dead_port = _unused_loopback_port()
        r2 = TaggedSocks5Server(b'R2')
        r3 = TaggedSocks5Server(b'R3')
        with tempfile.TemporaryDirectory(prefix='antyx-fo-start-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            relays = f'127.0.0.1:{dead_port},127.0.0.1:{r2.port},127.0.0.1:{r3.port}'
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': relays},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                start_new_session=True,
            )
            try:
                lines = _read_lines_until(proc, lambda ls: len(ls) >= 2, timeout=6.0)
                self.assertEqual(lines[:2], ['LISTENING', 'EVENT RELAY active 2 3'])

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.settimeout(3.0)
                    c.connect(sock_path)
                    c.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'200 Connection Established', c.recv(4096))
                    c.sendall(b'HELLO')
                    self.assertEqual(c.recv(4096), b'R2:HELLO')
                self.assertEqual(r2.requests, [(3, 'example.org', 443)])
                self.assertEqual(r3.requests, [])

                proc.terminate()
                self.assertEqual(proc.wait(timeout=4.0), 0)
            finally:
                r2.stop()
                r3.stop()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_destination_refusal_does_not_failover(self):
        r1 = TaggedSocks5Server(b'R1', mode='reply_refused')
        r2 = TaggedSocks5Server(b'R2', mode='ok')
        with tempfile.TemporaryDirectory(prefix='antyx-fo-ref-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org',
                     'ANTYX_SOCKS5': f'127.0.0.1:{r1.port},127.0.0.1:{r2.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                start_new_session=True,
            )
            try:
                lines = _read_lines_until(proc, lambda ls: len(ls) >= 2, timeout=6.0)
                self.assertEqual(lines[:2], ['LISTENING', 'EVENT RELAY active 1 2'])

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.settimeout(3.0)
                    c.connect(sock_path)
                    c.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'502 Bad Gateway', c.recv(4096))

                evs = _read_lines_until(proc, lambda ls: any('EVENT DENY example.org' in x for x in ls), timeout=3.0)
                self.assertIn('EVENT DENY example.org 0 0', evs)
                self.assertFalse(any('EVENT RELAY switching' in x for x in evs))
                self.assertEqual(r1.requests, [(3, 'example.org', 443)])
                self.assertEqual(r2.requests, [])

                proc.terminate()
                self.assertEqual(proc.wait(timeout=4.0), 0)
            finally:
                r1.stop()
                r2.stop()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_failover_under_active_load_cuts_tunnels_wraps_around_and_exhausts_69(self):
        r1 = TaggedSocks5Server(b'R1')
        r2 = TaggedSocks5Server(b'R2')
        r3 = TaggedSocks5Server(b'R3')
        with tempfile.TemporaryDirectory(prefix='antyx-fo-load-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            relays = f'127.0.0.1:{r1.port},127.0.0.1:{r2.port},127.0.0.1:{r3.port}'
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': relays},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                start_new_session=True,
            )
            active_clients = []
            try:
                lines = _read_lines_until(proc, lambda ls: len(ls) >= 2, timeout=6.0)
                self.assertEqual(lines[:2], ['LISTENING', 'EVENT RELAY active 1 3'])

                # Open 3 concurrent active tunnels on Relay 1
                for i in range(3):
                    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    c.settimeout(3.0)
                    c.connect(sock_path)
                    c.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'200 Connection Established', c.recv(4096))
                    c.sendall(f'M{i}'.encode('ascii'))
                    self.assertEqual(c.recv(4096), f'R1:M{i}'.encode('ascii'))
                    active_clients.append(c)

                # Kill Relay 1 under load -> must cut all tunnels, switch to Relay 2
                r1.stop()
                ev1 = _read_lines_until(
                    proc, lambda ls: 'EVENT RELAY active 2 3' in ls, timeout=6.0
                )
                self.assertIn('EVENT RELAY switching 1 3', ev1)
                self.assertIn('EVENT RELAY active 2 3', ev1)
                self.assertLess(ev1.index('EVENT RELAY switching 1 3'), ev1.index('EVENT RELAY active 2 3'))

                # Old tunnels must be cut (no replay onto Relay 2)
                for c in active_clients:
                    try:
                        c.settimeout(1.0)
                        c.sendall(b'STALE')
                        rem = c.recv(4096)
                        self.assertEqual(rem, b'')
                    except OSError:
                        pass
                    c.close()
                active_clients.clear()

                # New connection uses Relay 2
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c2:
                    c2.settimeout(3.0)
                    c2.connect(sock_path)
                    c2.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'200 Connection Established', c2.recv(4096))
                    c2.sendall(b'ON2')
                    self.assertEqual(c2.recv(4096), b'R2:ON2')

                # Kill Relay 2 AND Relay 3 -> exhausted -> exit 69, socket unlinked
                r2.stop()
                r3.stop()
                ev_end = _read_lines_until(
                    proc, lambda ls: 'EVENT RELAY exhausted 2 3' in ls, timeout=8.0
                )
                self.assertIn('EVENT RELAY switching 2 3', ev_end)
                self.assertIn('EVENT RELAY exhausted 2 3', ev_end)
                rc = proc.wait(timeout=4.0)
                self.assertEqual(rc, 69)
                self.assertFalse(os.path.exists(sock_path))
                # Ensure no sensitive IP/port leaked in relay events
                for line in lines + ev1 + ev_end:
                    if line.startswith('EVENT RELAY '):
                        self.assertNotIn('127.0.0.1', line)
            finally:
                for c in active_clients:
                    c.close()
                r1.stop()
                r2.stop()
                r3.stop()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_wrap_around_from_last_relay_to_first(self):
        dead_p1 = _unused_loopback_port()
        r2 = TaggedSocks5Server(b'R2')
        # Start with relay 1 down so relay 2 (last of 2) is selected; then revive relay 1 before dropping relay 2.
        with tempfile.TemporaryDirectory(prefix='antyx-fo-wrap-') as tmp:
            sock_path = os.path.join(tmp, 'gw.sock')
            proc = sp.Popen(
                [*PYTHON, str(GATEWAY_PATH), sock_path],
                env={'ANTYX_ALLOW': 'example.org',
                     'ANTYX_SOCKS5': f'127.0.0.1:{dead_p1},127.0.0.1:{r2.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                start_new_session=True,
            )
            r1_revived = None
            try:
                lines = _read_lines_until(proc, lambda ls: len(ls) >= 2, timeout=6.0)
                self.assertEqual(lines[:2], ['LISTENING', 'EVENT RELAY active 2 2'])

                # Bring up relay 1 on dead_p1, then kill relay 2 -> wraps around to relay 1!
                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv_sock.bind(('127.0.0.1', dead_p1))
                srv_sock.listen(8)
                srv_sock.settimeout(0.2)
                stop_ev = threading.Event()

                def serve_r1():
                    while not stop_ev.is_set():
                        try:
                            conn, _ = srv_sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        try:
                            conn.settimeout(2.0)
                            if conn.recv(3) == b'\x05\x01\x00':
                                conn.sendall(b'\x05\x00')
                                req = conn.recv(512)
                                if req:
                                    conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
                                    d = conn.recv(1024)
                                    if d:
                                        conn.sendall(b'WRAP1:' + d)
                        except OSError:
                            pass
                        finally:
                            conn.close()

                t = threading.Thread(target=serve_r1, daemon=True)
                t.start()
                r1_revived = (stop_ev, srv_sock, t)

                r2.stop()
                evs = _read_lines_until(proc, lambda ls: 'EVENT RELAY active 1 2' in ls, timeout=6.0)
                self.assertIn('EVENT RELAY switching 2 2', evs)
                self.assertIn('EVENT RELAY active 1 2', evs)

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.settimeout(3.0)
                    c.connect(sock_path)
                    c.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                    self.assertIn(b'200 Connection Established', c.recv(4096))
                    c.sendall(b'BACK')
                    self.assertEqual(c.recv(4096), b'WRAP1:BACK')

                proc.terminate()
                self.assertEqual(proc.wait(timeout=4.0), 0)
            finally:
                r2.stop()
                if r1_revived is not None:
                    r1_revived[0].set()
                    r1_revived[1].close()
                    r1_revived[2].join(timeout=2.0)
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3.0)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == '__main__':
    unittest.main()
