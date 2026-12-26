"""Unprivileged asyncio HTTP CONNECT gateway on a private UNIX socket.

Enforces an exact lowercase ASCII public DNS allowlist, port 443 only,
absolute DNS resolution, strict public IPv4 validation (no 2nd lookup),
no header/URL relay, live per-domain byte counters, and parent-death exit.
"""
import asyncio
import ctypes
import ipaddress
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys
import threading
import time

MAX_ALLOW_DOMAINS = 16
MAX_SOCKS5_RELAYS = 16
MAX_CONCURRENT_CONNS = 32
MAX_REQUEST_LINE = 1024
MAX_HEADER_LINES = 32
MAX_HEADER_BYTES = 16384
HEADER_TIMEOUT = 5.0
DNS_TIMEOUT = 5.0
CONNECT_TIMEOUT = 8.0
SOCKS5_PROBE_TIMEOUT = 3.0
SOCKS5_PROBE_INTERVAL = 2.0
IDLE_TIMEOUT = 120.0
FLOW_INTERVAL = 0.5
FLOW_BYTE_STEP = 16384
CHUNK_SIZE = 16384

LOCAL_TLDS = frozenset({
    'localhost', 'local', 'localdomain', 'internal', 'arpa',
    'lan', 'home', 'corp', 'intranet', 'invalid', 'onion',
})

NON_PUBLIC_IPV4_NETS = (
    ipaddress.IPv4Network('0.0.0.0/8'),
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('100.64.0.0/10'),
    ipaddress.IPv4Network('127.0.0.0/8'),
    ipaddress.IPv4Network('169.254.0.0/16'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.0.0.0/24'),
    ipaddress.IPv4Network('192.0.2.0/24'),
    ipaddress.IPv4Network('192.88.99.0/24'),
    ipaddress.IPv4Network('192.168.0.0/16'),
    ipaddress.IPv4Network('198.18.0.0/15'),
    ipaddress.IPv4Network('198.51.100.0/24'),
    ipaddress.IPv4Network('203.0.113.0/24'),
    ipaddress.IPv4Network('224.0.0.0/4'),
    ipaddress.IPv4Network('240.0.0.0/4'),
    ipaddress.IPv4Network('255.255.255.255/32'),
)


def _validate_public_domain(domain: str) -> str:
    if not isinstance(domain, str) or not domain or len(domain) > 253:
        raise ValueError('invalid domain length')
    if not domain.isascii() or domain != domain.lower():
        raise ValueError('domain must be lowercase ASCII')
    if domain.startswith('.') or domain.endswith('.') or '..' in domain:
        raise ValueError('invalid domain dots')
    try:
        ipaddress.ip_address(domain)
        raise ValueError('IP literal refused')
    except ValueError as exc:
        if str(exc) == 'IP literal refused':
            raise
    labels = domain.split('.')
    if len(labels) < 2:
        raise ValueError('single-label host refused')
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError('invalid label length')
        if label.startswith('-') or label.endswith('-'):
            raise ValueError('invalid label hyphen')
        if not all(('a' <= c <= 'z') or ('0' <= c <= '9') or c == '-' for c in label):
            raise ValueError('invalid label character')
    tld = labels[-1]
    if tld.isdigit() or tld in LOCAL_TLDS:
        raise ValueError('local or numeric TLD refused')
    return domain


def parse_allow(raw: str) -> frozenset:
    if not isinstance(raw, str):
        raise ValueError('ANTYX_ALLOW must be a string')
    if raw == '':
        return frozenset()
    parts = raw.split(',')
    if len(parts) > MAX_ALLOW_DOMAINS:
        raise ValueError('too many allowed domains')
    domains = []
    for part in parts:
        domains.append(_validate_public_domain(part))
    return frozenset(domains)


def is_public_ipv4(addr: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or
            ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global):
        return False
    return not any(ip in net for net in NON_PUBLIC_IPV4_NETS)


def parse_socks5(raw: str):
    """Parse optional ANTYX_SOCKS5='IPv4:port' (numeric loopback or public IPv4, no auth).
    Returns None when empty, or (ipv4_str, port_int). Raises ValueError on invalid input.
    """
    if not isinstance(raw, str):
        raise ValueError('ANTYX_SOCKS5 must be a string')
    if raw == '':
        return None
    if any(c in raw for c in ' \t\r\n@/?#[]') or raw.count(':') != 1:
        raise ValueError('ANTYX_SOCKS5 must be strictly IPv4:port')
    host_raw, port_raw = raw.split(':', 1)
    if not host_raw.isascii() or not port_raw.isascii() or not port_raw.isdigit() or port_raw.startswith('0'):
        raise ValueError('invalid SOCKS5 host or port')
    port = int(port_raw)
    if port < 1 or port > 65535:
        raise ValueError('SOCKS5 port out of range')
    try:
        ip = ipaddress.IPv4Address(host_raw)
    except ValueError as exc:
        raise ValueError('SOCKS5 host must be a numeric IPv4 address') from exc
    if str(ip) != host_raw:
        raise ValueError('non-canonical IPv4 address')
    if not (ip.is_loopback or is_public_ipv4(host_raw)):
        raise ValueError('SOCKS5 IPv4 must be loopback or public')
    return host_raw, port


def parse_socks5_list(raw: str) -> tuple:
    """Parse optional ANTYX_SOCKS5 containing 1..16 unique IPv4:port endpoints separated by ','.
    Returns () when empty. Rejects entire list if any entry is invalid, spaced, or duplicated.
    """
    if not isinstance(raw, str):
        raise ValueError('ANTYX_SOCKS5 must be a string')
    if raw == '':
        return ()
    parts = raw.split(',')
    if len(parts) > MAX_SOCKS5_RELAYS:
        raise ValueError('too many SOCKS5 relays')
    relays = []
    seen = set()
    for part in parts:
        if not part:
            raise ValueError('empty SOCKS5 relay entry')
        item = parse_socks5(part)
        if item in seen:
            raise ValueError('duplicate SOCKS5 relay entry')
        seen.add(item)
        relays.append(item)
    return tuple(relays)


class Socks5FatalError(OSError):
    """Transport, handshake, or protocol failure on the configured SOCKS5 proxy."""


class Socks5ReplyError(Exception):
    """Valid RFC 1928 non-zero reply code from the SOCKS5 proxy (target refused/unreachable)."""
    def __init__(self, code: int):
        super().__init__(f'SOCKS5 reply error 0x{code:02x}')
        self.code = code


async def _socks5_handshake_noauth(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float):
    writer.write(b'\x05\x01\x00')
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if resp != b'\x05\x00':
        raise Socks5FatalError('SOCKS5 no-auth handshake rejected')


async def socks5_probe(proxy_host: str, proxy_port: int, timeout: float = SOCKS5_PROBE_TIMEOUT) -> None:
    """Strict absolute-timeout RFC 1928 no-auth probe (<= timeout seconds total)."""
    writer = None

    async def _do_probe():
        nonlocal writer
        deadline = time.monotonic() + timeout
        rem = max(0.01, deadline - time.monotonic())
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=proxy_host, port=proxy_port, family=socket.AF_INET),
            timeout=rem,
        )
        rem = max(0.01, deadline - time.monotonic())
        await _socks5_handshake_noauth(reader, writer, rem)

    try:
        await asyncio.wait_for(_do_probe(), timeout=timeout)
    except Socks5FatalError:
        raise
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
        raise Socks5FatalError('SOCKS5 probe failed') from exc
    finally:
        if writer is not None:
            try:
                if writer.transport is not None:
                    writer.transport.abort()
                else:
                    writer.close()
            except OSError:
                pass


async def socks5_connect_domain(proxy_host: str, proxy_port: int, domain: str, port: int,
                                timeout: float = CONNECT_TIMEOUT):
    """Connect through SOCKS5 (no-auth) using ATYP=DOMAINNAME (0x03) — zero local DNS."""
    dom_bytes = domain.encode('ascii')
    if not dom_bytes or len(dom_bytes) > 253:
        raise ValueError('invalid domain for SOCKS5')
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=proxy_host, port=proxy_port, family=socket.AF_INET),
            timeout=timeout,
        )
        await _socks5_handshake_noauth(reader, writer, timeout)
        req = b'\x05\x01\x00\x03' + bytes([len(dom_bytes)]) + dom_bytes + struct.pack('!H', port)
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        ver, rep, rsv, atyp = hdr[0], hdr[1], hdr[2], hdr[3]
        if ver != 5 or rsv != 0:
            raise Socks5FatalError('invalid SOCKS5 reply header')
        if atyp == 1:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
        elif atyp == 3:
            alen = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(alen + 2), timeout=timeout)
        elif atyp == 4:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout)
        else:
            raise Socks5FatalError('invalid SOCKS5 reply ATYP')

        if rep != 0:
            raise Socks5ReplyError(rep)
        return reader, writer
    except (Socks5FatalError, Socks5ReplyError):
        if writer is not None:
            try:
                if writer.transport is not None:
                    writer.transport.abort()
                else:
                    writer.close()
            except OSError:
                pass
        raise
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
        if writer is not None:
            try:
                if writer.transport is not None:
                    writer.transport.abort()
                else:
                    writer.close()
            except OSError:
                pass
        raise Socks5FatalError('SOCKS5 transport error') from exc
    except BaseException:
        if writer is not None:
            try:
                if writer.transport is not None:
                    writer.transport.abort()
                else:
                    writer.close()
            except OSError:
                pass
        raise


def sanitize_event_domain(raw: str) -> str:
    if not isinstance(raw, str):
        return 'invalid'
    if len(raw) > 253 or not all(c.isascii() and (c.isalnum() or c in '.-') for c in raw):
        return 'invalid'
    return raw.lower() or 'invalid'


def parse_connect_authority(authority: str):
    """Parse strict '<public-dns>:443' authority. Returns (domain, 443) or raises ValueError."""
    if not authority or '@' in authority or '/' in authority or '[' in authority or ']' in authority:
        raise ValueError('ambiguous authority')
    if authority.count(':') != 1:
        raise ValueError('host:port required')
    host_raw, port_raw = authority.split(':', 1)
    if port_raw != '443':
        raise ValueError('only port 443 allowed')
    host = host_raw.lower()
    if host != host_raw and not host_raw.isascii():
        raise ValueError('non-ASCII host')
    domain = _validate_public_domain(host)
    return domain, 443


def _install_parent_death_signal(initial_ppid: int) -> None:
    if sys.platform != 'linux':
        return
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_PDEATHSIG = 1
        libc.prctl(1, signal.SIGTERM, 0, 0, 0)
    except OSError:
        pass
    if os.getppid() != initial_ppid:
        os._exit(0)


async def default_resolver(domain: str, port: int):
    loop = asyncio.get_running_loop()
    # Absolute FQDN (trailing dot) avoids /etc/resolv.conf search-domain spoofing.
    infos = await asyncio.wait_for(
        loop.getaddrinfo(domain + '.', port, family=socket.AF_INET, type=socket.SOCK_STREAM),
        timeout=DNS_TIMEOUT,
    )
    addrs = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family != socket.AF_INET or not sockaddr:
            raise ValueError('non-IPv4 resolution result')
        ip_str = sockaddr[0]
        if ip_str not in addrs:
            addrs.append(ip_str)
    return addrs


async def default_connector(ip_addr: str, port: int):
    # Connect directly to the already-validated IPv4 literal: never triggers a 2nd DNS lookup.
    return await asyncio.wait_for(
        asyncio.open_connection(host=ip_addr, port=port, family=socket.AF_INET),
        timeout=CONNECT_TIMEOUT,
    )


class ConnectGateway:
    def __init__(self, allowlist: frozenset, emit=None, resolver=None, connector=None,
                 max_conns: int = MAX_CONCURRENT_CONNS,
                 header_timeout: float = HEADER_TIMEOUT,
                 idle_timeout: float = IDLE_TIMEOUT,
                 socks5=None,
                 socks5_probe_interval: float = SOCKS5_PROBE_INTERVAL,
                 on_fatal=None):
        self.allowlist = frozenset(allowlist)
        self._emit = emit or self._stdout_emit
        self._resolver = resolver or default_resolver
        self._connector = connector or default_connector
        self._max_conns = max_conns
        self._header_timeout = header_timeout
        self._idle_timeout = idle_timeout
        if socks5 is None or socks5 == ():
            self._relays = ()
        elif (isinstance(socks5, tuple) and len(socks5) == 2
              and isinstance(socks5[0], str) and isinstance(socks5[1], int)):
            self._relays = (socks5,)
        else:
            self._relays = tuple(socks5)
        self._relay_index = 0
        self._relay_epoch = 0
        self._switching = False
        self._socks5_probe_interval = socks5_probe_interval
        self._on_fatal = on_fatal
        self._active_conns = 0
        self._totals = {}  # domain -> [tx_bytes, rx_bytes]
        self._last_reported = {}  # domain -> (tx_bytes, rx_bytes)
        self._server = None
        self._tasks = set()
        self._writers = set()
        self._flow_task = None
        self._socks5_task = None
        self._failover_task = None
        self._closing = False
        self._fatal_triggered = False

    @staticmethod
    def _stdout_emit(line: str) -> None:
        try:
            record = (line + '\n').encode('ascii')
            if os.write(1, record) != len(record):
                os._exit(69)
        except OSError:
            # No unobserved traffic if the controller stops draining the pipe.
            os._exit(69)

    def emit_event(self, kind: str, domain: str, tx: int, rx: int) -> None:
        self._emit(f'EVENT {kind} {sanitize_event_domain(domain)} {int(tx)} {int(rx)}')

    def _get_totals(self, domain: str):
        pair = self._totals.get(domain)
        if pair is None:
            pair = [0, 0]
            self._totals[domain] = pair
        return pair

    def _flush_domain_flow(self, domain: str) -> None:
        pair = self._totals.get(domain)
        if pair is None:
            return
        cur = (pair[0], pair[1])
        if cur != self._last_reported.get(domain, (0, 0)):
            self._last_reported[domain] = cur
            self.emit_event('FLOW', domain, cur[0], cur[1])

    async def _flow_reporter(self) -> None:
        try:
            while not self._closing:
                await asyncio.sleep(FLOW_INTERVAL)
                for domain in list(self._totals.keys()):
                    self._flush_domain_flow(domain)
        except asyncio.CancelledError:
            pass

    def _trigger_fatal(self) -> None:
        if self._fatal_triggered:
            return
        self._fatal_triggered = True
        self._closing = True
        if self._on_fatal is not None:
            self._on_fatal()

    def emit_relay_event(self, state: str, index_zero_based: int) -> None:
        if len(self._relays) > 1:
            self._emit(f'EVENT RELAY {state} {index_zero_based + 1} {len(self._relays)}')

    async def _abort_client_sessions(self) -> None:
        for w in list(self._writers):
            try:
                if w.transport is not None:
                    w.transport.abort()
                else:
                    w.close()
            except OSError:
                pass
        cur = asyncio.current_task()
        to_cancel = [t for t in list(self._tasks) if t is not cur]
        for t in to_cancel:
            t.cancel()
        if to_cancel:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*to_cancel, return_exceptions=True),
                    timeout=0.6,
                )
            except asyncio.TimeoutError:
                pass

    def _on_failover_done(self, task: asyncio.Task) -> None:
        if self._failover_task is task:
            self._failover_task = None
        if task.cancelled():
            return
        if task.exception() is not None:
            self._trigger_fatal()

    def _start_failover(self, failed_epoch: int) -> None:
        if self._closing or self._switching or not self._relays:
            return
        if failed_epoch != self._relay_epoch:
            return
        failed_idx = self._relay_index
        self._switching = True
        self._relay_epoch += 1
        self._failover_task = asyncio.create_task(self._run_failover(failed_idx))
        self._failover_task.add_done_callback(self._on_failover_done)

    async def _run_failover(self, failed_idx: int) -> None:
        try:
            # Cut all active tunnels and in-flight openings BEFORE switching.
            await self._abort_client_sessions()
            if self._closing:
                return
            total = len(self._relays)
            if total <= 1:
                self._trigger_fatal()
                return
            self.emit_relay_event('switching', failed_idx)
            # Deterministic order with wrap-around, never retrying failed_idx in the same round.
            for offset in range(1, total):
                if self._closing:
                    return
                cand_idx = (failed_idx + offset) % total
                host, port = self._relays[cand_idx]
                try:
                    await socks5_probe(host, port)
                except Socks5FatalError:
                    continue
                if self._closing:
                    return
                self._relay_index = cand_idx
                self._relay_epoch += 1
                self._switching = False
                self.emit_relay_event('active', cand_idx)
                return
            self.emit_relay_event('exhausted', failed_idx)
            self._trigger_fatal()
        except asyncio.CancelledError:
            pass
        except Exception:
            self._trigger_fatal()
        finally:
            if self._failover_task is asyncio.current_task():
                self._failover_task = None

    async def _socks5_watchdog(self) -> None:
        try:
            while not self._closing and self._relays:
                await asyncio.sleep(self._socks5_probe_interval)
                if self._closing:
                    break
                if self._switching:
                    continue
                epoch = self._relay_epoch
                host, port = self._relays[self._relay_index]
                try:
                    await socks5_probe(host, port)
                except Socks5FatalError:
                    self._start_failover(epoch)
        except asyncio.CancelledError:
            pass
        except Exception:
            self._trigger_fatal()

    async def start(self, socket_path: str):
        # Mandatory SOCKS5 pre-check BEFORE binding/listening or emitting LISTENING.
        if self._relays:
            selected = None
            for idx, (host, port) in enumerate(self._relays):
                try:
                    await socks5_probe(host, port)
                    selected = idx
                    break
                except Socks5FatalError:
                    continue
            if selected is None:
                raise Socks5FatalError('all SOCKS5 relays failed startup pre-check')
            self._relay_index = selected
            self._relay_epoch = 0
            self._switching = False
        path = Path(socket_path)
        if os.path.lexists(path):
            raise ValueError('socket path already exists')
        old_umask = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client_wrapper, path=str(path), backlog=32
            )
        finally:
            os.umask(old_umask)
        os.chmod(path, 0o600)
        self._closing = False
        self._flow_task = asyncio.create_task(self._flow_reporter())
        if self._relays:
            self._socks5_task = asyncio.create_task(self._socks5_watchdog())
        self._emit('LISTENING')
        if len(self._relays) > 1:
            self.emit_relay_event('active', self._relay_index)
        return self._server

    async def close(self, socket_path: str = None):
        self._closing = True
        if self._server is not None:
            self._server.close()
        for bg in (self._flow_task, self._socks5_task, self._failover_task):
            if bg is not None:
                bg.cancel()
        # Abort all active client/upstream transports BEFORE wait_closed() so Python 3.12+
        # Server.wait_closed() never blocks on open tunnels.
        for w in list(self._writers):
            try:
                if w.transport is not None:
                    w.transport.abort()
                else:
                    w.close()
            except OSError:
                pass
        for task in list(self._tasks):
            task.cancel()
        pending = list(self._tasks)
        for bg in (self._flow_task, self._socks5_task, self._failover_task):
            if bg is not None:
                pending.append(bg)
        if pending:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*pending, return_exceptions=True),
                    timeout=1.0,
                )
            except asyncio.TimeoutError:
                pass
        self._flow_task = None
        self._socks5_task = None
        self._failover_task = None
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=0.5)
            except asyncio.TimeoutError:
                pass
            self._server = None
        for domain in list(self._totals.keys()):
            self._flush_domain_flow(domain)
        if socket_path:
            _unlink_socket_safe(socket_path)

    async def _handle_client_wrapper(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        # asyncio schedules this coroutine as the connection task. A synchronous
        # callback runs before that task exists and cannot track pending SOCKS opens.
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            await self.handle_client(reader, writer)
        finally:
            self._tasks.discard(task)

    @staticmethod
    async def _send_http_error(writer: asyncio.StreamWriter, status: str):
        try:
            writer.write(f'HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode('ascii'))
            await writer.drain()
        except OSError:
            pass

    async def _read_connect_request(self, reader: asyncio.StreamReader):
        deadline = time.monotonic() + self._header_timeout
        raw_line = await asyncio.wait_for(
            reader.readline(), timeout=max(0.05, deadline - time.monotonic())
        )
        if not raw_line or len(raw_line) > MAX_REQUEST_LINE or not raw_line.endswith(b'\n'):
            raise ValueError('invalid request line')
        line = raw_line.rstrip(b'\r\n').decode('ascii')
        parts = line.split(' ')
        if len(parts) != 3:
            raise ValueError('malformed request line')
        method, authority, version = parts
        if version not in ('HTTP/1.1', 'HTTP/1.0'):
            raise ValueError('unsupported HTTP version')

        # Read and discard client headers strictly without relaying them upstream.
        total_bytes = len(raw_line)
        header_lines = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.TimeoutError('header timeout')
            hline = await asyncio.wait_for(reader.readline(), timeout=rem)
            if not hline:
                raise ValueError('incomplete headers')
            total_bytes += len(hline)
            header_lines += 1
            if total_bytes > MAX_HEADER_BYTES or header_lines > MAX_HEADER_LINES:
                raise ValueError('headers too large')
            if hline in (b'\r\n', b'\n'):
                break
        return method, authority

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if self._closing or self._switching or self._active_conns >= self._max_conns:
            await self._send_http_error(writer, '503 Service Unavailable')
            writer.close()
            return
        self._active_conns += 1
        self._writers.add(writer)
        up_writer = None
        try:
            try:
                method, authority = await self._read_connect_request(reader)
            except (asyncio.TimeoutError, UnicodeDecodeError, ValueError):
                self.emit_event('DENY', 'invalid', 0, 0)
                await self._send_http_error(writer, '400 Bad Request')
                return

            if method != 'CONNECT':
                self.emit_event('DENY', 'invalid', 0, 0)
                await self._send_http_error(writer, '405 Method Not Allowed')
                return

            try:
                domain, port = parse_connect_authority(authority)
            except ValueError:
                safe_host = 'invalid' if any(c in authority for c in '/?@#') else authority.split(':', 1)[0]
                self.emit_event('DENY', safe_host, 0, 0)
                await self._send_http_error(writer, '403 Forbidden')
                return

            # Strict pre-DNS allowlist check: zero DNS lookups for disallowed domains.
            if domain not in self.allowlist:
                self.emit_event('DENY', domain, 0, 0)
                await self._send_http_error(writer, '403 Forbidden')
                return

            if self._relays:
                if self._closing or self._switching:
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '503 Service Unavailable')
                    return
                epoch = self._relay_epoch
                relay_host, relay_port = self._relays[self._relay_index]
                # Mandatory SOCKS5 remote resolution via ATYP=DOMAINNAME: zero local DNS, zero fallback.
                try:
                    up_reader, up_writer = await socks5_connect_domain(
                        relay_host, relay_port, domain, port
                    )
                except asyncio.CancelledError:
                    raise
                except Socks5ReplyError:
                    # Valid RFC 1928 target refusal: NEVER switch relay or retry direct.
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '502 Bad Gateway')
                    return
                except Socks5FatalError:
                    # Block new openings synchronously BEFORE any await.
                    self._start_failover(epoch)
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '502 Bad Gateway')
                    return
                if self._closing or self._switching or self._relay_epoch != epoch:
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '503 Service Unavailable')
                    return
            else:
                try:
                    resolved_ips = await self._resolver(domain, port)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '502 Bad Gateway')
                    return

                if not resolved_ips or not all(is_public_ipv4(ip) for ip in resolved_ips):
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '403 Forbidden')
                    return

                # Connect strictly to the validated public IPv4 literal (no 2nd DNS resolution).
                target_ip = resolved_ips[0]
                try:
                    up_reader, up_writer = await self._connector(target_ip, port)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.emit_event('DENY', domain, 0, 0)
                    await self._send_http_error(writer, '502 Bad Gateway')
                    return

            self._writers.add(up_writer)
            totals = self._get_totals(domain)
            self._last_reported[domain] = (totals[0], totals[1])
            self.emit_event('ALLOW', domain, totals[0], totals[1])
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()

            await self._relay_tunnel(domain, reader, writer, up_reader, up_writer)
        finally:
            self._active_conns -= 1
            for w in (up_writer, writer):
                if w is not None:
                    self._writers.discard(w)
                    try:
                        if self._closing and w.transport is not None:
                            w.transport.abort()
                        else:
                            w.close()
                            await asyncio.wait_for(w.wait_closed(), timeout=0.2)
                    except (OSError, asyncio.TimeoutError, asyncio.CancelledError):
                        pass

    async def _relay_tunnel(self, domain: str, c_reader, c_writer, u_reader, u_writer):
        totals = self._get_totals(domain)

        async def pump(src, dst, idx: int):
            try:
                while not self._closing:
                    data = await asyncio.wait_for(src.read(CHUNK_SIZE), timeout=self._idle_timeout)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                    totals[idx] += len(data)
            except (asyncio.TimeoutError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    if not self._closing and dst.can_write_eof():
                        dst.write_eof()
                except OSError:
                    pass

        t_up = asyncio.create_task(pump(c_reader, u_writer, 0))
        t_down = asyncio.create_task(pump(u_reader, c_writer, 1))
        try:
            await asyncio.gather(t_up, t_down)
        finally:
            for t in (t_up, t_down):
                if not t.done():
                    t.cancel()
            await asyncio.gather(t_up, t_down, return_exceptions=True)
            self._flush_domain_flow(domain)


def _unlink_socket_safe(socket_path: str) -> None:
    if not socket_path:
        return
    try:
        st = os.lstat(socket_path)
        if stat.S_ISSOCK(st.st_mode):
            os.unlink(socket_path)
    except OSError:
        pass


def _arm_hard_exit(socket_path: str, exit_code: int = 0, delay: float = 1.5) -> None:
    def _force():
        _unlink_socket_safe(socket_path)
        os._exit(exit_code)
    timer = threading.Timer(delay, _force)
    timer.daemon = True
    timer.start()


async def _serve_forever(socket_path: str, allowlist: frozenset, initial_ppid: int, socks5=None) -> int:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    hard_exit_armed = False
    exit_code = 0

    def request_shutdown(code: int = 0):
        nonlocal hard_exit_armed, exit_code
        if code != 0:
            exit_code = code
        if not hard_exit_armed:
            hard_exit_armed = True
            _arm_hard_exit(socket_path, exit_code=exit_code, delay=1.5)
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, lambda: request_shutdown(0))
        except NotImplementedError:
            pass

    gw = ConnectGateway(
        allowlist,
        socks5=socks5,
        on_fatal=lambda: request_shutdown(69),
    )
    await gw.start(socket_path)

    async def parent_watchdog():
        while not stop_event.is_set():
            if os.getppid() != initial_ppid:
                request_shutdown(0)
                break
            await asyncio.sleep(0.5)

    wd_task = asyncio.create_task(parent_watchdog())
    try:
        await stop_event.wait()
    finally:
        wd_task.cancel()
        await asyncio.gather(wd_task, return_exceptions=True)
        await gw.close(socket_path)
    return exit_code


def main(argv=None) -> int:
    args = sys.argv if argv is None else argv
    if len(args) != 2 or not args[1]:
        return 64
    socket_path = args[1]
    if os.path.lexists(socket_path):
        return 69
    if stat.S_ISFIFO(os.fstat(1).st_mode):
        os.set_blocking(1, False)
    initial_ppid = os.getppid()
    _install_parent_death_signal(initial_ppid)
    try:
        allowlist = parse_allow(os.environ.get('ANTYX_ALLOW', ''))
        socks5 = parse_socks5_list(os.environ.get('ANTYX_SOCKS5', ''))
        if 'ANTYX_SOCKS5' in os.environ and not socks5:
            return 64
    except ValueError:
        return 64
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        rc = loop.run_until_complete(_serve_forever(socket_path, allowlist, initial_ppid, socks5=socks5))
    except (OSError, ValueError):
        _unlink_socket_safe(socket_path)
        rc = 69
    finally:
        _unlink_socket_safe(socket_path)
        # Do NOT call shutdown_default_executor() which blocks on stuck getaddrinfo() threads.
        loop.close()
    # If daemon executor threads (e.g. blocked DNS) are still running, exit cleanly right now.
    if threading.active_count() > 1:
        os._exit(rc)
    return rc


if __name__ == '__main__':
    sys.exit(main())
