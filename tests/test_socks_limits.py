"""Contrôles SOCKS5 hors ligne avec un serveur éphémère, sans requête DNS."""
import asyncio
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('gateway', Path(__file__).resolve().parents[1] / 'tools/gateway.py')
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)


class NegotiationTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, reply, delay=0, timeout=1):
        closed = asyncio.Event()
        frames = []

        async def handler(reader, writer):
            try:
                frames.append(await reader.readexactly(3))
                await asyncio.sleep(delay)
                writer.write(b'\x05\x00')
                frames.append(await reader.readexactly(18))
                await asyncio.sleep(delay)
                writer.write(reply)
                await writer.drain()
                await reader.read()
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
                closed.set()

        async with await asyncio.start_server(handler, '127.0.0.1', 0) as server:
            endpoint = server.sockets[0].getsockname()
            try:
                _, writer = await gw.socks5_connect_domain(*endpoint, 'example.org', 443, timeout=timeout)
                writer.close()
                await writer.wait_closed()
            finally:
                await asyncio.wait_for(closed.wait(), 2)
                self.assertEqual(frames, [b'\x05\x01\x00', b'\x05\x01\x00\x03\x0bexample.org\x01\xbb'])

    async def test_deadline_for_whole_negotiation(self):
        # Both delays separately fit within 0.4s. Together they must not.
        with self.assertRaises(gw.Socks5FatalError):
            await self.exchange(b'\x05\x00\x00\x01' + bytes(6), delay=0.26, timeout=0.4)

    async def test_malformed_reply_is_not_a_valid_denial(self):
        for frame in (b'\x05\x09\x00\x01' + bytes(6), b'\x05\x00\x00\x03\x00\x00\x00'):
            with self.subTest(frame=frame), self.assertRaises(gw.Socks5FatalError):
                await self.exchange(frame)

    async def test_defined_denials_are_preserved(self):
        for rep in range(1, 9):
            with self.subTest(code=rep), self.assertRaises(gw.Socks5ReplyError) as raised:
                await self.exchange(bytes([5, rep, 0, 1]) + bytes(6))
            self.assertEqual(raised.exception.code, rep)

    async def test_supported_bound_address_types(self):
        for kind, body in [(1, bytes(4)), (3, b'\x03abc'), (4, bytes(16))]:
            await self.exchange(bytes([5, 0, 0, kind]) + body + bytes(2))

    def test_domain_policy(self):
        for bad in ('site.test', 'host.0x01', 'site.c', 'site.home', 'site.localdomain', 'site.intranet'):
            with self.subTest(host=bad), self.assertRaises(ValueError):
                gw.parse_allow(bad)


class LoadTests(unittest.IsolatedAsyncioTestCase):
    async def test_capacity_recovers_after_incomplete_requests(self):
        # No upstream connection is needed to exercise admission and timeout handling.
        with tempfile.TemporaryDirectory() as root:
            socket_name = root + '/gateway'
            events = []
            gateway = gw.ConnectGateway({'example.org'}, emit=events.append, max_conns=6, header_timeout=0.5)
            await gateway.start(socket_name)
            clients = []
            try:
                for _ in range(6):
                    reader, writer = await asyncio.open_unix_connection(socket_name)
                    clients.append((reader, writer))
                    writer.write(b'CONNECT example.org:443 HTTP/1.1\r\n')
                    await writer.drain()
                reader, writer = await asyncio.open_unix_connection(socket_name)
                clients.append((reader, writer))
                self.assertIn(b'503', await asyncio.wait_for(reader.read(), 2))
                for reader, _ in clients[:-1]:
                    self.assertIn(b'400', await asyncio.wait_for(reader.read(), 2))
                reader, writer = await asyncio.open_unix_connection(socket_name)
                clients.append((reader, writer))
                writer.write(b'CONNECT denied.invalid:443 HTTP/1.1\r\n\r\n')
                self.assertIn(b'403', await asyncio.wait_for(reader.read(), 2))
                self.assertFalse(any('ALLOW' in line for line in events))
            finally:
                for _, writer in clients:
                    writer.close()
                await gateway.close(socket_name)
            self.assertEqual(gateway._active_conns, 0)
            self.assertFalse(gateway._writers)
            self.assertFalse(gateway._tasks)


if __name__ == '__main__':
    unittest.main()
