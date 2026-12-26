"""Loopback-only behavioral test of Firefox and the CONNECT gateway on Mint."""
import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import unittest

PAGE = b"""<!doctype html><meta charset="utf-8"><script>
(async () => {
    const notify = name => fetch('/' + name, {method:'POST', body:'test'});
    await notify('control');
    fetch('https://control.example.org/probe').catch(() => {});
    if (typeof navigator.sendBeacon === 'function') {
        for (const [label, url] of [['local','/beacon'], ['denied','https://denied.example.org/probe']]) {
            try {
                const ok = navigator.sendBeacon(url, 'test');
                await notify(label + (ok ? 'True' : 'False'));
            } catch (e) { await notify(label + 'Error'); }
        }
    } else {
        await notify('absent');
    }
})();
</script>"""


async def inside(control):
    if (os.environ.get('HOME') != '/tmp/home' or Path(__file__) != Path('/run/test.py')
            or {name for _, name in socket.if_nameindex()} != {'lo'}):
        return 64
    sys.path.insert(0, '/run')
    import bridge
    import gateway

    received = set()
    events = []
    async def serve(reader, writer):
        try:
            headers = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 4)
            method, path, _ = headers.split(b'\r\n', 1)[0].split(b' ')
            if method == b'POST' and path.isascii() and len(path) <= 16:
                if await asyncio.wait_for(reader.readexactly(4), 2) == b'test':
                    received.add(path)
            body = PAGE if method == b'GET' and path == b'/' else b''
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: '
                         + str(len(body)).encode() + b'\r\n\r\n' + body)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    gw = gateway.ConnectGateway(frozenset(), emit=events.append)
    local = await asyncio.start_server(serve, '127.0.0.1', 0)
    proxy = await asyncio.start_server(gw.handle_client, '127.0.0.1', 0)
    async with local, proxy:
        prefs = bridge.preferences(proxy.sockets[0].getsockname()[1])
        if prefs.get('beacon.enabled') is not False:
            return 1
        if control:
            # Separate offline positive control. Never change the Antyx profile.
            prefs['beacon.enabled'] = True
        profile = Path.home() / 'profile'
        profile.mkdir(mode=0o700)
        (profile / 'user.js').write_text(''.join(
            f'user_pref("{key}", {json.dumps(value)});\n' for key, value in prefs.items()
        ), encoding='ascii')
        app = await asyncio.create_subprocess_exec(
            bridge.FIREFOX, '-headless', '-no-remote', '-profile', str(profile),
            'http://127.0.0.1:%d/' % local.sockets[0].getsockname()[1],
            stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        try:
            # Both ordinary fetches must reach their respective witnesses.
            # Wait for the JS callbacks too, even if the beacon was discarded.
            for _ in range(150):
                await asyncio.sleep(.1)
                if app.returncode is not None:
                    return 69
                if ({b'/control', b'/localTrue', b'/deniedTrue'} <= received
                        and 'EVENT DENY control.example.org 0 0' in events):
                    break
            else:
                return 1
            await asyncio.sleep(5)
            if app.returncode is not None or any(line.startswith('EVENT ALLOW ') for line in events):
                return 1
            via_loopback = b'/beacon' in received
            reached_filter = 'EVENT DENY denied.example.org 0 0' in events
            print('positive control' if control else 'Antyx',
                  'beacon received locally', via_loopback, 'beacon denied at proxy', reached_filter,
                  'tunnels opened', 0, flush=True)
            return 0 if via_loopback == reached_filter == control else 1
        finally:
            if app.returncode is None:
                app.terminate()
                await app.wait()


class SendBeacon(unittest.TestCase):
    def test_denied_beacon(self):
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / 'tools'))
        import launcher
        # Keep the launcher's namespaces, filesystem and capability restrictions.
        # Remove the X11 socket and cookie mounts for this headless measurement.
        base = launcher.command('/usr/lib/firefox/firefox', '0', Path('/unused'))
        marker = base.index('/tmp/.X11-unix/X0')
        self.assertEqual(base[marker - 1], '--ro-bind')
        args = base[:marker - 1] + base[base.index('HOME') - 1:-2]
        self.assertIn('--unshare-net', args)
        self.assertNotIn('/run/auth', args)
        for src, name in [(Path(__file__), 'test.py'), (root / 'tools/bridge.py', 'bridge.py'),
                          (root / 'tools/gateway.py', 'gateway.py')]:
            args += ['--ro-bind', str(src.resolve()), '/run/' + name]
        args += ['--', '/usr/bin/python3', '-I', '-B', '/run/test.py']
        for mode in ('--control', '--antyx'):
            with self.subTest(mode=mode):
                self.assertEqual(sp.run(args + [mode], timeout=32, env={}).returncode, 0)


if __name__ == '__main__':
    if sys.argv[1:] in (['--control'], ['--antyx']):
        sys.exit(asyncio.run(inside(sys.argv[1] == '--control')))
    unittest.main()
