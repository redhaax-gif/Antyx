"""Loopback adapter inside Bubblewrap. The policy runs outside this namespace."""
import asyncio
import json
import os
import sys
from pathlib import Path

SOCKET = '/run/antyx/connect'
FIREFOX = '/usr/lib/firefox/firefox'


async def pump(reader, writer):
    while True:
        chunk = await reader.read(32768)
        if not chunk:
            return
        writer.write(chunk)
        await writer.drain()


async def relay(reader, writer):
    peer = None
    tasks = []
    try:
        upstream, peer = await asyncio.open_unix_connection(SOCKET)
        tasks = [asyncio.create_task(pump(reader, peer)),
                 asyncio.create_task(pump(upstream, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except OSError:
        pass
    finally:
        for task in tasks:
            task.cancel()
        writer.close()
        if peer:
            peer.close()
        await asyncio.gather(*tasks, return_exceptions=True)


async def main():
    server = await asyncio.start_server(relay, '127.0.0.1', 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        if len(sys.argv) == 2:
            # Only the sandbox path, never the original path of a private binary.
            target = sys.argv[1]
            if target != '/run/antyx/target' and not target.startswith('/usr/'):
                return 69
            proxy = f'http://127.0.0.1:{port}'
            env = dict(os.environ, HTTPS_PROXY=proxy, https_proxy=proxy,
                       HTTP_PROXY=proxy, http_proxy=proxy)
            app = await asyncio.create_subprocess_exec(target, env=env)
            return await app.wait()
        if len(sys.argv) != 1:
            return 69
        profile = Path.home() / 'profile'
        profile.mkdir(mode=0o700)
        settings = {
            'network.proxy.type': 1, 'network.proxy.no_proxies_on': '',
            'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': port,
            'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': port,
            'network.proxy.failover_direct': False, 'network.trr.mode': 5,
            # Avoid reusing a multiplexed connection across different origins.
            'network.http.http2.enabled': False, 'network.http.altsvc.enabled': False,
            'network.http.http3.enable': False, 'network.dns.disablePrefetch': True,
            'network.prefetch-next': False, 'network.captive-portal-service.enabled': False,
            'network.connectivity-service.enabled': False,
            'browser.shell.checkDefaultBrowser': False,
            'browser.startup.homepage': 'about:blank', 'browser.newtabpage.enabled': False,
            'browser.aboutwelcome.enabled': False,
            'datareporting.healthreport.uploadEnabled': False,
        }
        (profile / 'user.js').write_text(''.join(
            f'user_pref("{key}", {json.dumps(value)});\n' for key, value in settings.items()
        ), encoding='ascii')
        app = await asyncio.create_subprocess_exec(
            FIREFOX, '-no-remote', '-profile', str(profile), 'about:blank')
        return await app.wait()


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
