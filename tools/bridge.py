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
    if sys.argv[1:] == ['--direct']:
        if os.environ.get('ANTYX_DIRECT') != '1':
            return 69
        return await firefox(direct=True)
    if sys.argv[1:] == ['--offline']:
        return await firefox()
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
        return await firefox(port)


def preferences(port=None):
    settings = {
        'privacy.resistFingerprinting': True,
        'privacy.globalprivacycontrol.enabled': True,
        'privacy.trackingprotection.enabled': True,
        'privacy.trackingprotection.fingerprinting.enabled': True,
        'network.cookie.cookieBehavior': 5,
        'media.peerconnection.enabled': False,
        'media.navigator.enabled': False,
        'media.getusermedia.screensharing.enabled': False,
        'geo.enabled': False,
        'permissions.default.geo': 2,
        'permissions.default.camera': 2,
        'permissions.default.microphone': 2,
        'permissions.default.desktop-notification': 2,
        'dom.webnotifications.enabled': False,
        'webgl.disabled': True, 'dom.webgpu.enabled': False,
        'dom.battery.enabled': False, 'device.sensors.enabled': False,
        'beacon.enabled': False,
        'browser.send_pings': False,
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
    if port is not None:
        settings.update({
            'network.proxy.type': 1, 'network.proxy.no_proxies_on': '',
            'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': port,
            'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': port,
        })
    return settings


async def firefox(port=None, *, direct=False):
    profile = Path.home() / 'profile'
    profile.mkdir(mode=0o700)
    settings = preferences(port)
    if direct:
        settings["network.proxy.type"] = 0
    (profile / 'user.js').write_text(''.join(
        f'user_pref("{key}", {json.dumps(value)});\n' for key, value in settings.items()
    ), encoding='ascii')
    if os.environ.get('ANTYX_DEKTES') == '1':
        # Both profiles use the same policy gateway only after explicit consent.
        live = (direct or port is not None) and os.environ.get('ANTYX_MEASURE') == 'network'
        reference = Path('/tmp/reference')
        reference.mkdir(mode=0o700)
        common = {k: v for k, v in preferences(port if live else None).items()
                  if k.startswith(('network.', 'browser.', 'datareporting.'))}
        if not live or direct:
            common['network.proxy.type'] = 0
        (reference / 'user.js').write_text(''.join(
            f'user_pref("{key}", {json.dumps(value)});\n' for key, value in common.items()
        ), encoding='ascii')
        scanner = await asyncio.create_subprocess_exec(
            '/usr/bin/node', '/run/antyx/dektes/session.mjs',
            'network' if live else 'local')
        return await scanner.wait()
    app = await asyncio.create_subprocess_exec(
        FIREFOX, '-no-remote', '-profile', str(profile), 'about:blank')
    return await app.wait()


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
