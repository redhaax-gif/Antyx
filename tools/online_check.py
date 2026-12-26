"""Optional single-provider survey on the throwaway Firefox display only."""
import ctypes as c
import ipaddress
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time

HOSTS = ('browserleaks.com', 'tls.browserleaks.com', 'tls10.browserleaks.com',
         'tls11.browserleaks.com', 'tls12.browserleaks.com', 'tls13.browserleaks.com',
         'quic.browserleaks.com')
PAGES = {
    'ip': 'Adresse IP', 'javascript': 'JavaScript', 'webrtc': 'WebRTC',
    'canvas': 'Canvas', 'webgl': 'WebGL', 'fonts': 'Polices', 'geo': 'Géolocalisation',
    'features': 'Fonctions web', 'tls': 'TLS', 'proxy': 'Filtres de contenu',
    'quic': 'QUIC', 'tcp': 'TCP/IP', 'http2': 'HTTP/2', 'chrome': 'Extensions Chrome',
    'webgpu': 'WebGPU', 'client-hints': 'Client Hints', 'dns': 'Résolveurs DNS',
    'css': 'Requêtes CSS', 'rects': 'Rectangles de texte', 'donottrack': 'Signal GPC',
    'flash': 'Flash', 'silverlight': 'Silverlight', 'java': 'Java',
    'resource-urls': 'Ressources Firefox',
}


# No URLs, additional hosts or custom selectors from the calling application.
# Each provider gets a fresh profile and a separate, exact allowlist.
SITES = {
    'ipleak': ('ipleak.net', '/', ('ip', 'webrtc', 'dns', 'screen')),
    'browserscan': ('www.browserscan.net', '/', ('ip', 'webrtc', 'canvas', 'screen')),
    'pixelscan': ('pixelscan.net', '/fingerprint-check', ('ip', 'canvas', 'screen')),
    'whoer': ('whoer.net', '/', ('ip', 'webrtc', 'dns', 'screen')),
}


def scope(provider):
    if provider == 'browserleaks':
        return HOSTS, tuple(PAGES)
    host, _, checks = SITES[provider]
    return (host,), checks


def web_observations(provider, actual, text):
    host, path, checks = SITES[provider]
    url = 'https://' + host + path
    result = dict.fromkeys(checks, 'unknown')
    # A redirect, browser error, pending placeholder or translated label is not
    # proof. Do not copy literal IPs, resolutions or hashes into the results.
    if actual not in ({url, url[:-1]} if path == '/' else {url}):
        return result
    for key, pattern in (
            ('ip', r'(?:your )?ip(?: address)?'),
            ('webrtc', r'webrtc(?: ip(?: address)?)?'),
            ('dns', r'dns(?: server)?')):
        if key not in checks:
            continue
        for match in re.finditer(r'^[ \t]*' + pattern + r':?[ \t\r\n]+([a-f0-9:.]+)(?=\s|$)', text, re.I | re.M):
            try:
                address = ipaddress.ip_address(match[1])
            except ValueError:
                continue
            if not address.is_unspecified:
                result[key] = 'visible'
                break
    if 'canvas' in checks and re.search(
            r'^[ \t]*canvas(?: (?:hash|fingerprint))?:?\s+[a-f0-9]{24,128}(?=\s|$)', text, re.I | re.M):
        result['canvas'] = 'signature'
    if 'screen' in checks and re.search(
            r'^[ \t]*(?:screen(?: resolution| size)?|resolution):?\s+[1-9]\d{2,4}[ \t]*[x×][ \t]*[1-9]\d{2,4}\b',
            text, re.I | re.M):
        result['screen'] = 'dimensions'
    return result


def classify(page, text):
    # Positive verdicts require an explicit result, never a missing field.
    def match(expr):
        return re.search(expr, text, re.I | re.M)
    if page == 'ip':
        field = match(r'^[ \t]*IP Address:?[ \t]+([^\s]+)')
        if field:
            try:
                ipaddress.ip_address(field[1])
            except ValueError:
                return 'unknown'
            return 'visible'
    if page in ('webrtc', 'features', 'quic'):
        label, result = {
            'webrtc': ('RTCPeerConnection', 'disabled'),
            'features': ('Geolocation API', 'geo-off'),
            'quic': ('QUIC Connection', 'unused'),
        }[page]
        values = re.findall(r'\b' + label + r'[ \t:]+(?:[✖✔][ \t]*)?(false|true)\b', text, re.I)
        if values and all(v.lower() == 'false' for v in values):
            return result
    if page == 'geo' and match(r'\bPermissions[ \t:]+(?:✖[ \t]*)?denied\b'):
        return 'denied'
    if page == 'webgl' and match(r'\bWebGL(?:[ \t]+(?:support|is))?[ \t:]+(?:✖[ \t]*)?disabled\b'):
        return 'disabled'
    if page == 'donottrack' and match(r'\bSec-GPC[ \t:]+1\b'):
        return 'gpc'
    if page == 'http2' and match(r'\bAkamai (?:Hash|Fingerprint)[ \t:]+n/a\b'):
        return 'unused'
    if page in ('canvas', 'fonts', 'rects', 'tls') and match(
            r'\b(?:hash|fingerprint|signature|JA3|JA4)[ \t:]+[a-f0-9]{24,}\b'):
        return 'signature'
    if page == 'javascript' and match(r'\bhardwareConcurrency[ \t:]+\d+\b'):
        return 'cores'
    if page == 'dns' and match(r'^[ \t]*(?:DNS[ \t]+)?error\b'):
        return 'error'
    return 'unknown'


# Run in a second offline namespace, sharing only the private display with Firefox.
def observe(provider):
    # This helper must never send input to a desktop session.
    if (str(Path(__file__).resolve()) != '/run/check.py' or
            os.environ.get('XAUTHORITY') != '/run/auth' or
            os.environ.get('HOME') != '/tmp/home' or
            not re.fullmatch(r':\d+', os.environ.get('DISPLAY', ''))):
        return 64
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    root.update()
    x = c.CDLL('libX11.so.6')
    xt = c.CDLL('libXtst.so.6')
    x.XOpenDisplay.restype = c.c_void_p
    display = c.c_void_p(x.XOpenDisplay(None))
    if not display:
        return 69
    def key(name, ctrl=False):
        for k, down in ([('Control_L', True)] if ctrl else []) + [
                (name, True), (name, False)] + ([('Control_L', False)] if ctrl else []):
            code = x.XKeysymToKeycode(display, x.XStringToKeysym(k.encode()))
            if not code or not xt.XTestFakeKeyEvent(display, code, int(down), 0):
                raise RuntimeError
        x.XSync(display, 0)
        end = time.monotonic() + 0.15
        while time.monotonic() < end:
            root.update()
            time.sleep(.01)

    for _ in range(100):
        listing = sp.check_output(['/usr/bin/xwininfo', '-root', '-tree'], timeout=2)
        window = re.search(rb'(0x[0-9a-f]+) [^\n]*"[Ff]irefox"[^\n]* [1-9]\d{2,}x[1-9]\d{2,}', listing)
        if window:
            break
        time.sleep(.2)
    else:
        return 69
    time.sleep(1)
    x.XSetInputFocus(display, int(window[1], 16), 1, 0)
    if provider == 'browserleaks':
        pages = [(page, 'https://browserleaks.com/' + page) for page in PAGES]
    else:
        host, path, _ = SITES[provider]
        pages = [(None, 'https://' + host + path)]
    for page, url in pages:
        key('Escape')
        key('l', True)
        root.clipboard_clear()
        root.clipboard_append(url)
        root.update()
        key('v', True)
        key('Return')
        time.sleep(14 if page is None else 4 if page in ('ip', 'dns', 'tls', 'fonts', 'proxy') else 2.8)
        key('Escape')
        def selected(letter):
            root.clipboard_clear()
            root.update()
            key(letter, True)
            key('c', True)
            try:
                return root.clipboard_get()[:65536]
            except tk.TclError:
                return ''
        content = selected('a')
        actual = selected('l')
        if page is None:
            for field, status in web_observations(provider, actual, content).items():
                print(field, status, flush=True)
            return 0
        status = 'unknown'
        if actual.removeprefix('https://') == url[8:] and 'BrowserLeaks' in content:
            status = classify(page, content)
        print(page, status, flush=True)
    return 0


def main(provider):
    sys.path.insert(0, str(Path(__file__).parent))
    import launcher
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, launcher.request_stop)
    hosts, checks = scope(provider)
    os.environ['ANTYX_ALLOW'] = ','.join(hosts)
    observer = None
    outcome = []
    def on_display(display, cookie):
        nonlocal observer
        args = launcher.command('/usr/lib/firefox/firefox', display, cookie)[:-2]
        args += ['--ro-bind', str(Path(__file__).resolve()), '/run/check.py',
                 '--', '/usr/bin/python3', '-I', '-B', '/run/check.py', '--observe', provider]
        observer = sp.Popen(args, env={}, cwd='/tmp', stdin=sp.DEVNULL, stdout=sp.PIPE,
                            stderr=sp.DEVNULL, preexec_fn=launcher.child_guard)
        import threading
        def read():
            for page in checks:
                row = observer.stdout.readline(128).decode('ascii', 'ignore').strip().split()
                if len(row) != 2 or row[0] != page or row[1] not in (
                        'unknown','visible','disabled','geo-off','denied','gpc','unused',
                        'signature','cores','error','dimensions'):
                    break
                outcome.append(row)
                print('CHECK', *row, flush=True)
            launcher.request_stop()
        threading.Thread(target=read, daemon=True).start()
    try:
        rc = launcher.run('/usr/lib/firefox/firefox', on_display=on_display)
        return 0 if rc == 0 and len(outcome) == len(checks) else 69
    finally:
        launcher.stop(observer)


if __name__ == '__main__':
    providers = ('browserleaks', *SITES)
    if len(sys.argv) == 3 and sys.argv[1] == '--observe' and sys.argv[2] in providers:
        sys.exit(observe(sys.argv[2]))
    if len(sys.argv) == 2 and sys.argv[1] in {'--' + p for p in providers}:
        sys.exit(main(sys.argv[1][2:]))
    sys.exit(64)
