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


_ERROR_OR_INTERSTITIAL = re.compile(
    r'(?:having trouble finding that site|unable to connect|secure connection failed|'
    r'server not found|PR_CONNECT_RESET_ERROR|NS_ERROR_|'
    r'just a moment\.\.\.|checking your browser|enable javascript and cookies to continue|'
    r'^\s*(?:403\s+forbidden|502\s+bad gateway|503\s+service unavailable|access denied)\s*$)',
    re.I | re.M,
)

_SEP = r'(?:[ \t]*[:\-–—]?[ \t]+|[ \t]*:?[ \t]*\n[ \t]*(?:\n[ \t]*)?)'


def _url_matches_site(actual, host, path):
    if not isinstance(actual, str):
        return False
    norm = actual.strip()
    url = 'https://' + host + path
    allowed = {url, url[:-1]} if path == '/' else {url, url + '/'}
    return norm in allowed


def _is_stale_page(prev_url, prev_content, actual, content):
    norm_actual = actual.strip() if isinstance(actual, str) else ''
    if not norm_actual:
        return True
    if prev_url and norm_actual == prev_url:
        return True
    if prev_content and content and content == prev_content:
        return True
    return False


def _extract_valid_ips(text, label_pattern):
    found = []
    expr = r'^[ \t]*' + label_pattern + _SEP + r'([a-f0-9:.]+)(?=[ \t,;)\]]|$)'
    for match in re.finditer(expr, text, re.I | re.M):
        token = match[1].rstrip('.')
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        if not address.is_unspecified:
            found.append(address)
    return found


def web_observations(provider, actual, text):
    host, path, checks = SITES[provider]
    result = dict.fromkeys(checks, 'unknown')
    # A redirect, browser error, interstitial, pending placeholder or ambiguous
    # label is not proof. Never copy literal IPs, resolutions or hashes.
    if not _url_matches_site(actual, host, path):
        return result
    if not isinstance(text, str) or not text.strip():
        return result
    norm_text = text.replace('\u00a0', ' ').replace('\u202f', ' ').replace('\r\n', '\n').replace('\r', '\n')
    if _ERROR_OR_INTERSTITIAL.search(norm_text):
        return result

    if 'ip' in checks:
        ip_label = r'(?:(?:your|my|public)[ \t]+)?(?:ipv[46]|ip)(?:[ \t]+address)?'
        if _extract_valid_ips(norm_text, ip_label):
            result['ip'] = 'visible'

    if 'webrtc' in checks:
        webrtc_label = r'webrtc(?:[ \t]+(?:leak|detection|ip|address|test|status)){0,2}'
        has_webrtc_ip = bool(_extract_valid_ips(norm_text, webrtc_label))
        has_webrtc_off = bool(re.search(
            r'^[ \t]*' + webrtc_label + _SEP +
            r'(?:no[ \t]+(?:webrtc[ \t]+)?leak(?:s)?(?:[ \t]+detected)?|'
            r'disabled|blocked|not[ \t]+supported|false)[ \t]*$',
            norm_text, re.I | re.M,
        ))
        has_webrtc_neg = bool(re.search(
            r'^[ \t]*' + webrtc_label + _SEP + r'(?:not[ \t]+(?:disabled|blocked)|true|enabled|active)\b',
            norm_text, re.I | re.M,
        ))
        if has_webrtc_ip and not has_webrtc_off:
            result['webrtc'] = 'visible'
        elif has_webrtc_off and not has_webrtc_ip and not has_webrtc_neg:
            result['webrtc'] = 'unreported'

    if 'dns' in checks:
        dns_label = r'(?:your[ \t]+)?dns(?:[ \t]+(?:address|server|servers|ip|detection|leak)){0,2}'
        if _extract_valid_ips(norm_text, dns_label):
            result['dns'] = 'visible'

    if 'canvas' in checks:
        canvas_label = r'canvas(?:[ \t]+(?:2d|hash|fingerprint|signature|id)){0,2}'
        for m in re.finditer(
                r'^[ \t]*' + canvas_label + _SEP + r'([a-f0-9]{16,128})(?=[ \t,;)\]]|$)',
                norm_text, re.I | re.M):
            sig = m[1].lower()
            if sig.strip('0') == '':
                continue
            if len(sig) >= 24 or any(ch.isdigit() for ch in sig):
                result['canvas'] = 'signature'
                break

    if 'screen' in checks:
        screen_label = r'(?:(?:screen|display|viewport|window)(?:[ \t]+(?:resolution|size))?|resolution)'
        for m in re.finditer(
                r'^[ \t]*' + screen_label + _SEP + r'([1-9]\d{2,4})[ \t]*[x×*][ \t]*([1-9]\d{2,4})\b',
                norm_text, re.I | re.M):
            w, h = int(m[1]), int(m[2])
            if 100 <= w <= 16384 and 100 <= h <= 16384:
                result['screen'] = 'dimensions'
                break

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
    prev_url = ''
    prev_content = ''
    for page, url in pages:
        key('Escape')
        key('l', True)
        key('a', True)
        key('BackSpace')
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
        actual = selected('l').strip()
        stale = _is_stale_page(prev_url, prev_content, actual, content)
        if not stale:
            prev_url = actual
            prev_content = content
        if page is None:
            unavailable = (stale or not content.strip() or not _url_matches_site(actual, host, path)
                           or _ERROR_OR_INTERSTITIAL.search(content))
            obs = (dict.fromkeys(SITES[provider][2], 'error') if unavailable
                   else web_observations(provider, actual, content))
            for field, status in obs.items():
                print(field, status, flush=True)
            return 0
        status = 'unknown'
        if not stale and actual.removeprefix('https://') == url[8:] and 'BrowserLeaks' in content:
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
                        'signature','cores','error','dimensions','unreported'):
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
