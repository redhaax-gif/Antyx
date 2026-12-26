"""Optional BrowserLeaks survey on the throwaway Firefox display only."""
import ctypes as c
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


def classify(page, text):
    # Positive verdicts require an explicit result, never a missing field.
    def match(expr):
        return re.search(expr, text, re.I | re.M)
    if page == 'ip' and match(r'^IP Address\s+.*(?:\d{1,3}\.){3}\d'):
        return 'visible'
    if page == 'webrtc' and match(r'RTCPeerConnection[ \t]+(?:✖\s*)?false\b'):
        return 'disabled'
    if page == 'features' and match(r'Geolocation API[ \t]+(?:✖\s*)?false\b'):
        return 'geo-off'
    if page == 'geo' and match(r'Permissions[^\n]*denied'):
        return 'denied'
    if page == 'webgl' and match(r'WebGL[^\n]{0,40}disabled'):
        return 'disabled'
    if page == 'donottrack' and match(r'Sec-GPC\s+1\b'):
        return 'gpc'
    if page == 'quic' and match(r'QUIC Connection\s+(?:✖\s*)?false'):
        return 'unused'
    if page == 'http2' and match(r'Akamai (?:Hash|Fingerprint)\s+n/a'):
        return 'unused'
    if page in ('canvas', 'fonts', 'rects', 'tls') and match(r'\b[a-f0-9]{24,}\b'):
        return 'signature'
    if page == 'javascript' and match(r'hardwareConcurrency\s+\d'):
        return 'cores'
    if page == 'dns' and match('error'):
        return 'error'
    return 'unknown'


# Run in a second offline namespace, sharing only the private display with Firefox.
def observe():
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
    for page in PAGES:
        url = 'https://browserleaks.com/' + page
        key('Escape')
        key('l', True)
        root.clipboard_clear()
        root.clipboard_append(url)
        root.update()
        key('v', True)
        key('Return')
        time.sleep(4 if page in ('ip', 'dns', 'tls', 'fonts', 'proxy') else 2.8)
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
        status = 'unknown'
        if actual.removeprefix('https://') == url[8:] and 'BrowserLeaks' in content:
            status = classify(page, content)
        print(page, status, flush=True)
    return 0


def main():
    sys.path.insert(0, str(Path(__file__).parent))
    import launcher
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, launcher.request_stop)
    os.environ['ANTYX_ALLOW'] = ','.join(HOSTS)
    observer = None
    outcome = []
    def on_display(display, cookie):
        nonlocal observer
        args = launcher.command('/usr/lib/firefox/firefox', display, cookie)[:-2]
        args += ['--ro-bind', str(Path(__file__).resolve()), '/run/check.py',
                 '--', '/usr/bin/python3', '-I', '-B', '/run/check.py', '--observe']
        observer = sp.Popen(args, env={}, cwd='/tmp', stdin=sp.DEVNULL, stdout=sp.PIPE,
                            stderr=sp.DEVNULL, preexec_fn=launcher.child_guard)
        import threading
        def read():
            for page in PAGES:
                row = observer.stdout.readline(128).decode('ascii', 'ignore').strip().split()
                if len(row) != 2 or row[0] != page or row[1] not in (
                        'unknown','visible','disabled','geo-off','denied','gpc','unused',
                        'signature','cores','error'):
                    break
                outcome.append(row)
                print('CHECK', *row, flush=True)
            launcher.request_stop()
        threading.Thread(target=read, daemon=True).start()
    try:
        rc = launcher.run('/usr/lib/firefox/firefox', on_display=on_display)
        return 0 if rc == 0 and len(outcome) == len(PAGES) else 69
    finally:
        launcher.stop(observer)


if __name__ == '__main__':
    if sys.argv[1:] == ['--observe']:
        sys.exit(observe())
    sys.exit(main() if sys.argv[1:] == ['--browserleaks'] else 64)
