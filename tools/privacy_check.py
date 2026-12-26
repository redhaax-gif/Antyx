"""Dynamic offline Firefox privacy check inside Bubblewrap + Xephyr.

Launched by Qt via: /usr/bin/python3 -I -B privacy_check.py [--compare|--report]
(with sibling launcher.py and bridge.py in the same directory).
Outputs a single JSON object {"checks": [{"name", "passed", "advice"}]} on stdout,
or {"before": "...", "after": "...", "checks": [...]} with --compare,
or adds local witnesses and numeric browser readings with --report,
or exits non-zero without printing any score on failure/timeout/signal.
"""
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import subprocess as sp
import sys
import tempfile
import time

FIREFOX_BIN = '/usr/lib/firefox/firefox'
DEFAULT_TIMEOUT = 25.0
PARENT = os.getpid()
LIBC = ctypes.CDLL(None, use_errno=True)
stopping = False

CHECK_SPECS = (
    (
        'WebRTC désactivé',
        'Désactiver media.peerconnection.enabled pour éviter les fuites IP via WebRTC.',
    ),
    (
        'Géolocalisation bloquée',
        'Désactiver geo.enabled et refuser la permission de géolocalisation par défaut.',
    ),
    (
        'WebGL désactivé',
        'Conserver webgl.disabled à true pour réduire la surface d’empreinte GPU.',
    ),
    (
        'WebGPU indisponible',
        'Désactiver dom.webgpu.enabled pour éviter l’exposition de l’adaptateur graphique.',
    ),
    (
        'Caméra et micro bloqués',
        'Désactiver media.navigator.enabled et bloquer les permissions média par défaut.',
    ),
    (
        'Signal Global Privacy Control (GPC)',
        'Activer privacy.globalprivacycontrol.enabled pour signaler le refus de pistage.',
    ),
    (
        'Fuseau horaire neutre (UTC)',
        'Activer privacy.resistFingerprinting pour masquer le fuseau horaire local.',
    ),
    (
        'API Batterie masquée',
        'Désactiver dom.battery.enabled pour ne pas exposer l’état matériel.',
    ),
    (
        'Notifications bloquées',
        'Refuser les notifications par défaut (permissions.default.desktop-notification=2).',
    ),
    (
        'API sendBeacon absente',
        'API disponible ne signifie pas envoi observé. Limiter les domaines.',
    ),
)


def request_stop(*_):
    global stopping
    stopping = True


def child_guard():
    if LIBC.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != PARENT:
        os._exit(69)


def _load_sibling(name: str):
    path = Path(__file__).resolve().with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('antyx_' + name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'missing sibling module {name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_test_html(nonce: str, details=False) -> str:
    if not re.fullmatch(r'[0-9a-f]{16}', nonce):
        raise ValueError('invalid nonce')
    extra = (" + ':' + [navigator.hardwareConcurrency, screen.width, screen.height, canvasRead(), textRead(), glStatus].join(':')"
             if details else "")
    return f"""<!DOCTYPE html>
<html lang="fr">
<head><meta charset="utf-8"><title>Antyx</title></head>
<body>
<script>
(async function() {{
  function hasWebRtcOff() {{
    return (typeof window.RTCPeerConnection === 'undefined') &&
           (typeof window.webkitRTCPeerConnection === 'undefined') &&
           (typeof window.mozRTCPeerConnection === 'undefined');
  }}

  async function hasGeoBlocked() {{
    if (!('geolocation' in navigator) || !navigator.geolocation) return true;
    try {{
      if (navigator.permissions && navigator.permissions.query) {{
        const st = await navigator.permissions.query({{ name: 'geolocation' }});
        if (st && st.state === 'denied') return true;
      }}
    }} catch (e) {{}}
    // A prompt is not a denial. Never request coordinates to test permission.
    return false;
  }}

  // Only booleans leave this throwaway page, never pixels or text widths.
  function canvasRead() {{
    try {{
      const ctx = document.createElement('canvas').getContext('2d');
      ctx.fillStyle = '#3682ab';
      ctx.fillRect(0, 0, 8, 8);
      const px = ctx.getImageData(0, 0, 8, 8).data;
      return px.length === 256 && px[0] === 54 && px[1] === 130 && px[2] === 171 ? 1 : 0;
    }} catch (e) {{ return 0; }}
  }}
  function textRead() {{
    const sample = document.createElement('span');
    sample.textContent = 'Antyx';
    document.body.appendChild(sample);
    const rect = sample.getBoundingClientRect();
    sample.remove();
    return rect.width > 0 && rect.height > 0 ? 1 : 0;
  }}
  let glStatus = 0;
  function hasWebGlOff() {{
    try {{
      const c = document.createElement('canvas');
      const off = !c.getContext('webgl') && !c.getContext('webgl2') && !c.getContext('experimental-webgl');
      glStatus = off ? 1 : 2;
      return off;
    }} catch (e) {{
      return false;
    }}
  }}

  async function hasWebGpuOff() {{
    if (!('gpu' in navigator) || !navigator.gpu) return true;
    try {{
      const ad = await navigator.gpu.requestAdapter();
      return ad === null;
    }} catch (e) {{
      return false;
    }}
  }}

  function hasMediaBlocked() {{
    return !navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function';
  }}

  function hasGpcOn() {{
    return navigator.globalPrivacyControl === true;
  }}

  function hasUtcTimezone() {{
    return new Date().getTimezoneOffset() === 0;
  }}

  function hasBatteryOff() {{
    return typeof navigator.getBattery !== 'function';
  }}

  function hasNotificationsBlocked() {{
    return !('Notification' in window) || Notification.permission === 'denied';
  }}

  function hasSendBeaconAbsent() {{
    return typeof navigator.sendBeacon !== 'function';
  }}

  const results = [
    hasWebRtcOff(),
    await hasGeoBlocked(),
    hasWebGlOff(),
    await hasWebGpuOff(),
    hasMediaBlocked(),
    hasGpcOn(),
    hasUtcTimezone(),
    hasBatteryOff(),
    hasNotificationsBlocked(),
    hasSendBeaconAbsent()
  ];
  const bits = results.map((v) => (v ? '1' : '0')).join('');
  document.title = 'ANTYX_PC:{nonce}:' + bits{extra};
}})();
</script>
</body>
</html>
"""


def parse_title_bits(xwininfo_stdout: bytes, nonce: str):
    if not re.fullmatch(r'[0-9a-f]{16}', nonce):
        return None
    pattern = re.compile(
        r'ANTYX_PC:' + re.escape(nonce) + r':([01]{' + str(len(CHECK_SPECS)) + r'})'
    )
    text = xwininfo_stdout.decode('utf-8', errors='replace')
    m = pattern.search(text)
    return m.group(1) if m else None


def build_report(bits: str) -> dict:
    if not isinstance(bits, str) or len(bits) != len(CHECK_SPECS) or any(c not in '01' for c in bits):
        raise ValueError('invalid check bitstring')
    checks = []
    for (name, advice), bit in zip(CHECK_SPECS, bits):
        checks.append({
            'name': name,
            'passed': bit == '1',
            'advice': advice,
        })
    return {'checks': checks}


def build_compare_report(before_bits: str, after_bits: str) -> dict:
    # Validate both bitstrings via build_report so schema and length are strictly enforced.
    build_report(before_bits)
    after_report = build_report(after_bits)
    return {
        'before': before_bits,
        'after': after_bits,
        'checks': after_report['checks'],
    }


def build_sandbox_command(launcher, display: str, cookie: Path, user_js, html_file: Path):
    base_args = launcher.command(FIREFOX_BIN, display, cookie)
    if base_args[-2:] != ['--', FIREFOX_BIN]:
        raise ValueError('unexpected launcher.command output')
    # Force a non-UTC sandbox TZ so UTC (offset 0) is only reported when Firefox RFP overrides it.
    extra = [
        '--setenv', 'TZ', 'UTC-2',
        '--dir', '/run/antyx',
        '--ro-bind', str(html_file), '/run/antyx/check.html',
        '--dir', '/tmp/home/profile',
    ]
    if user_js is not None:
        extra.extend(['--ro-bind', str(user_js), '/tmp/home/profile/user.js'])
    return base_args[:-2] + extra + [
        '--',
        FIREFOX_BIN, '-no-remote', '-profile', '/tmp/home/profile',
        'file:///run/antyx/check.html',
    ]


def parse_local_values(tree, nonce, bits):
    if not re.fullmatch(r'[0-9a-f]{16}', nonce) or not re.fullmatch('[01]{10}', bits):
        raise ValueError('invalid report')
    match = re.search(r'ANTYX_PC:' + nonce + ':' + bits + r':(\d{1,4}):(\d{1,5}):(\d{1,5}):([01]):([01]):([012])(?=[ "\n])',
                      tree.decode('utf-8', 'replace'))
    if not match:
        raise ValueError('missing measurements')
    values = list(map(int, match.groups()))
    if not (1 <= values[0] <= 4096 and all(1 <= n <= 65535 for n in values[1:3])):
        raise ValueError('invalid measurements')
    return values


def _measure_bits(launcher, host: dict, user_js_text, timeout: float, details=None):
    if stopping:
        return None
    nonce = secrets.token_hex(8)
    html_text = build_test_html(nonce, details is not None)

    with tempfile.TemporaryDirectory(prefix='antyx-pc-', dir='/tmp') as tmp:
        os.chmod(tmp, 0o700)
        cookie = Path(tmp) / 'auth'
        launcher.auth_file(cookie)
        user_js = None
        if user_js_text is not None:
            user_js = Path(tmp) / 'user.js'
            user_js.write_text(user_js_text, encoding='ascii')
            user_js.chmod(0o444)
        html_file = Path(tmp) / 'check.html'
        html_file.write_text(html_text, encoding='utf-8')
        html_file.chmod(0o444)

        server = client = None
        try:
            server = sp.Popen(
                ['/usr/bin/Xephyr', '-displayfd', '1', '-auth', str(cookie),
                 '-screen', '1024x700', '-nolisten', 'tcp', '-noreset',
                 '-no-host-grab', '-extension', 'MIT-SHM',
                 '-title', 'Antyx — Contrôle confidentialité (hors ligne)'],
                env=host, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                close_fds=True, preexec_fn=child_guard,
            )
            start_deadline = time.monotonic() + 8.0
            while not select.select([server.stdout], [], [], 0.08)[0]:
                if stopping or time.monotonic() >= start_deadline:
                    return None
            display = server.stdout.readline(12).strip().decode('ascii')
            if not display.isdecimal() or server.poll() is not None or stopping:
                return None
            sock = Path('/tmp/.X11-unix/X' + display)
            if not sock.is_socket() or sock.stat().st_uid != os.getuid():
                return None

            if details is not None and user_js_text is None:
                details.update(_load_sibling('surface').compare(launcher, display, cookie))
                if stopping:
                    return None
            bwrap_cmd = build_sandbox_command(launcher, display, cookie, user_js, html_file)
            client = sp.Popen(
                bwrap_cmd, env={}, cwd=tmp,
                stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                close_fds=True, preexec_fn=child_guard,
            )

            deadline = time.monotonic() + timeout
            xenv = {
                'DISPLAY': ':' + display,
                'XAUTHORITY': str(cookie),
                'LANG': 'C.UTF-8',
                'LC_ALL': 'C.UTF-8',
            }
            bits = None
            while not stopping and time.monotonic() < deadline:
                if server.poll() is not None or client.poll() is not None:
                    break
                listing = sp.run(
                    ['/usr/bin/xwininfo', '-root', '-tree'],
                    env=xenv, stdout=sp.PIPE, stderr=sp.DEVNULL,
                    close_fds=True, timeout=2,
                )
                if listing.returncode == 0:
                    bits = parse_title_bits(listing.stdout, nonce)
                    if bits is not None:
                        break
                time.sleep(0.15)

            if stopping or bits is None:
                return None
            if details is not None:
                key = 'standard' if user_js_text is None else 'protected'
                details[key] = parse_local_values(listing.stdout, nonce, bits)
            return bits
        finally:
            launcher.stop(client)
            launcher.stop(server)


def run_check(timeout: float = DEFAULT_TIMEOUT, compare: bool = False, detailed: bool = False) -> int:
    if not os.environ.get('DISPLAY'):
        return 69
    for exe in ('Xephyr', 'bwrap', 'xwininfo'):
        if not os.access('/usr/bin/' + exe, os.X_OK):
            return 69
    if not os.access(FIREFOX_BIN, os.X_OK):
        return 69

    launcher = _load_sibling('launcher')
    bridge = _load_sibling('bridge')
    # Validate native Firefox ELF through launcher's own checks.
    launcher.resolve_target(FIREFOX_BIN)

    prefs = bridge.preferences(port=None)
    user_js_text = ''.join(
        f'user_pref("{k}", {json.dumps(v)});\n' for k, v in prefs.items()
    )

    host = {k: os.environ[k] for k in ('DISPLAY', 'XAUTHORITY', 'HOME') if k in os.environ}
    host.update(PATH='/usr/bin:/bin', LANG='C.UTF-8')

    if not compare:
        bits = _measure_bits(launcher, host, user_js_text, timeout)
        if stopping or bits is None:
            return 69
        report = build_report(bits)
        print(json.dumps(report, ensure_ascii=False), flush=True)
        return 0

    details = {} if detailed else None
    if detailed:
        print('STANDARD', file=sys.stderr, flush=True)
    before_bits = _measure_bits(launcher, host, None, timeout, details)
    if stopping or before_bits is None:
        return 69
    if detailed:
        print('HARDENED', file=sys.stderr, flush=True)
    after_bits = _measure_bits(launcher, host, user_js_text, timeout, details)
    if stopping or after_bits is None:
        return 69
    report = build_compare_report(before_bits, after_bits)
    if detailed:
        report.update(details)
    print(json.dumps(report, ensure_ascii=False), flush=True)
    return 0


def main() -> int:
    if len(sys.argv) == 1:
        compare = False
    elif len(sys.argv) == 2 and sys.argv[1] in ('--compare', '--report'):
        compare = True
    else:
        return 64
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        return run_check(compare=compare, detailed=sys.argv[1:] == ['--report'])
    except (OSError, ValueError, RuntimeError, sp.SubprocessError):
        return 69


if __name__ == '__main__':
    sys.exit(main())
