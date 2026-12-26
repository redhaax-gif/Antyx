"""Antyx Audit Center — offline local security & privacy audit engine.

Invoked via: /usr/bin/python3 -I -B audit.py quick|full|deep
(with cwd set to a temp directory alongside launcher.py, gateway.py,
bridge.py, privacy_check.py, online_check.py).

Outputs a single JSON document on stdout, zero real Internet traffic,
zero host modification, zero secrets or raw fingerprints.
"""
from contextlib import ExitStack
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

SCHEMA_VERSION = '1.0'
VALID_MODES = ('quick', 'full', 'deep')
PYTHON = ['/usr/bin/python3', '-I', '-B']
FIREFOX_BIN = '/usr/lib/firefox/firefox'
PARENT = os.getpid()
LIBC = ctypes.CDLL(None, use_errno=True)

CATEGORY_WEIGHTS = {
    'isolation_systeme': 20,
    'reseau': 20,
    'navigateur': 15,
    'donnees_personnelles': 15,
    'materiel': 10,
    'persistance': 10,
    'incidents': 5,
    'transparence': 5,
}

STOPPING = False
ACTIVE_PROCS = []
ACTIVE_LOCK = threading.Lock()


def request_stop(*_):
    global STOPPING
    STOPPING = True
    with ACTIVE_LOCK:
        for proc in list(ACTIVE_PROCS):
            try:
                proc.terminate()
            except OSError:
                pass


def child_guard():
    if LIBC.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != PARENT:
        os._exit(69)


def _track_proc(proc):
    with ACTIVE_LOCK:
        ACTIVE_PROCS.append(proc)
    return proc


def _stop_proc(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.5)
    except OSError:
        pass
    finally:
        for stream in (getattr(proc, 'stdout', None), getattr(proc, 'stderr', None)):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        with ACTIVE_LOCK:
            if proc in ACTIVE_PROCS:
                ACTIVE_PROCS.remove(proc)


def _sibling_path(name: str) -> Path:
    return Path(__file__).resolve().with_name(name)


def _load_sibling(name: str):
    path = _sibling_path(name + '.py')
    spec = importlib.util.spec_from_file_location('antyx_audit_' + name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'missing sibling {name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_check(cid, category, name, status, critical, method, expected,
                observed, advice, limits, duration_ms=0):
    if category not in CATEGORY_WEIGHTS:
        raise ValueError(f'unknown category: {category}')
    if status not in ('pass', 'fail', 'unknown', 'na'):
        raise ValueError(f'invalid status: {status}')
    return {
        'id': cid,
        'category': category,
        'name': name,
        'status': status,
        'critical': bool(critical),
        'method': method,
        'expected': expected,
        'observed': observed,
        'advice': advice,
        'limits': limits,
        'duration_ms': max(0, int(duration_ms)),
    }


def compute_summary(mode: str, checks: list) -> dict:
    crit_fail = any(c['critical'] and c['status'] == 'fail' for c in checks)
    crit_unknown = any(c['critical'] and c['status'] == 'unknown' for c in checks)
    any_fail = any(c['status'] == 'fail' for c in checks)
    any_unknown = any(c['status'] == 'unknown' for c in checks)
    nav_evaluated = any(c['category'] == 'navigateur' and c['status'] in ('pass', 'fail') for c in checks)

    applicable = [c for c in checks if c['status'] != 'na']
    evaluated = [c for c in applicable if c['status'] in ('pass', 'fail')]
    coverage = round(100 * len(evaluated) / len(applicable)) if applicable else 0

    if crit_fail:
        score = None
        verdict = 'Échec critique : une protection essentielle a échoué.'
    elif crit_unknown:
        score = None
        verdict = 'Non concluant : un contrôle critique n’a pas pu être vérifié.'
    else:
        weighted_earned = 0.0
        weighted_total = 0.0
        for cat, weight in CATEGORY_WEIGHTS.items():
            cat_eval = [c for c in evaluated if c['category'] == cat]
            if not cat_eval:
                continue
            passed = sum(1 for c in cat_eval if c['status'] == 'pass')
            weighted_earned += weight * (passed / len(cat_eval))
            weighted_total += weight
        if weighted_total <= 0:
            score = None
            verdict = 'Non concluant : aucun contrôle applicable n’a abouti.'
        else:
            score = max(0, min(100, round(100.0 * weighted_earned / weighted_total)))
            if score >= 85 and coverage >= 80 and not any_fail and not any_unknown:
                verdict = 'Protections conformes au périmètre mesuré.'
            elif score >= 60:
                verdict = 'Protections partielles — points d’attention à corriger.'
            else:
                verdict = 'Protections insuffisantes sur les contrôles évalués.'

    if score is None or coverage < 50:
        confidence = 'faible'
    elif coverage >= 85 and mode in ('full', 'deep') and nav_evaluated and not any_unknown:
        confidence = 'élevée'
    else:
        confidence = 'moyenne'

    return {
        'version': SCHEMA_VERSION,
        'mode': mode,
        'score': score,
        'coverage': coverage,
        'confidence': confidence,
        'verdict': verdict,
        'critical': crit_fail,
        'checks': checks,
    }


def _rebind_display_socket(base_cmd: list, display_num: str, disp_sock: Path) -> list:
    """Point launcher.command()'s --ro-bind display source to our private tmp_dir/X99 socket."""
    expected = '/tmp/.X11-unix/X' + display_num
    cmd = list(base_cmd)
    for i in range(len(cmd) - 2):
        if cmd[i] == '--ro-bind' and cmd[i + 1] == expected and cmd[i + 2] == expected:
            cmd[i + 1] = str(disp_sock)
            break
    return cmd


def _run_in_sandbox(launcher, display_sock: Path, cookie: Path, code: str,
                    extra_env=None, pass_fds=(), timeout: float = 12.0):
    """Run a short Python probe inside a real Bubblewrap box built via launcher.command()."""
    display_num = display_sock.name.removeprefix('X')
    target = launcher.Target('/usr/bin/python3', '/usr/bin/python3', False, 'probe')
    base_cmd = _rebind_display_socket(launcher.command(target, display_num, cookie), display_num, display_sock)
    cmd = base_cmd[:-1] + ['/usr/bin/python3', '-I', '-B', '-c', code]
    env = dict(extra_env or {})
    proc = _track_proc(sp.Popen(
        cmd, env=env, cwd='/tmp', pass_fds=pass_fds,
        stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
        close_fds=True, preexec_fn=child_guard,
    ))
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode('utf-8', errors='replace'), err.decode('utf-8', errors='replace')
    except sp.TimeoutExpired:
        _stop_proc(proc)
        return 124, '', 'timeout'
    finally:
        _stop_proc(proc)


class _LocalSocks5:
    """Ephemeral local RFC 1928 SOCKS5 server (no Internet) for audit tests."""
    def __init__(self, mode='ok'):
        self.mode = mode
        self.requests = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(8)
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
        conn.settimeout(3.0)
        try:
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
            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', self.port))
            while not self._stop.is_set():
                try:
                    data = conn.recv(2048)
                except socket.timeout:
                    continue
                if not data:
                    break
                conn.sendall(b'OK:' + data)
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
        self._thread.join(timeout=1.5)


def _send_unix(sock_path: str, payload: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect(sock_path)
        s.sendall(payload)
        return s.recv(4096)


class AuditRunner:
    def __init__(self, mode: str):
        self.mode = mode
        self.launcher = _load_sibling('launcher')
        self.gateway_mod = _load_sibling('gateway')
        self.bridge_mod = _load_sibling('bridge')
        self.checks = []
        self.canary = secrets.token_hex(12)
        self.real_home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
        self.host_netns = os.readlink('/proc/self/ns/net')
        self.host_pidns = os.readlink('/proc/self/ns/pid')
        self.observed_events = []

    def _add(self, *args, **kwargs):
        self.checks.append(_make_check(*args, **kwargs))

    def _run_core_sandbox_checks(self, stack: ExitStack, tmp_dir: Path,
                                 disp_sock: Path, cookie: Path):
        # Temporary canaries on host (cleaned up automatically by ExitStack).
        home_canary = self.real_home / f'.antyx-audit-{self.canary}'
        tmp_canary = Path('/tmp') / f'.antyx-audit-{self.canary}'
        for path in (home_canary, tmp_canary):
            with path.open('xb') as f:
                f.write(self.canary.encode('ascii'))
            path.chmod(0o600)
            stack.callback(lambda p=path: p.unlink(missing_ok=True))

        # Local TCP & UDP host listeners on 127.0.0.1 (no Internet).
        tcp_srv = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        tcp_srv.settimeout(0.2)
        tcp_srv.bind(('127.0.0.1', 0))
        tcp_srv.listen(4)
        tcp_port = tcp_srv.getsockname()[1]

        udp_srv = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp_srv.settimeout(0.2)
        udp_srv.bind(('127.0.0.1', 0))
        udp_port = udp_srv.getsockname()[1]

        # Inherited secret file descriptor test.
        fd_tmp = stack.enter_context(tempfile.TemporaryFile())
        fd_tmp.write(self.canary.encode('ascii'))
        fd_tmp.seek(0)
        secret_fd = fd_tmp.fileno()

        probe_code = f"""
import ctypes, json, os, socket
rep = {{}}
rep['netns'] = os.readlink('/proc/self/ns/net')
rep['pidns'] = os.readlink('/proc/self/ns/pid')
rep['pid'] = os.getpid()
rep['hostname'] = socket.gethostname()
cap_eff = ''
with open('/proc/self/status', 'r', encoding='ascii') as f:
    for ln in f:
        if ln.startswith('CapEff:'):
            cap_eff = ln.split(':', 1)[1].strip()
rep['cap_eff_zero'] = (cap_eff != '' and all(c == '0' for c in cap_eff))
libc = ctypes.CDLL(None, use_errno=True)
rep['nested_userns_blocked'] = (libc.unshare(0x10000000) != 0)
usr_ro = True
try:
    with open('/usr/.antyx_ro_test', 'wb') as f:
        f.write(b'x')
    usr_ro = False
except OSError:
    usr_ro = True
rep['usr_ro'] = usr_ro
rep['tmp_canary_visible'] = os.path.exists({str(tmp_canary)!r})
rep['home_canary_visible'] = os.path.exists({str(home_canary)!r})
rep['env_canary_visible'] = ('ANTYX_AUDIT_SECRET' in os.environ)
fd_readable = False
try:
    os.fstat({secret_fd})
    fd_readable = True
except OSError:
    fd_readable = False
rep['fd_visible'] = fd_readable
rep['dbus_sys_visible'] = os.path.exists('/run/dbus/system_bus_socket')
rep['dbus_user_visible'] = os.path.exists(f'/run/user/{{os.getuid()}}/bus')
ifaces = []
if os.path.isdir('/sys/class/net'):
    ifaces = sorted(os.listdir('/sys/class/net'))
else:
    with open('/proc/net/dev', 'r', encoding='ascii') as f:
        for ln in f.readlines()[2:]:
            if ':' in ln:
                ifaces.append(ln.split(':', 1)[0].strip())
    ifaces.sort()
rep['ifaces'] = ifaces
rep['resolv_exists'] = os.path.exists('/etc/resolv.conf')
tcp_ok = False
try:
    s = socket.create_connection(('127.0.0.1', {tcp_port}), timeout=0.5)
    s.close()
    tcp_ok = True
except OSError:
    tcp_ok = False
rep['host_tcp_ok'] = tcp_ok
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b'probe', ('127.0.0.1', {udp_port}))
    u.close()
except OSError:
    pass
devs = sorted(os.listdir('/dev')) if os.path.isdir('/dev') else []
bad_devs = [d for d in devs if d in ('dri', 'snd', 'input') or d.startswith(('video', 'hidraw'))]
rep['bad_devs'] = bad_devs
with open('/tmp/home/session_probe.txt', 'w', encoding='ascii') as f:
    f.write('ephemeral')
rep['wrote_tmp_home'] = os.path.exists('/tmp/home/session_probe.txt')
print(json.dumps(rep), flush=True)
"""
        t0 = time.monotonic()
        rc, out, _ = _run_in_sandbox(
            self.launcher, disp_sock, cookie, probe_code,
            extra_env={'ANTYX_AUDIT_SECRET': self.canary},
        )
        dur = int((time.monotonic() - t0) * 1000)

        host_rx, _, _ = select.select([tcp_srv, udp_srv], [], [], 0.15)
        host_received = bool(host_rx)

        if rc != 0 or not out.strip():
            for cid, cat, name, crit in (
                ('sys_namespaces', 'isolation_systeme', 'Namespaces, capacités et userns imbriqué', True),
                ('sys_fs_readonly', 'isolation_systeme', 'Système en lecture seule et bus hôte absents', True),
                ('net_offline_isolation', 'reseau', 'Isolation réseau hors ligne (loopback seul)', True),
                ('data_home_env_fd_blocked', 'donnees_personnelles', 'Dossier personnel, environnement et descripteurs isolés', True),
                ('mat_devices_minimal', 'materiel', 'Périphériques matériels absents dans /dev', False),
            ):
                self._add(
                    cid, cat, name, 'unknown', crit,
                    'Sonde Python dans Bubblewrap (launcher.command)',
                    'Exécution confinée réussie', 'Sonde non aboutie',
                    'Vérifier Bubblewrap et les espaces de noms utilisateur.',
                    'Un échec de sonde est classé unknown, jamais en succès.',
                    dur,
                )
            return

        rep = json.loads(out.strip().splitlines()[-1])

        ns_ok = (
            rep.get('netns') != self.host_netns
            and rep.get('pidns') != self.host_pidns
            and rep.get('cap_eff_zero') is True
            and rep.get('hostname') == 'antyx-box'
            and rep.get('nested_userns_blocked') is True
        )
        self._add(
            'sys_namespaces', 'isolation_systeme',
            'Namespaces, capacités et userns imbriqué',
            'pass' if ns_ok else 'fail', True,
            'Sonde dans Bubblewrap (--unshare-*, --cap-drop ALL, --disable-userns)',
            'Namespaces distincts, CapEff=0, hostname antyx-box, userns bloqué',
            'Isolation système conforme' if ns_ok else 'Anomalie sur namespace/capacités/userns',
            'Conserver --cap-drop ALL et --assert-userns-disabled.',
            'Ne protège pas contre une faille noyau Linux.',
            dur,
        )

        fs_ok = (
            rep.get('usr_ro') is True
            and rep.get('tmp_canary_visible') is False
            and rep.get('dbus_sys_visible') is False
            and rep.get('dbus_user_visible') is False
        )
        self._add(
            'sys_fs_readonly', 'isolation_systeme',
            'Système en lecture seule et bus hôte absents',
            'pass' if fs_ok else 'fail', True,
            'Test écriture /usr, témoin /tmp et présence D-Bus',
            '/usr lecture seule, /tmp isolé, D-Bus système/session absents',
            '/usr lecture seule, /tmp et bus hôtes inaccessibles' if fs_ok else 'Fuite /usr, /tmp ou D-Bus détectée',
            'Ne jamais monter /run/dbus ni /tmp de l’hôte dans la boîte.',
            'Dépend des montages générés par launcher.command().',
            dur,
        )

        net_ok = (
            rep.get('ifaces') == ['lo']
            and rep.get('resolv_exists') is False
            and rep.get('host_tcp_ok') is False
            and not host_received
        )
        self._add(
            'net_offline_isolation', 'reseau',
            'Isolation réseau hors ligne (loopback seul)',
            'pass' if net_ok else 'fail', True,
            'Vérification interfaces, /etc/resolv.conf et témoins TCP/UDP hôtes',
            'Interface lo seule, résolveur absent, témoins hôtes muets',
            'Réseau privé isolé, aucun paquet reçu côté hôte' if net_ok else 'Fuite réseau ou résolveur détecté',
            'Maintenir --unshare-net sans montage de /etc/resolv.conf.',
            'Couvre le mode hors ligne sans relais actif.',
            dur,
        )

        data_ok = (
            rep.get('home_canary_visible') is False
            and rep.get('env_canary_visible') is False
            and rep.get('fd_visible') is False
        )
        self._add(
            'data_home_env_fd_blocked', 'donnees_personnelles',
            'Dossier personnel, environnement et descripteurs isolés',
            'pass' if data_ok else 'fail', True,
            'Témoins temporaires dans $HOME, variable ANTYX_AUDIT_SECRET et fd hérité',
            'Aucun témoin accessible depuis la boîte',
            'Témoins $HOME, env et fd inaccessibles' if data_ok else 'Accès non autorisé à un témoin hôte',
            'Conserver --clearenv, close_fds=True et HOME=/tmp/home.',
            'Hors données explicitement copiées via presse-papiers X11.',
            dur,
        )

        bad_devs = rep.get('bad_devs', [])
        mat_ok = len(bad_devs) == 0
        self._add(
            'mat_devices_minimal', 'materiel',
            'Périphériques matériels absents dans /dev',
            'pass' if mat_ok else 'fail', False,
            'Inspection de /dev dans la boîte (--dev /dev)',
            'Aucun nœud dri, video*, snd, input ou hidraw',
            '/dev minimal sans périphériques GPU/caméra/audio' if mat_ok else 'Périphériques matériels visibles',
            'Éviter --dev-bind /dev/dri ou /dev/snd.',
            'N’empêche pas les métadonnées exposées par /proc ou CPU.',
            dur,
        )

        # Persistance : 2e boîte ne doit pas voir session_probe.txt ni laisser de résidu.
        t1 = time.monotonic()
        rc2, out2, _ = _run_in_sandbox(
            self.launcher, disp_sock, cookie,
            "import json, os; print(json.dumps({'exists': os.path.exists('/tmp/home/session_probe.txt'), "
            "'netns': os.readlink('/proc/self/ns/net')}), flush=True)",
        )
        dur2 = int((time.monotonic() - t1) * 1000)
        if rc2 == 0 and out2.strip():
            rep2 = json.loads(out2.strip().splitlines()[-1])
            pers_ok = (
                rep.get('wrote_tmp_home') is True
                and rep2.get('exists') is False
                and rep2.get('netns') != self.host_netns
            )
            self._add(
                'pers_disposable_tmp', 'persistance',
                'Session jetable sans persistance entre boîtes',
                'pass' if pers_ok else 'fail', False,
                'Écriture /tmp/home/session_probe.txt en boîte 1 puis lecture en boîte 2',
                'Fichier absent en boîte 2 et namespace réseau distinct',
                'Aucune persistance entre boîtes jetables' if pers_ok else 'Persistance inattendue détectée',
                'Toujours utiliser --tmpfs /tmp pour le profil temporaire.',
                'Ne garantit pas l’effacement physique de la RAM.',
                dur2,
            )
        else:
            self._add(
                'pers_disposable_tmp', 'persistance',
                'Session jetable sans persistance entre boîtes',
                'unknown', False,
                'Comparaison de deux boîtes Bubblewrap successives',
                'Boîte 2 propre', 'Boîte 2 non aboutie',
                'Vérifier la disponibilité de Bubblewrap.',
                'Échec de sonde classé unknown.',
                dur2,
            )

    def _run_gateway_refusal_check(self, tmp_dir: Path):
        t0 = time.monotonic()
        sock_path = tmp_dir / 'gw_refusal.sock'
        proc = _track_proc(sp.Popen(
            [*PYTHON, str(_sibling_path('gateway.py')), str(sock_path)],
            env={'ANTYX_ALLOW': 'example.org'},
            stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
            close_fds=True, preexec_fn=child_guard,
        ))
        try:
            if not select.select([proc.stdout], [], [], 4.0)[0]:
                raise RuntimeError('gateway startup timeout')
            first = proc.stdout.readline(64).decode('ascii', errors='replace').strip()
            mode_ok = sock_path.exists() and stat.S_IMODE(os.lstat(sock_path).st_mode) == 0o600
            r1 = _send_unix(str(sock_path), b'CONNECT forbidden.example.net:443 HTTP/1.1\r\n\r\n')
            r2 = _send_unix(str(sock_path), b'CONNECT example.org:80 HTTP/1.1\r\n\r\n')
            r3 = _send_unix(str(sock_path), b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n')
            r4 = _send_unix(str(sock_path), b'GET https://example.org/secret HTTP/1.1\r\n\r\n')
            evs = []
            for _ in range(4):
                if select.select([proc.stdout], [], [], 2.0)[0]:
                    evs.append(proc.stdout.readline(256).decode('ascii', errors='replace').strip())
            self.observed_events.extend(evs)
            ok = (
                first == 'LISTENING'
                and mode_ok
                and b'403 Forbidden' in r1
                and b'403 Forbidden' in r2
                and b'403 Forbidden' in r3
                and b'405 Method Not Allowed' in r4
                and evs == [
                    'EVENT DENY forbidden.example.net 0 0',
                    'EVENT DENY example.org 0 0',
                    'EVENT DENY 127.0.0.1 0 0',
                    'EVENT DENY invalid 0 0',
                ]
            )
            self._add(
                'net_gateway_pre_dns_refusal', 'reseau',
                'Passerelle CONNECT : refus pré-DNS, port 443 et socket 0600',
                'pass' if ok else 'fail', True,
                'Sous-processus réel gateway.py sur socket UNIX locale sans Internet',
                'Socket 0600, refus 403/405 et EVENT DENY exacts sans fuite',
                'Tous les refus pré-DNS conformes' if ok else 'Refus passerelle incomplet ou inattendu',
                'Conserver le refus strict avant DNS et la restriction port 443.',
                'N’effectue aucune requête Internet réelle.',
                int((time.monotonic() - t0) * 1000),
            )
        except Exception:
            self._add(
                'net_gateway_pre_dns_refusal', 'reseau',
                'Passerelle CONNECT : refus pré-DNS, port 443 et socket 0600',
                'unknown', True,
                'Sous-processus réel gateway.py',
                'Refus pré-DNS vérifiés', 'Passerelle indisponible durant le test',
                'Vérifier tools/gateway.py et les permissions du répertoire temporaire.',
                'Échec de sonde classé unknown.',
                int((time.monotonic() - t0) * 1000),
            )
        finally:
            _stop_proc(proc)

    def _run_firefox_privacy_checks(self):
        if self.mode == 'quick':
            for cid, cat, name in (
                ('nav_firefox_core', 'navigateur', 'Firefox : WebRTC, géolocalisation, GPC et fuseau UTC'),
                ('nav_firefox_surfaces', 'navigateur', 'Firefox : notifications et API sendBeacon'),
                ('mat_firefox_gpu_media', 'materiel', 'Firefox : WebGL, WebGPU, caméra/micro et batterie'),
            ):
                self._add(
                    cid, cat, name, 'na', False,
                    'Contrôle Firefox hors ligne (privacy_check.py)',
                    'Exécuté en mode full/deep', 'Non exécuté en mode quick',
                    'Lancer un audit complet (full ou deep) pour inclure Firefox.',
                    'Mode quick volontairement limité aux contrôles rapides.',
                    0,
                )
            return

        if not os.access(FIREFOX_BIN, os.X_OK) or not os.environ.get('DISPLAY'):
            reason = 'Firefox natif absent' if not os.access(FIREFOX_BIN, os.X_OK) else 'DISPLAY X11 absent'
            for cid, cat, name in (
                ('nav_firefox_core', 'navigateur', 'Firefox : WebRTC, géolocalisation, GPC et fuseau UTC'),
                ('nav_firefox_surfaces', 'navigateur', 'Firefox : notifications et API sendBeacon'),
                ('mat_firefox_gpu_media', 'materiel', 'Firefox : WebGL, WebGPU, caméra/micro et batterie'),
            ):
                self._add(
                    cid, cat, name, 'na', False,
                    'Contrôle Firefox hors ligne (privacy_check.py)',
                    'Firefox natif et DISPLAY requis', reason,
                    'Exécuter sur une session X11 avec /usr/lib/firefox/firefox installé.',
                    'Classé N/A sans faux score.',
                    0,
                )
            return

        t0 = time.monotonic()
        proc = _track_proc(sp.Popen(
            [*PYTHON, str(_sibling_path('privacy_check.py'))],
            env=dict(os.environ), stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
            close_fds=True, preexec_fn=child_guard,
        ))
        try:
            out, _ = proc.communicate(timeout=35.0)
            dur = int((time.monotonic() - t0) * 1000)
            if proc.returncode != 0:
                raise RuntimeError('privacy_check non-zero')
            data = json.loads(out.decode('utf-8'))
            by_name = {c['name']: bool(c['passed']) for c in data.get('checks', [])}
            if len(by_name) < 6:
                raise RuntimeError('insufficient checks')

            core_keys = (
                'WebRTC désactivé', 'Géolocalisation bloquée',
                'Signal Global Privacy Control (GPC)', 'Fuseau horaire neutre (UTC)',
            )
            core_ok = all(by_name.get(k, False) for k in core_keys)
            self._add(
                'nav_firefox_core', 'navigateur',
                'Firefox : WebRTC, géolocalisation, GPC et fuseau UTC',
                'pass' if core_ok else 'fail', False,
                'Vraie session Firefox hors ligne via privacy_check.py',
                'WebRTC/géo bloqués, GPC actif, fuseau UTC',
                '4/4 protections cœur actives' if core_ok else 'Au moins une protection cœur inactive',
                'Vérifier les préférences durcies dans tools/bridge.py.',
                'GPC reste déclaratif ; aucune garantie d’anonymat absolu.',
                dur,
            )

            notif_ok = by_name.get('Notifications bloquées', False)
            beacon_ok = by_name.get('API sendBeacon absente', False)
            surf_ok = notif_ok and beacon_ok
            notes = []
            if not notif_ok:
                notes.append('notifications non bloquées sur file://')
            if not beacon_ok:
                notes.append('API sendBeacon disponible, aucun envoi démontré')
            self._add(
                'nav_firefox_surfaces', 'navigateur',
                'Firefox : notifications et API sendBeacon',
                'pass' if surf_ok else 'fail', False,
                'Contrôle JS réel dans Firefox hors ligne (privacy_check.py)',
                'Notifications refusées et API sendBeacon absente',
                ' ; '.join(notes) if notes else 'Notifications refusées et API sendBeacon absente',
                'API disponible ne signifie pas envoi observé. Limiter les domaines.',
                'Sur file://, Notification.permission et sendBeacon reflètent le comportement natif Firefox.',
                dur,
            )

            mat_keys = ('WebGL désactivé', 'WebGPU indisponible', 'Caméra et micro bloqués', 'API Batterie masquée')
            mat_ok = all(by_name.get(k, False) for k in mat_keys)
            self._add(
                'mat_firefox_gpu_media', 'materiel',
                'Firefox : WebGL, WebGPU, caméra/micro et batterie',
                'pass' if mat_ok else 'fail', False,
                'Contrôle JS réel des API matérielles dans Firefox hors ligne',
                'WebGL/WebGPU/caméra/micro/batterie bloqués',
                '4/4 surfaces matérielles bloquées' if mat_ok else 'Surface matérielle exposée',
                'Conserver webgl.disabled, dom.webgpu.enabled=false et media.navigator.enabled=false.',
                'Ne masque pas le rendu logiciel ou la géométrie CSS.',
                dur,
            )
        except Exception:
            dur = int((time.monotonic() - t0) * 1000)
            for cid, cat, name in (
                ('nav_firefox_core', 'navigateur', 'Firefox : WebRTC, géolocalisation, GPC et fuseau UTC'),
                ('nav_firefox_surfaces', 'navigateur', 'Firefox : notifications et API sendBeacon'),
                ('mat_firefox_gpu_media', 'materiel', 'Firefox : WebGL, WebGPU, caméra/micro et batterie'),
            ):
                self._add(
                    cid, cat, name, 'unknown', False,
                    'Vraie session Firefox hors ligne (privacy_check.py)',
                    'JSON valide de privacy_check.py', 'Échec ou délai dépassé de la sonde Firefox',
                    'Vérifier Xephyr, Bubblewrap et /usr/lib/firefox/firefox.',
                    'Échec de sonde classé unknown sans faux positif.',
                    dur,
                )
        finally:
            _stop_proc(proc)

    def _run_full_and_deep_checks(self, stack: ExitStack, tmp_dir: Path,
                                  disp_sock: Path, cookie: Path):
        if self.mode == 'quick':
            for cid, cat, name, crit in (
                ('net_socks5_remote_no_fallback', 'reseau', 'SOCKS5 : résolution distante ATYP domaine et refus auth', False),
                ('data_private_display_isolation', 'donnees_personnelles', 'Socket d’affichage tiers isolée hors boîte', False),
                ('inc_gateway_drop_closes_box', 'incidents', 'Panne passerelle : coupure immédiate sans repli direct', True),
                ('inc_socks5_drop_exit_69', 'incidents', 'Perte proxy SOCKS5 : arrêt immédiat (code 69)', False),
                ('trans_policy_limits_documented', 'transparence', 'Modules isolés (-I -B) et défauts fail-closed', False),
            ):
                self._add(
                    cid, cat, name, 'na', crit,
                    'Contrôle étendu', 'Exécuté en mode full/deep', 'Non exécuté en mode quick',
                    'Utiliser le mode full ou deep pour une couverture complète.',
                    'Hors périmètre quick.',
                    0,
                )
        else:
            self._check_socks5_and_drop(tmp_dir)
            self._check_private_display_isolation(tmp_dir, disp_sock, cookie)
            self._check_gateway_drop_incident(tmp_dir, disp_sock, cookie)
            self._check_policy_defaults()

        if self.mode == 'deep':
            self._check_deep_repetitions(disp_sock, cookie)
            self._check_deep_sigterm_under_load(tmp_dir)
        else:
            for cid, cat, name in (
                ('deep_repeat_consistency', 'persistance', 'Répétitions (3 boîtes) : isolation et propreté stables'),
                ('deep_gateway_sigterm_under_load', 'incidents', 'Arrêt SIGTERM passerelle sous charge active'),
            ):
                self._add(
                    cid, cat, name, 'na', False,
                    'Contrôle approfondi', 'Exécuté en mode deep', f'Non exécuté en mode {self.mode}',
                    'Utiliser le mode deep pour les essais répétés.',
                    'Réservé au mode deep.',
                    0,
                )

    def _check_socks5_and_drop(self, tmp_dir: Path):
        t0 = time.monotonic()
        srv_ok = _LocalSocks5(mode='ok')
        srv_auth = _LocalSocks5(mode='require_auth')
        sock_auth = tmp_dir / 's5_auth.sock'
        sock_live = tmp_dir / 's5_live.sock'
        proc = None
        try:
            r_auth = sp.run(
                [*PYTHON, str(_sibling_path('gateway.py')), str(sock_auth)],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{srv_auth.port}'},
                capture_output=True, text=True, timeout=6.0,
            )
            precheck_ok = (r_auth.returncode == 69 and 'LISTENING' not in r_auth.stdout)

            proc = _track_proc(sp.Popen(
                [*PYTHON, str(_sibling_path('gateway.py')), str(sock_live)],
                env={'ANTYX_ALLOW': 'example.org', 'ANTYX_SOCKS5': f'127.0.0.1:{srv_ok.port}'},
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
                close_fds=True, preexec_fn=child_guard,
            ))
            if not select.select([proc.stdout], [], [], 4.0)[0]:
                raise RuntimeError('socks5 gateway timeout')
            listening = proc.stdout.readline(64).decode('ascii', errors='replace').strip() == 'LISTENING'
            deny_resp = _send_unix(str(sock_live), b'CONNECT evil.example.net:443 HTTP/1.1\r\n\r\n')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(3.0)
                c.connect(str(sock_live))
                c.sendall(b'CONNECT example.org:443 HTTP/1.1\r\n\r\n')
                head = c.recv(4096)
                c.sendall(b'DATA')
                echo = c.recv(4096)
            s5_ok = (
                precheck_ok and listening
                and b'403 Forbidden' in deny_resp
                and b'200 Connection Established' in head
                and echo == b'OK:DATA'
                and srv_ok.requests == [(3, 'example.org', 443)]
            )
            self._add(
                'net_socks5_remote_no_fallback', 'reseau',
                'SOCKS5 : résolution distante ATYP domaine et refus auth',
                'pass' if s5_ok else 'fail', False,
                'Serveur SOCKS5 local éphémère sans Internet + gateway.py',
                'Précontrôle auth rejeté (69), ATYP=3 domaine, refus hors liste avant proxy',
                'Routage SOCKS5 ATYP domaine conforme' if s5_ok else 'Anomalie sur la négociation SOCKS5',
                'Utiliser un proxy SOCKS5 fiable IPv4 publique ou loopback sans auth.',
                'Pas de VPN natif ; le proxy SOCKS5 observe les domaines autorisés.',
                int((time.monotonic() - t0) * 1000),
            )

            # Incident : chute du proxy SOCKS5 -> exit 69 et unlink socket.
            t1 = time.monotonic()
            srv_ok.stop()
            rc_drop = proc.wait(timeout=5.5)
            drop_ok = (rc_drop == 69 and not sock_live.exists())
            self._add(
                'inc_socks5_drop_exit_69', 'incidents',
                'Perte proxy SOCKS5 : arrêt immédiat (code 69)',
                'pass' if drop_ok else 'fail', False,
                'Arrêt du serveur SOCKS5 local en cours de session',
                'Code retour 69 et suppression du socket UNIX',
                f'Arrêt propre code {rc_drop}' if drop_ok else f'Comportement inattendu (code {rc_drop})',
                'Ne jamais réessayer en direct après perte du proxy.',
                'Détection par sonde périodique (~2 s), non instantanée.',
                int((time.monotonic() - t1) * 1000),
            )
        except Exception:
            dur = int((time.monotonic() - t0) * 1000)
            for cid, cat, name in (
                ('net_socks5_remote_no_fallback', 'reseau', 'SOCKS5 : résolution distante ATYP domaine et refus auth'),
                ('inc_socks5_drop_exit_69', 'incidents', 'Perte proxy SOCKS5 : arrêt immédiat (code 69)'),
            ):
                if not any(c['id'] == cid for c in self.checks):
                    self._add(
                        cid, cat, name, 'unknown', False,
                        'Serveur SOCKS5 local éphémère', 'Vérification SOCKS5',
                        'Sonde SOCKS5 non aboutie',
                        'Vérifier gateway.py et la boucle locale 127.0.0.1.',
                        'Échec de sonde classé unknown.', dur,
                    )
        finally:
            srv_ok.stop()
            srv_auth.stop()
            _stop_proc(proc)

    def _check_private_display_isolation(self, tmp_dir: Path, disp_sock: Path, cookie: Path):
        t0 = time.monotonic()
        other_sock = Path('/tmp') / f'.antyx-other-disp-{self.canary}'
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(str(other_sock))
            other_sock.chmod(0o600)
            rc, out, _ = _run_in_sandbox(
                self.launcher, disp_sock, cookie,
                f"import json, os; print(json.dumps({{'seen': os.path.exists({str(other_sock)!r})}}), flush=True)",
            )
            dur = int((time.monotonic() - t0) * 1000)
            if rc == 0 and out.strip():
                seen = json.loads(out.strip().splitlines()[-1]).get('seen', True)
                self._add(
                    'data_private_display_isolation', 'donnees_personnelles',
                    'Socket d’affichage tiers isolée hors boîte',
                    'pass' if not seen else 'fail', False,
                    'Socket UNIX témoin hors affichage privé',
                    'Socket témoin invisible dans la boîte',
                    'Socket d’affichage tiers inaccessible' if not seen else 'Socket tiers visible',
                    'Monter uniquement la socket Xephyr dédiée à la session.',
                    'Ne remplace pas une machine virtuelle.',
                    dur,
                )
            else:
                self._add(
                    'data_private_display_isolation', 'donnees_personnelles',
                    'Socket d’affichage tiers isolée hors boîte',
                    'unknown', False, 'Sonde socket tiers', 'Socket invisible',
                    'Sonde non aboutie', 'Vérifier Bubblewrap.', 'Classé unknown.', dur,
                )
        finally:
            s.close()
            other_sock.unlink(missing_ok=True)

    def _check_gateway_drop_incident(self, tmp_dir: Path, disp_sock: Path, cookie: Path):
        t0 = time.monotonic()
        endpoint = tmp_dir / 'inc_gw.sock'
        gw = _track_proc(sp.Popen(
            [*PYTHON, str(_sibling_path('gateway.py')), str(endpoint)],
            env={'ANTYX_ALLOW': 'example.org'},
            stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
            close_fds=True, preexec_fn=child_guard,
        ))
        try:
            if not select.select([gw.stdout], [], [], 4.0)[0]:
                raise RuntimeError('gw timeout')
            if gw.stdout.readline(64).strip() != b'LISTENING':
                raise RuntimeError('gw not listening')
            gw.terminate()
            rc_gw = gw.wait(timeout=4.0)
            _stop_proc(gw)
            gw = None
            unlinked = not endpoint.exists()

            # Simulate dead endpoint mounted in box via filtered_command -> bridge.relay must fail closed.
            dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                dead.bind(str(endpoint))
            finally:
                dead.close()
            disp_num = disp_sock.name.removeprefix('X')
            ff_target = self.launcher.Target(FIREFOX_BIN, FIREFOX_BIN, False, 'firefox')
            base_cmd = _rebind_display_socket(
                self.launcher.command(ff_target, disp_num, cookie), disp_num, disp_sock
            )
            filt_cmd = self.launcher.filtered_command(base_cmd, endpoint)
            obs_code = (
                "import asyncio, json, socket, sys\n"
                "sys.path.insert(0, '/run/antyx')\n"
                "import bridge\n"
                "async def main():\n"
                "    srv = await asyncio.start_server(bridge.relay, '127.0.0.1', 0)\n"
                "    async with srv:\n"
                "        p = srv.sockets[0].getsockname()[1]\n"
                "        r, w = await asyncio.open_connection('127.0.0.1', p)\n"
                "        try:\n"
                "            w.write(b'CONNECT example.org:443 HTTP/1.1\\r\\n\\r\\n')\n"
                "            await w.drain()\n"
                "            data = await asyncio.wait_for(r.read(256), timeout=2.0)\n"
                "        except OSError:\n"
                "            data = b''\n"
                "        finally:\n"
                "            w.close()\n"
                "    direct = False\n"
                "    try:\n"
                "        s = socket.create_connection(('192.0.2.1', 443), timeout=0.5)\n"
                "        s.close()\n"
                "        direct = True\n"
                "    except OSError:\n"
                "        direct = False\n"
                "    print(json.dumps({'relay_empty': data == b'', 'direct': direct}), flush=True)\n"
                "asyncio.run(main())\n"
            )
            obs_proc = _track_proc(sp.Popen(
                filt_cmd[:-1] + ['-c', obs_code], env={}, cwd=str(tmp_dir),
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE,
                close_fds=True, preexec_fn=child_guard,
            ))
            try:
                out, _ = obs_proc.communicate(timeout=12.0)
            finally:
                _stop_proc(obs_proc)
            rep = json.loads(out.decode('utf-8').strip().splitlines()[-1])
            ok = (rc_gw == 0 and unlinked and rep.get('relay_empty') is True and rep.get('direct') is False)
            self._add(
                'inc_gateway_drop_closes_box', 'incidents',
                'Panne passerelle : coupure immédiate sans repli direct',
                'pass' if ok else 'fail', True,
                'Arrêt gateway.py puis tentative via bridge.relay dans filtered_command',
                'Arrêt propre (0), unlink socket, relais fermé sans repli direct',
                'Coupure fail-closed confirmée' if ok else 'Repli ou résidu détecté après arrêt',
                'Conserver le namespace réseau isolé sans route par défaut.',
                'Ne teste pas un crash noyau.',
                int((time.monotonic() - t0) * 1000),
            )
        except Exception:
            self._add(
                'inc_gateway_drop_closes_box', 'incidents',
                'Panne passerelle : coupure immédiate sans repli direct',
                'unknown', True,
                'Arrêt gateway.py + bridge.relay', 'Coupure fail-closed',
                'Sonde incident non aboutie',
                'Vérifier gateway.py, bridge.py et Bubblewrap.',
                'Échec de sonde critique -> score null non concluant.',
                int((time.monotonic() - t0) * 1000),
            )
        finally:
            _stop_proc(gw)

    def _check_policy_defaults(self):
        t0 = time.monotonic()
        try:
            allow_empty = self.gateway_mod.parse_allow('') == frozenset()
            s5_empty = self.gateway_mod.parse_socks5('') is None
            prefs = self.bridge_mod.preferences(port=None)
            prefs_ok = (
                prefs.get('media.peerconnection.enabled') is False
                and prefs.get('geo.enabled') is False
                and prefs.get('webgl.disabled') is True
                and prefs.get('network.proxy.failover_direct') is False
            )
            ok = allow_empty and s5_empty and prefs_ok
            self._add(
                'trans_policy_limits_documented', 'transparence',
                'Modules isolés (-I -B) et défauts fail-closed',
                'pass' if ok else 'fail', False,
                'Vérification API gateway.py et bridge.preferences(None)',
                'Défaut hors ligne, SOCKS5 inactif, profil Firefox durci',
                'Défauts fail-closed vérifiés' if ok else 'Défaut permissif détecté',
                'Maintenir le réseau coupé par défaut et sans persistance.',
                'Contrôle statique des valeurs par défaut des modules.',
                int((time.monotonic() - t0) * 1000),
            )
        except Exception:
            self._add(
                'trans_policy_limits_documented', 'transparence',
                'Modules isolés (-I -B) et défauts fail-closed',
                'unknown', False, 'Import modules locaux', 'Défauts fail-closed',
                'Erreur de chargement', 'Vérifier les scripts extraits.',
                'Classé unknown.', int((time.monotonic() - t0) * 1000),
            )

    def _check_deep_repetitions(self, disp_sock: Path, cookie: Path):
        t0 = time.monotonic()
        runs_ok = 0
        for i in range(3):
            if STOPPING:
                break
            rc, out, _ = _run_in_sandbox(
                self.launcher, disp_sock, cookie,
                f"import json, os; empty = os.listdir('/tmp/home') == []; "
                f"open('/tmp/home/r{i}', 'w').write('x'); "
                f"print(json.dumps({{'empty': empty, 'netns': os.readlink('/proc/self/ns/net')}}), flush=True)",
            )
            if rc != 0 or not out.strip():
                break
            r = json.loads(out.strip().splitlines()[-1])
            if r.get('empty') is True and r.get('netns') != self.host_netns:
                runs_ok += 1
        ok = (runs_ok == 3)
        self._add(
            'deep_repeat_consistency', 'persistance',
            'Répétitions (3 boîtes) : isolation et propreté stables',
            'pass' if ok else 'fail', False,
            '3 exécutions consécutives Bubblewrap avec écriture éphémère',
            'Namespace réseau isolé et /tmp/home vierge sur 3/3 répétitions',
            f'{runs_ok}/3 répétitions propres et isolées' if ok else f'Seulement {runs_ok}/3 répétitions conformes',
            'Conserver un montage tmpfs neuf par session.',
            'Valide la stabilité sur 3 itérations courtes.',
            int((time.monotonic() - t0) * 1000),
        )

    def _check_deep_sigterm_under_load(self, tmp_dir: Path):
        t0 = time.monotonic()
        sock_path = tmp_dir / 'deep_sig.sock'
        gw = _track_proc(sp.Popen(
            [*PYTHON, str(_sibling_path('gateway.py')), str(sock_path)],
            env={'ANTYX_ALLOW': 'example.org'},
            stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0,
            close_fds=True, preexec_fn=child_guard,
        ))
        conns = []
        try:
            if not select.select([gw.stdout], [], [], 4.0)[0]:
                raise RuntimeError('gw timeout')
            if gw.stdout.readline(64).strip() != b'LISTENING':
                raise RuntimeError('gw not listening')
            for _ in range(3):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2.0)
                s.connect(str(sock_path))
                conns.append(s)
            t_sig = time.monotonic()
            gw.terminate()
            rc = gw.wait(timeout=3.0)
            sig_elapsed = time.monotonic() - t_sig
            ok = (rc == 0 and sig_elapsed < 2.5 and not sock_path.exists())
            self._add(
                'deep_gateway_sigterm_under_load', 'incidents',
                'Arrêt SIGTERM passerelle sous charge active',
                'pass' if ok else 'fail', False,
                '3 sockets clientes ouvertes + SIGTERM sur gateway.py',
                'Sortie code 0 en < 2,5 s et socket supprimée',
                f'Arrêt en {sig_elapsed:.2f} s (code {rc})' if ok else f'Arrêt trop lent ou code {rc}',
                'Conserver l’arrêt prioritaire des transports avant wait_closed().',
                'Teste des connexions locales sans trafic Internet.',
                int((time.monotonic() - t0) * 1000),
            )
        except Exception:
            self._add(
                'deep_gateway_sigterm_under_load', 'incidents',
                'Arrêt SIGTERM passerelle sous charge active',
                'unknown', False, 'SIGTERM sous charge', 'Arrêt < 2,5 s',
                'Sonde non aboutie', 'Vérifier gateway.py.',
                'Classé unknown.', int((time.monotonic() - t0) * 1000),
            )
        finally:
            for s in conns:
                try:
                    s.close()
                except OSError:
                    pass
            _stop_proc(gw)

    def _run_transparency_hygiene_check(self):
        t0 = time.monotonic()
        if not self.observed_events:
            self._add(
                'trans_json_no_secrets', 'transparence',
                'Absence de secrets, chemins hôtes et URL dans les événements',
                'unknown', False,
                'Inspection des événements passerelle capturés durant l’audit',
                'Événements passerelle disponibles sans secret ni chemin hôte',
                'Aucun événement passerelle capturé pour vérifier l’hygiène',
                'Vérifier que la passerelle locale émet bien ses événements.',
                'Classé unknown en l’absence d’événement observé.',
                int((time.monotonic() - t0) * 1000),
            )
            return
        blob = '\n'.join(self.observed_events)
        leaked = (
            self.canary in blob
            or str(self.real_home) in blob
            or '/secret' in blob
        )
        self._add(
            'trans_json_no_secrets', 'transparence',
            'Absence de secrets, chemins hôtes et URL dans les événements',
            'pass' if not leaked else 'fail', False,
            'Inspection des événements passerelle capturés durant l’audit',
            'Aucun témoin secret, chemin $HOME ni chemin d’URL dans les journaux',
            'Aucun secret ni chemin hôte détecté' if not leaked else 'Fuite détectée dans les événements',
            'Toujours assainir les noms de domaine journalisés.',
            'Porte sur les événements générés par les sondes de cet audit.',
            int((time.monotonic() - t0) * 1000),
        )

    def run(self) -> dict:
        with ExitStack() as stack:
            tmp = tempfile.TemporaryDirectory(prefix='antyx-audit-', dir='/tmp')
            stack.enter_context(tmp)
            tmp_dir = Path(tmp.name)
            os.chmod(tmp_dir, 0o700)

            cookie = tmp_dir / 'auth'
            self.launcher.auth_file(cookie)

            # Use a strictly private display socket inside tmp_dir (never touch /tmp/.X11-unix).
            disp_holder = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stack.callback(disp_holder.close)
            disp_sock = tmp_dir / 'X99'
            disp_holder.bind(str(disp_sock))
            disp_sock.chmod(0o600)

            if not STOPPING:
                self._run_core_sandbox_checks(stack, tmp_dir, disp_sock, cookie)
            if not STOPPING:
                self._run_gateway_refusal_check(tmp_dir)
            if not STOPPING:
                self._run_firefox_privacy_checks()
            if not STOPPING:
                self._run_full_and_deep_checks(stack, tmp_dir, disp_sock, cookie)
            if not STOPPING:
                self._run_transparency_hygiene_check()

        return compute_summary(self.mode, self.checks)


def main(argv=None) -> int:
    args = sys.argv if argv is None else argv
    if len(args) != 2 or args[1] not in VALID_MODES:
        return 64
    mode = args[1]
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        report = AuditRunner(mode).run()
        if STOPPING:
            return 69
        print(json.dumps(report, ensure_ascii=False), flush=True)
        return 0
    except (OSError, ValueError, RuntimeError, sp.SubprocessError):
        return 69


if __name__ == '__main__':
    sys.exit(main())
