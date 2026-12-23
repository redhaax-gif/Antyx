#!/usr/bin/env python3
"""Sonde interne d'isolation GUI Linux (Antyx) via /usr/bin/bwrap + Xvfb.

Contrat :
  /usr/bin/python3 -I -B tools/probe_gui.py TOKEN
    - TOKEN : 32 caracteres hexadecimaux minuscules

Execute uniquement dans une meme boite bwrap :
  - /usr/bin/Xvfb -nolisten tcp :97
  - /usr/bin/xclock -title Antyx-<TOKEN>
  - /usr/bin/xwininfo -display :97 -name Antyx-<TOKEN>

Sortie succes (stdout exclusivement, produite depuis la boite) :
  {"token":TOKEN,"map_state":"IsViewable","netns":"net:[...]","host_blocked":true,"clean":true}

Codes de sortie :
  0  : isolation attestee, fenetre xclock IsViewable, nettoyage enfants propre
  1  : fuite / temoin hote accessible / fenetre non prouvee / nettoyage incomplet
  64 : arguments invalides
  69 : bwrap, Xvfb, xclock, xwininfo ou isolation indisponible (sans repli)
"""

import json
import os
import re
import subprocess
import sys

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 64
EXIT_UNAVAILABLE = 69

BWRAP_PATH = "/usr/bin/bwrap"
PYTHON_PATH = "/usr/bin/python3"
XVFB_SOURCE = "/usr/bin/Xvfb"
XVFB_TARGET = "/usr/bin/Xvfb"
XCLOCK_PATH = "/usr/bin/xclock"
XWININFO_PATH = "/usr/bin/xwininfo"

SUBPROCESS_TIMEOUT_SEC = 20.0

REQUIRED_NAMESPACES = ("mnt", "pid", "net", "ipc", "uts", "user")
EXPECTED_KEYS = frozenset(("token", "map_state", "netns", "host_blocked", "clean"))
HEX_LOWER = frozenset("0123456789abcdef")
NETNS_RE = re.compile(r"net:\[[1-9][0-9]*\]")

# Code interne constant execute exclusivement dans la boite via:
#   /usr/bin/python3 -I -B -S -c INNER_GUI_CODE <token> <host_ns_json>
INNER_GUI_CODE = r"""
import errno
import json
import os
import re
import select
import socket
import subprocess
import sys
import time

REQUIRED_NS = ("mnt", "pid", "net", "ipc", "uts", "user")
NETNS_RE = re.compile(r"net:\[[1-9][0-9]*\]")
MAP_STATE_RE = re.compile(r"^\s*Map State:\s*(\S+)\s*$", re.MULTILINE)

token = sys.argv[1]
host_ns = json.loads(sys.argv[2])
expected_title = "Antyx-" + token

# 1. Preuve des namespaces distincts (dont netns)
inside = True
cur_netns = ""
for ns_name in REQUIRED_NS:
    host_val = host_ns.get(ns_name)
    try:
        cur_val = os.readlink("/proc/self/ns/" + ns_name)
    except OSError:
        inside = False
        break
    if ns_name == "net":
        cur_netns = cur_val
    if not host_val or not cur_val or cur_val == host_val:
        inside = False
        break

if not inside or NETNS_RE.fullmatch(cur_netns) is None:
    sys.stderr.write("Namespaces distincts non attestes dans la boite.\n")
    raise SystemExit(69)

# 2. Verification stricte AVANT demarrage Xvfb : absence temoins hote, X96, env, stdin, fd
host_blocked = True

xauth_canary = "/tmp/.antyx-" + token
sock_canary = "/tmp/.antyx-socket-" + token
fake_host_x96 = "/tmp/.X11-unix/X96"

for forbidden_path in (xauth_canary, sock_canary, fake_host_x96):
    if os.path.exists(forbidden_path):
        host_blocked = False
        break

if host_blocked:
    for unix_sock_path in (sock_canary, fake_host_x96):
        s_unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s_unix.settimeout(0.5)
            s_unix.connect(unix_sock_path)
            host_blocked = False
        except OSError:
            pass
        finally:
            s_unix.close()
        if not host_blocked:
            break

if host_blocked:
    for forbidden_env in ("ANTYX_CANARY", "DISPLAY", "XAUTHORITY"):
        if forbidden_env in os.environ:
            host_blocked = False
            break

if host_blocked:
    for k, v in os.environ.items():
        if token in k or token in v:
            host_blocked = False
            break

if host_blocked:
    try:
        rlist, _, _ = select.select([0], [], [], 0.1)
        if rlist:
            if os.read(0, 4096):
                host_blocked = False
    except OSError:
        pass

if host_blocked:
    try:
        os.fstat(9)
        host_blocked = False
    except OSError as exc:
        if exc.errno != errno.EBADF:
            host_blocked = False

if host_blocked:
    try:
        fd_entries = os.listdir("/proc/self/fd")
    except OSError:
        fd_entries = []
    for entry in fd_entries:
        if not entry.isdigit():
            continue
        fd_num = int(entry)
        if fd_num <= 2:
            continue
        try:
            os.fstat(fd_num)
            host_blocked = False
            break
        except OSError as exc:
            if exc.errno != errno.EBADF:
                host_blocked = False
                break

if not host_blocked:
    sys.stderr.write("Temoin hote, socket X96, env, stdin ou fd accessible avant demarrage.\n")
    raise SystemExit(1)

# 3. Demarrage Xvfb :97, xclock et verification xwininfo dans la meme boite
clean_env = {
    "PATH": "/usr/bin:/bin",
    "TMPDIR": "/tmp",
}
gui_env = {
    "PATH": "/usr/bin:/bin",
    "TMPDIR": "/tmp",
    "DISPLAY": ":97",
}

xvfb_proc = None
xclock_proc = None
map_state = ""
xvfb_unavailable = False
clean = True

try:
    try:
        xvfb_proc = subprocess.Popen(
            ["/usr/bin/Xvfb", "-nolisten", "tcp", ":97"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=clean_env,
            close_fds=True,
        )
    except OSError as exc:
        sys.stderr.write(f"Impossible de lancer Xvfb: {exc}\n")
        xvfb_unavailable = True

    if not xvfb_unavailable:
        xvfb_ready = False
        deadline = time.monotonic() + 5.0
        x97_sock = "/tmp/.X11-unix/X97"
        while time.monotonic() < deadline:
            if xvfb_proc.poll() is not None:
                xvfb_unavailable = True
                break
            if os.path.exists(x97_sock):
                probe_s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe_s.settimeout(0.2)
                    probe_s.connect(x97_sock)
                    xvfb_ready = True
                except OSError:
                    xvfb_ready = False
                finally:
                    probe_s.close()
                if xvfb_ready:
                    break
            time.sleep(0.05)

        if not xvfb_ready:
            xvfb_unavailable = True

    if not xvfb_unavailable:
        try:
            xclock_proc = subprocess.Popen(
                ["/usr/bin/xclock", "-title", expected_title],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=gui_env,
                close_fds=True,
            )
        except OSError as exc:
            sys.stderr.write(f"Impossible de lancer xclock: {exc}\n")
            xvfb_unavailable = True

    if not xvfb_unavailable and xclock_proc is not None:
        win_deadline = time.monotonic() + 5.0
        quoted_title = '"' + expected_title + '"'
        while time.monotonic() < win_deadline:
            if xvfb_proc.poll() is not None or xclock_proc.poll() is not None:
                break
            try:
                res = subprocess.run(
                    ["/usr/bin/xwininfo", "-display", ":97", "-name", expected_title],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=gui_env,
                    close_fds=True,
                    timeout=2.0,
                )
            except (OSError, subprocess.TimeoutExpired):
                time.sleep(0.1)
                continue

            if res.returncode == 0:
                out_txt = res.stdout.decode("utf-8", errors="replace")
                if quoted_title in out_txt:
                    match = MAP_STATE_RE.search(out_txt)
                    if match is not None:
                        map_state = match.group(1)
                        if map_state == "IsViewable":
                            break
            time.sleep(0.1)
finally:
    for child in (xclock_proc, xvfb_proc):
        if child is None:
            continue
        if child.poll() is None:
            try:
                child.terminate()
            except OSError:
                pass
            try:
                child.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                try:
                    child.kill()
                except OSError:
                    pass
                try:
                    child.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    clean = False
        if child.poll() is None:
            clean = False
        if child.stderr is not None:
            try:
                child.stderr.close()
            except OSError:
                pass

if xvfb_unavailable:
    sys.stderr.write("Xvfb ou xclock indisponible dans la boite.\n")
    raise SystemExit(69)

if map_state != "IsViewable" or not clean:
    sys.stderr.write(
        f"Verification GUI echouee (map_state={map_state!r}, clean={clean}).\n"
    )
    raise SystemExit(1)

payload = {
    "token": token,
    "map_state": map_state,
    "netns": cur_netns,
    "host_blocked": host_blocked,
    "clean": clean,
}
sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
sys.stdout.flush()
""".strip()


def _parse_token(argv: list[str]) -> str | None:
    if len(argv) != 2:
        return None
    token = argv[1]
    if len(token) != 32 or any(ch not in HEX_LOWER for ch in token):
        return None
    return token


def _read_host_namespaces() -> dict[str, str] | None:
    ns_map: dict[str, str] = {}
    for ns_name in REQUIRED_NAMESPACES:
        try:
            ns_map[ns_name] = os.readlink(f"/proc/self/ns/{ns_name}")
        except OSError:
            return None
    return ns_map


def _build_bwrap_command(
    token: str,
    host_ns: dict[str, str],
    xvfb_source: str,
) -> list[str]:
    cmd: list[str] = [
        BWRAP_PATH,
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
    ]

    if xvfb_source != XVFB_TARGET:
        cmd.extend(["--tmpfs", "/usr/bin"])
        py_real = os.path.realpath(PYTHON_PATH)
        if py_real != PYTHON_PATH and py_real.startswith("/usr/bin/"):
            cmd.extend(["--ro-bind", py_real, py_real])
            cmd.extend(["--symlink", os.readlink(PYTHON_PATH), PYTHON_PATH])
        else:
            cmd.extend(["--ro-bind", py_real, PYTHON_PATH])
        cmd.extend(["--ro-bind", XCLOCK_PATH, XCLOCK_PATH])
        cmd.extend(["--ro-bind", XWININFO_PATH, XWININFO_PATH])
        cmd.extend(["--ro-bind", xvfb_source, XVFB_TARGET])
        if os.path.isfile("/usr/bin/xkbcomp"):
            cmd.extend(["--ro-bind", "/usr/bin/xkbcomp", "/usr/bin/xkbcomp"])
        if os.path.islink("/usr/bin/sh"):
            sh_real = os.path.realpath("/usr/bin/sh")
            if sh_real.startswith("/usr/bin/") and os.path.isfile(sh_real):
                cmd.extend(["--ro-bind", sh_real, sh_real])
                cmd.extend(["--symlink", os.readlink("/usr/bin/sh"), "/usr/bin/sh"])
        elif os.path.isfile("/usr/bin/sh"):
            cmd.extend(["--ro-bind", "/usr/bin/sh", "/usr/bin/sh"])
        cmd.extend(["--remount-ro", "/usr/bin"])

    for mount_path in ("/bin", "/lib", "/lib64"):
        if os.path.islink(mount_path):
            cmd.extend(["--symlink", os.readlink(mount_path), mount_path])
        elif os.path.isdir(mount_path):
            cmd.extend(["--ro-bind", mount_path, mount_path])

    for ro_etc in ("/etc/ld.so.cache", "/etc/fonts"):
        if os.path.exists(ro_etc):
            cmd.extend(["--ro-bind-try", ro_etc, ro_etc])

    cmd.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--chdir",
            "/tmp",
            "--",
            PYTHON_PATH,
            "-I",
            "-B",
            "-S",
            "-c",
            INNER_GUI_CODE,
            token,
            json.dumps(host_ns, separators=(",", ":")),
        ]
    )
    return cmd


def main(argv: list[str]) -> int:
    token = _parse_token(argv)
    if token is None:
        sys.stderr.write("Usage: /usr/bin/python3 -I -B tools/probe_gui.py TOKEN\n")
        return EXIT_USAGE

    if sys.platform != "linux":
        sys.stderr.write("Isolation GUI Linux indisponible hors Linux.\n")
        return EXIT_UNAVAILABLE

    xvfb_source = XVFB_SOURCE
    for binary in (BWRAP_PATH, PYTHON_PATH, xvfb_source, XCLOCK_PATH, XWININFO_PATH):
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            sys.stderr.write(f"Binaire requis indisponible: {binary}\n")
            return EXIT_UNAVAILABLE

    host_ns = _read_host_namespaces()
    if host_ns is None:
        sys.stderr.write("Impossible de lire les namespaces hote dans /proc/self/ns.\n")
        return EXIT_UNAVAILABLE

    cmd = _build_bwrap_command(token, host_ns, xvfb_source)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            pass_fds=(),
            env={},
        )
    except OSError as exc:
        sys.stderr.write(f"Echec lancement bwrap: {exc}\n")
        return EXIT_UNAVAILABLE

    try:
        stdout_bytes, stderr_bytes = proc.communicate(timeout=SUBPROCESS_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        sys.stderr.write("Delai depasse lors de l'execution GUI dans bwrap.\n")
        return EXIT_UNAVAILABLE

    if proc.returncode != 0:
        err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
        sys.stderr.write(
            f"Sonde GUI echouee (code {proc.returncode})"
            + (f": {err_msg}\n" if err_msg else "\n")
        )
        return EXIT_FAIL if proc.returncode == EXIT_FAIL else EXIT_UNAVAILABLE

    try:
        stdout_text = stdout_bytes.decode("utf-8", errors="strict").strip()
        payload = json.loads(stdout_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Sortie JSON interne invalide: {exc}\n")
        return EXIT_UNAVAILABLE

    if not isinstance(payload, dict) or set(payload.keys()) != EXPECTED_KEYS:
        sys.stderr.write("Structure JSON interne inattendue.\n")
        return EXIT_UNAVAILABLE

    netns_val = payload.get("netns")
    if (
        payload.get("token") != token
        or not isinstance(netns_val, str)
        or NETNS_RE.fullmatch(netns_val) is None
        or netns_val == host_ns["net"]
    ):
        sys.stderr.write("Isolation reseau interne non attestee.\n")
        return EXIT_UNAVAILABLE

    if (
        payload.get("map_state") != "IsViewable"
        or type(payload.get("host_blocked")) is not bool
        or payload["host_blocked"] is not True
        or type(payload.get("clean")) is not bool
        or payload["clean"] is not True
    ):
        sys.stderr.write("Criteres GUI stricts non satisfaits.\n")
        return EXIT_FAIL

    sys.stdout.write(stdout_text + "\n")
    sys.stdout.flush()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
