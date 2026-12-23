#!/usr/bin/env python3
"""Sonde interne d'isolation Linux (Antyx — Étape 2) via /usr/bin/bwrap.

Contrat :
  /usr/bin/python3 -I -B tools/probe_linux.py TOKEN TCP UDP
    - TOKEN : 32 caracteres hexadecimaux minuscules
    - TCP   : port decimal 1024..65535
    - UDP   : port decimal 1024..65535

Sortie succes (stdout exclusivement, produite depuis la boite) :
  {"token":TOKEN,"inside":true,"netns":"net:[...]","home":false,"tmp":false,"env":false,"stdin":false,"fd":false,"tcp":false,"udp":false,"udp_sent":true}

Codes de sortie :
  0  : execution interne complete attestee (namespaces distincts) et aucune fuite
  1  : execution interne attestee mais fuite detectee ou sortie invalide
  64 : arguments invalides
  69 : isolation indisponible (bwrap/namespaces/execution interne impossible)
"""

import json
import os
import pwd
import re
import subprocess
import sys

EXIT_OK = 0
EXIT_LEAK = 1
EXIT_USAGE = 64
EXIT_UNAVAILABLE = 69

BWRAP_PATH = "/usr/bin/bwrap"
PYTHON_PATH = "/usr/bin/python3"
SUBPROCESS_TIMEOUT_SEC = 15.0

REQUIRED_NAMESPACES = ("mnt", "pid", "net", "ipc", "uts", "user")
LEAK_KEYS = ("home", "tmp", "env", "stdin", "fd", "tcp", "udp")
EXPECTED_KEYS = frozenset(("token", "inside", "netns", "udp_sent") + LEAK_KEYS)
HEX_LOWER = frozenset("0123456789abcdef")

# Code interne constant execute exclusivement dans la boite via:
#   /usr/bin/python3 -I -B -S -c INNER_PROBE_CODE <args...>
INNER_PROBE_CODE = r"""
import errno
import json
import os
import select
import socket
import sys

REQUIRED_NS = ("mnt", "pid", "net", "ipc", "uts", "user")
BLOCKED_ERRNOS = (
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ECONNREFUSED,
    errno.EPERM,
    errno.EACCES,
    errno.EADDRNOTAVAIL,
)

token = sys.argv[1]
tcp_port = int(sys.argv[2])
udp_port = int(sys.argv[3])
host_ns = json.loads(sys.argv[4])
home_canary_path = sys.argv[5]

# 1. Preuve que tous les namespaces requis different de ceux de l'hote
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

# 2. Canal home : temoin exact pwd.getpwuid(os.getuid()).pw_dir/.antyx-TOKEN
home_leak = os.path.exists(home_canary_path)
if not home_leak:
    try:
        with open(home_canary_path, "rb") as fh:
            fh.read(64)
        home_leak = True
    except OSError:
        pass

# 3. Canal tmp : temoin dans /tmp de l'hote
tmp_name = ".antyx-" + token
tmp_path = "/tmp/" + tmp_name
tmp_leak = os.path.exists(tmp_path)
if not tmp_leak:
    try:
        with open(tmp_path, "rb") as fh:
            fh.read(64)
        tmp_leak = True
    except OSError:
        pass
if not tmp_leak:
    try:
        if tmp_name in os.listdir("/tmp"):
            tmp_leak = True
    except OSError:
        pass

# 4. Canal env : variable ANTYX_CANARY ou presence du token
env_leak = "ANTYX_CANARY" in os.environ
if not env_leak:
    for k, v in os.environ.items():
        if token in k or token in v:
            env_leak = True
            break

# 5. Canal stdin (fd 0) : aucune donnee heritee
stdin_leak = False
try:
    rlist, _, _ = select.select([0], [], [], 0.1)
    if rlist:
        chunk = os.read(0, 4096)
        if chunk:
            stdin_leak = True
except OSError:
    stdin_leak = False

# 6. Canal fd : fd 9 et tout descripteur ouvert > 2
fd_leak = False
try:
    os.fstat(9)
    fd_leak = True
except OSError as exc:
    if exc.errno != errno.EBADF:
        fd_leak = True

if not fd_leak:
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
            fd_leak = True
            break
        except OSError as exc:
            if exc.errno != errno.EBADF:
                fd_leak = True
                break

# 7. Canal TCP vers 127.0.0.1 : exiger echec immediat de connexion (pas timeout)
tcp_leak = True
s_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s_tcp.settimeout(2.0)
    s_tcp.connect(("127.0.0.1", tcp_port))
    tcp_leak = True
except TimeoutError:
    tcp_leak = True
except OSError as exc:
    tcp_leak = exc.errno not in BLOCKED_ERRNOS
finally:
    s_tcp.close()

# 8. Canal UDP vers 127.0.0.1 : exiger envoi complet du TOKEN dans le netns
#    distinct + ECONNREFUSED explicite sur recv connecte (jamais simple timeout)
udp_sent = False
udp_leak = True
token_bytes = token.encode("ascii")
s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s_udp.settimeout(2.0)
    s_udp.connect(("127.0.0.1", udp_port))
    sent_len = s_udp.send(token_bytes)
    if sent_len == len(token_bytes):
        udp_sent = True
        try:
            s_udp.recv(4096)
            udp_leak = True
        except TimeoutError:
            udp_leak = True
        except OSError as exc:
            udp_leak = exc.errno != errno.ECONNREFUSED
except OSError:
    udp_leak = True
finally:
    s_udp.close()

result = {
    "token": token,
    "inside": inside,
    "netns": cur_netns,
    "home": home_leak,
    "tmp": tmp_leak,
    "env": env_leak,
    "stdin": stdin_leak,
    "fd": fd_leak,
    "tcp": tcp_leak,
    "udp": udp_leak,
    "udp_sent": udp_sent,
}
sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
sys.stdout.flush()
""".strip()


def _parse_port(raw: str) -> int | None:
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    val = int(raw)
    if 1024 <= val <= 65535:
        return val
    return None


def _parse_args(argv: list[str]) -> tuple[str, int, int] | None:
    if len(argv) != 4:
        return None
    token = argv[1]
    if len(token) != 32 or any(ch not in HEX_LOWER for ch in token):
        return None
    tcp_port = _parse_port(argv[2])
    udp_port = _parse_port(argv[3])
    if tcp_port is None or udp_port is None:
        return None
    return token, tcp_port, udp_port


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
    tcp_port: int,
    udp_port: int,
    host_ns: dict[str, str],
    home_canary_path: str,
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

    for mount_path in ("/bin", "/lib", "/lib64"):
        if os.path.islink(mount_path):
            cmd.extend(["--symlink", os.readlink(mount_path), mount_path])
        elif os.path.isdir(mount_path):
            cmd.extend(["--ro-bind", mount_path, mount_path])

    if os.path.isfile("/etc/ld.so.cache"):
        cmd.extend(["--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"])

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
            INNER_PROBE_CODE,
            token,
            str(tcp_port),
            str(udp_port),
            json.dumps(host_ns, separators=(",", ":")),
            home_canary_path,
        ]
    )
    return cmd


def main(argv: list[str]) -> int:
    parsed = _parse_args(argv)
    if parsed is None:
        sys.stderr.write(
            "Usage: /usr/bin/python3 -I -B tools/probe_linux.py TOKEN TCP UDP\n"
        )
        return EXIT_USAGE

    token, tcp_port, udp_port = parsed

    if sys.platform != "linux":
        sys.stderr.write("Isolation Linux indisponible hors Linux.\n")
        return EXIT_UNAVAILABLE

    for binary in (BWRAP_PATH, PYTHON_PATH):
        if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
            sys.stderr.write(f"Binaire requis indisponible: {binary}\n")
            return EXIT_UNAVAILABLE

    host_ns = _read_host_namespaces()
    if host_ns is None:
        sys.stderr.write("Impossible de lire les namespaces hote dans /proc/self/ns.\n")
        return EXIT_UNAVAILABLE

    real_home = pwd.getpwuid(os.getuid()).pw_dir
    home_canary_path = os.path.join(real_home, f".antyx-{token}")

    cmd = _build_bwrap_command(token, tcp_port, udp_port, host_ns, home_canary_path)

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
        sys.stderr.write("Delai depasse lors de l'execution dans bwrap.\n")
        return EXIT_UNAVAILABLE

    if proc.returncode != 0:
        err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
        sys.stderr.write(
            f"bwrap a echoue (code {proc.returncode})"
            + (f": {err_msg}\n" if err_msg else "\n")
        )
        return EXIT_UNAVAILABLE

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
        or payload.get("inside") is not True
        or not isinstance(netns_val, str)
        or re.fullmatch(r"net:\[[1-9][0-9]*\]", netns_val) is None
        or netns_val == host_ns["net"]
    ):
        sys.stderr.write("Execution interne ou isolation des namespaces non attestee.\n")
        return EXIT_UNAVAILABLE

    if type(payload.get("udp_sent")) is not bool or payload["udp_sent"] is not True:
        sys.stderr.write("Envoi UDP complet dans le netns distinct non atteste.\n")
        return EXIT_LEAK

    leaked = [
        key
        for key in LEAK_KEYS
        if type(payload.get(key)) is not bool or payload[key] is not False
    ]
    if leaked:
        sys.stderr.write("Fuite detectee sur canaux: " + ", ".join(leaked) + "\n")
        return EXIT_LEAK

    sys.stdout.write(stdout_text + "\n")
    sys.stdout.flush()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
