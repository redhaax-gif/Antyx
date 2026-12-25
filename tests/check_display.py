"""Check the launcher's exact mount, isolation, and network policy on a throwaway display."""
import importlib.util
import os
from pathlib import Path
import pwd
import subprocess as sp
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('launcher', root / 'tools/launcher.py')
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
observer = Path(sys.argv[1]).resolve(strict=True)
display = os.environ['DISPLAY'].split(':')[-1].split('.')[0]
if not display.isdecimal() or not os.environ.get('XAUTHORITY'):
    sys.exit('Affichage de test requis')

real_home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
uid = os.getuid()

with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    cookie = Path(tmp) / 'cookie'
    launcher.auth_file(cookie)
    with tempfile.NamedTemporaryFile(dir=real_home) as witness:
        prefix = launcher.command('xclock', display, cookie)
        if prefix[-2:] != ['--', '/usr/bin/xclock']:
            sys.exit('Commande de lancement inattendue')
        args = prefix[:-2] + ['--ro-bind', str(observer), '/observer', '--']
        env = {'ANTYX_HOST_CANARY': 'witness'}
        result = sp.run(args + ['/observer', os.readlink('/proc/self/ns/net')],
                        env=env, capture_output=True, check=True, timeout=10)
        if result.stdout != b'offline-ok\n':
            sys.exit('Sonde réseau invalide')

        forbidden = [
            witness.name,
            str(cookie),
            os.environ['XAUTHORITY'],
            '/etc/machine-id',
            '/var/lib/dbus/machine-id',
            '/run/dbus/system_bus_socket',
            '/var/run/dbus/system_bus_socket',
            f'/run/user/{uid}',
            f'/run/user/{uid}/bus',
            f'/run/user/{uid}/systemd',
            f'/run/user/{uid}/pulse',
            f'/run/user/{uid}/pipewire-0',
            f'/run/user/{uid}/wayland-0',
            '/run/user',
            '/home',
            '/root',
            str(real_home),
            str(real_home / '.ssh'),
            str(real_home / '.gnupg'),
            str(real_home / '.config'),
            str(real_home / '.local'),
            '/var',
            '/opt',
        ]
        xdg_rt = os.environ.get('XDG_RUNTIME_DIR', '')
        if xdg_rt and xdg_rt not in forbidden:
            forbidden.append(xdg_rt)

        code = """
import os, socket, sys
from pathlib import Path

if socket.gethostname() != 'antyx-box' or os.uname().nodename != 'antyx-box':
    sys.exit('Hostname inattendu dans la boîte')

cap_eff = None
for line in Path('/proc/self/status').read_text(encoding='ascii').splitlines():
    if line.startswith('CapEff:'):
        cap_eff = int(line.split(':', 1)[1].strip(), 16)
        break
if cap_eff != 0:
    sys.exit(f'Capacités effectives non nulles: {cap_eff}')

if 'ANTYX_HOST_CANARY' in os.environ or 'witness' in os.environ.values():
    sys.exit('Canari environnement hôte visible')

if any(os.path.lexists(p) for p in sys.argv[1:]):
    sys.exit('Témoin ou chemin hôte interdit visible')

for bus_path in ('/run/dbus/system_bus_socket', '/var/run/dbus/system_bus_socket'):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(0.5)
        s.connect(bus_path)
        sys.exit('Connexion au bus système possible')
    except OSError:
        pass
    finally:
        s.close()

if os.getenv('HOME') != '/tmp/home' or os.getenv('XAUTHORITY') != '/run/auth':
    sys.exit('Environnement invalide')
if not Path('/run/auth').is_file() or not Path('/tmp/home').is_dir():
    sys.exit('Environnement privé absent')
"""
        sp.run(args + ['/usr/bin/python3', '-I', '-B', '-c', code, *forbidden],
               env=env, timeout=10, check=True)
print('Boîte graphique vérifiée : réseau, hostname, capacités, machine-id, env, bus, services utilisateur, chemins privés, X11')
