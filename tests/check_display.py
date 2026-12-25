"""Check the launcher's exact mount and network policy on a throwaway display."""
import importlib.util
import os
from pathlib import Path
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
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    cookie = Path(tmp) / 'cookie'
    launcher.auth_file(cookie)
    with tempfile.NamedTemporaryFile(dir=Path.home()) as witness:
        prefix = launcher.command('xclock', display, cookie)
        if prefix[-2:] != ['--', '/usr/bin/xclock']:
            sys.exit('Commande de lancement inattendue')
        args = prefix[:-2] + ['--ro-bind', str(observer), '/observer', '--']
        env = {'ANTYX_HOST_CANARY': 'witness'}
        result = sp.run(args + ['/observer', os.readlink('/proc/self/ns/net')],
                        env=env, capture_output=True, check=True, timeout=10)
        if result.stdout != b'offline-ok\n':
            sys.exit('Sonde réseau invalide')
        code = """
import os, sys
from pathlib import Path
if any(os.path.lexists(p) for p in sys.argv[1:]):
    sys.exit('Témoin hôte visible')
if os.getenv('HOME') != '/tmp/home' or os.getenv('XAUTHORITY') != '/run/auth':
    sys.exit('Environnement invalide')
if not Path('/run/auth').is_file() or not Path('/tmp/home').is_dir():
    sys.exit('Environnement privé absent')
"""
        sp.run(args + ['/usr/bin/python3', '-I', '-B', '-c', code, witness.name,
                       str(cookie), os.environ['XAUTHORITY']], env=env, timeout=10, check=True)
print('Boîte graphique vérifiée : réseau, environnement, témoins, autorisation X11')
