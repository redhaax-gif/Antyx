"""Integration with native Mint Firefox, no Internet necessary."""
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def extract(directory):
    qrc = ROOT / 'assets/antyx.qrc'
    for entry in ET.parse(qrc).iter('file'):
        name = entry.get('alias', '')
        if name.startswith('dektes/') or name in ('launcher.py','bridge.py','gateway.py'):
            dest = directory / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(qrc.parent / entry.text, dest)


class Dektes(unittest.TestCase):
    def test_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            sp.run(['node','--input-type=module','-e',"""
                import {rows,build} from './dektes/build.mjs'
                import {application} from './dektes/server.mjs'
                if(rows.length!==127 || !build(true).includes('function scan()'))process.exit(1)
                application().close()
            """],cwd=tmp,check=True)

    def test_refuse_other_program_and_invalid_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            for target, route in [('/usr/bin/xclock',{}),
                                  ('/usr/lib/firefox/firefox',{'ANTYX_SOCKS5':'invalid'})]:
                env=dict(route,ANTYX_DEKTES='1',PATH='/usr/bin:/bin',DISPLAY=':0')
                result=sp.run(['/usr/bin/python3','-I','-B','launcher.py',target],
                              cwd=tmp,env=env,timeout=5)
                self.assertEqual(result.returncode,69)

    @unittest.skipUnless(os.getenv('ANTYX_TEST_DEKTES')=='1','requires X11 + Mint Firefox')
    def test_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            code = """
import launcher, os, subprocess, signal, time
def verify(display,cookie):
    def wait():
        for i in range(250):
            tree=subprocess.check_output(['/usr/bin/xwininfo','-root','-tree'],
                env={'DISPLAY':':'+display,'XAUTHORITY':str(cookie),'LANG':'C.UTF-8'})
            tls_ok = not os.getenv('REQUIRE_TLS') or b'HTTPS' in tree
            if tls_ok and b'Comparaison' in tree and b'127' in tree:
                import re
                match=re.search(rb'127[^0-9]{1,14}([0-9]+)[^0-9]{1,40}([0-9]+)[^0-9]{1,40}([0-9]+)',next(line for line in tree.splitlines() if b'Comparaison' in line))
                if match:
                    print('COMPARISON_OK', *map(int,match.groups()),flush=True)
                break
            time.sleep(.2)
        launcher.request_stop()
    import threading
    threading.Thread(target=wait,daemon=True).start()
signal.signal(signal.SIGTERM,launcher.request_stop)
raise SystemExit(launcher.run('/usr/lib/firefox/firefox',verify))
"""
            env={k:os.environ[k] for k in ('DISPLAY','HOME','XAUTHORITY','PATH') if k in os.environ}
            env['ANTYX_DEKTES']='1'
            for filtered in (False,True):
                if filtered:
                    env['ANTYX_ALLOW']='example.com'
                self.check_session(tmp,env,code)
            certutil = ROOT/'build/dektes-tools/certutil'
            if certutil.is_file():
                shutil.copy(certutil,Path(tmp)/'dektes/certutil')
                del env['ANTYX_ALLOW']
                env['REQUIRE_TLS']='1'
                self.check_session(tmp,env,code)

    def check_session(self,tmp,env,code):
        result=sp.run(['/usr/bin/python3','-B','-c',code],env=env,cwd=tmp,
                      timeout=65,stdout=sp.PIPE)
        self.assertEqual(result.returncode,0)
        self.assertIn(b'COMPARISON_OK ',result.stdout)
        line=next(row for row in result.stdout.splitlines() if row.startswith(b'COMPARISON_OK '))
        counts=list(map(int,line.split()[1:]))
        print('filtered' if 'ANTYX_ALLOW' in env else 'offline', counts)
        self.assertEqual(sum(counts),127)
        self.assertGreater(counts[0],80)

if __name__=='__main__':
    unittest.main()
