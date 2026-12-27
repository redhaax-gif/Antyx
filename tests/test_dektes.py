"""Integration with native Mint Firefox, no Internet necessary."""
import json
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

    @unittest.skipUnless(os.getenv('ANTYX_TEST_DEKTES')=='1','requires Mint Firefox')
    def test_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            # No X11 or Wayland connection is available during either measurement.
            env={'ANTYX_DEKTES':'1', 'PATH':'/usr/bin:/bin'}
            self.check_session(tmp,env)
            self.check_session(tmp,dict(env,ANTYX_ALLOW='example.com'))
            certutil = ROOT/'build/dektes-tools/certutil'
            if certutil.is_file():
                shutil.copy(certutil,Path(tmp)/'dektes/certutil')
                self.check_session(tmp,env,True)

    def check_session(self,tmp,env,tls=False):
        result=sp.run(['/usr/bin/python3','-I','-B','launcher.py','/usr/lib/firefox/firefox'],
                      env=env,cwd=tmp,timeout=80,stdout=sp.PIPE)
        self.assertEqual(result.returncode,0)
        lines=result.stdout.splitlines()
        self.assertIn(b'READY',lines)
        self.assertIn(lines[-1], [b'DONE HTTPS'] if tls else [b'DONE HTTPS',b'DONE HTTP'])
        rows=[json.loads(line[4:]) for line in lines if line.startswith(b'ROW ')]
        self.assertEqual([row[0] for row in rows],list(range(127)))
        for col in (1,2):
            states=[row[col][0] for row in rows]
            self.assertTrue(all(row[col][1] for row in rows))
            counts=[states.count(k) for k in ('unknown','skip','lab')]
            measured=127-sum(counts)
            print(lines[-1],col,measured,counts)
            self.assertGreater(measured,80)
        self.assertNotIn(b'127.0.0.1:',result.stdout)

if __name__=='__main__':
    unittest.main()
