"""Integration with native Mint Firefox, no Internet necessary."""
import ipaddress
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
    def test_unavailable_proxy_stops_before_direct(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as reserved:
            extract(Path(tmp))
            reserved.bind(('127.0.0.1',0))
            env=dict(ANTYX_DEKTES='1',ANTYX_MEASURE='network',PATH='/usr/bin:/bin',
                     ANTYX_ALLOW='api.ipify.org',ANTYX_SOCKS5=f'127.0.0.1:{reserved.getsockname()[1]}')
            result=sp.run(['/usr/bin/python3','-I','-B','launcher.py','--compare','/usr/lib/firefox/firefox'],
                          env=env,cwd=tmp,timeout=10,stdout=sp.PIPE)
            self.assertEqual(result.returncode,69)
            self.assertEqual(result.stdout.splitlines(),[b'STAGE gateway'])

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

    @unittest.skipUnless(os.getenv('ANTYX_TEST_DEKTES')=='1','requires Mint Firefox')
    def test_network_with_denied_destinations(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            env={'ANTYX_DEKTES':'1', 'PATH':'/usr/bin:/bin',
                 'ANTYX_ALLOW':'example.com', 'ANTYX_MEASURE':'network'}
            helper = ROOT/'build/dektes-tools/certutil'
            if helper.is_file():
                shutil.copy(helper,Path(tmp)/'dektes/certutil')
            lines, rows=self.check_session(tmp,env,helper.is_file())
            self.assertFalse(any(line.startswith(b'EVENT ALLOW ') for line in lines))
            for domain in (b'api.ipify.org', b'ws.dnscheck.tools'):
                self.assertTrue(any(line.startswith(b'EVENT DENY '+domain+b' ') for line in lines),domain)
            for col in (1,2):
                self.assertTrue(all(row[col][0]!='lab' for row in rows))
                for i in (1,2,3,4,5,6,10,11):
                    self.assertEqual(rows[i-1][col][0],'unknown',i)
                self.assertIn('api.ipify.org hors liste', rows[0][col][1])
                self.assertIn('test.dnscheck.tools',rows[3][col][1])
                self.assertEqual(rows[119][col][0],'info')
            self.assertIn('WebRTC indisponible',rows[9][2][1])

    @unittest.skipUnless(os.getenv('ANTYX_TEST_DIRECT_LIVE')=='yes','requires consent to external IP, DNS and WebRTC tests')
    def test_visible_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            extract(Path(tmp))
            env={'ANTYX_DEKTES':'1','ANTYX_MEASURE':'network','PATH':'/usr/bin:/bin'}
            result=sp.run(['/usr/bin/python3','-I','-B','launcher.py','--direct','/usr/lib/firefox/firefox'],
                          env=env,cwd=tmp,timeout=185,stdout=sp.PIPE)
            self.assertEqual(result.returncode,0)
            rows=[json.loads(line[4:]) for line in result.stdout.splitlines() if line.startswith(b'ROW ')]
            self.assertEqual([row[0] for row in rows],list(range(127)))
            for col in (1,2):
                self.assertTrue(any(rows[i][col][0]=='visible' for i in (0,1)))
                for i in (0,1,3,9):
                    state,value=rows[i][col]
                    if state=='visible':
                        try:
                            ipaddress.ip_address(value.split(' · ')[0])
                        except ValueError:
                            raise AssertionError(f'Adresse absente du contrôle {i+1}') from None

    @unittest.skipUnless(os.getenv('ANTYX_TEST_DIRECT_LIVE')=='yes','requires consent to external IP, DNS and WebRTC tests')
    def test_compare_relay_list(self):
        import contextlib
        import socket
        from test_socks import EphemeralSocks5Server
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            extract(Path(tmp))
            helper = ROOT/'build/dektes-tools/certutil'
            if helper.is_file():
                shutil.copy(helper,Path(tmp)/'dektes/certutil')
            relays = []
            for _ in range(49):
                reserved = stack.enter_context(socket.socket())
                reserved.bind(('127.0.0.1',0))
                relays.append(f'127.0.0.1:{reserved.getsockname()[1]}')
            proxy = EphemeralSocks5Server(mode='reply_refused')
            stack.callback(proxy.stop)
            relays.append(f'127.0.0.1:{proxy.port}')
            env=dict(ANTYX_DEKTES='1',ANTYX_MEASURE='network',PATH='/usr/bin:/bin',
                     ANTYX_ALLOW='api.ipify.org,api6.ipify.org,api64.ipify.org,api.ipquery.io,api.ipapi.is',
                     ANTYX_SOCKS5=','.join(relays))
            result=sp.run(['/usr/bin/python3','-I','-B','launcher.py','--compare','/usr/lib/firefox/firefox'],
                          env=env,cwd=tmp,timeout=390,stdout=sp.PIPE)
            lines=result.stdout.splitlines()
            self.assertEqual([x for x in lines if x.startswith(b'STAGE ')],
                             [b'STAGE gateway',b'STAGE before',b'STAGE after'])
            self.assertEqual(result.returncode,0)
            rows=[json.loads(line[4:]) for line in lines if line.startswith(b'ROW ')]
            self.assertEqual([row[0] for row in rows],list(range(127)))
            self.assertTrue(any(rows[i][1][0]=='visible' for i in (0,1)))
            self.assertTrue(proxy.requests)
            self.assertTrue(all(rows[i][2][0]=='unknown' for i in (0,1)))

    def check_session(self,tmp,env,tls=False):
        result=sp.run(['/usr/bin/python3','-I','-B','launcher.py','/usr/lib/firefox/firefox'],
                      env=env,cwd=tmp,timeout=190 if env.get("ANTYX_MEASURE")=="network" else 80,stdout=sp.PIPE)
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
        return lines,rows

if __name__=='__main__':
    unittest.main()
