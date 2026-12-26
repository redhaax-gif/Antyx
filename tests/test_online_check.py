"""Offline regression checks. CI never contacts external sites."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

script = Path(__file__).resolve().parents[1] / 'tools' / 'online_check.py'
spec = importlib.util.spec_from_file_location('online_check', script)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class OnlineCheck(unittest.TestCase):
    def test_explicit_opt_in(self):
        for args in ([], ['--other'], ['--observe'], ['--observe', 'whoer'],
                     ['--whoer', '--ipleak'], ['--pixelscan.net'], ['--whoer=host']):
            r = subprocess.run([sys.executable, '-I', '-B', str(script), *args],
                               capture_output=True, timeout=5)
            self.assertEqual(r.returncode, 64)
            self.assertFalse(r.stdout)

    def test_scope_and_missing_data(self):
        self.assertEqual(len(audit.PAGES), 24)
        for host in audit.HOSTS:
            self.assertTrue(host == 'browserleaks.com' or host.endswith('.browserleaks.com'))
        for page in audit.PAGES:
            self.assertEqual(audit.classify(page, ''), 'unknown')
            self.assertEqual(audit.classify(page, 'Loading...'), 'unknown')

    def test_provider_scopes_are_disjoint(self):
        sites = {'ipleak': 'ipleak.net', 'browserscan': 'www.browserscan.net',
                 'whoer': 'whoer.net', 'pixelscan': 'pixelscan.net'}
        self.assertEqual(set(audit.SITES), set(sites))
        for name, host in sites.items():
            hosts, checks = audit.scope(name)
            self.assertEqual(hosts, (host,))
            self.assertEqual(len(checks), len(set(checks)))
            self.assertNotIn(host, audit.HOSTS)
        self.assertEqual(audit.scope('browserleaks'), (audit.HOSTS, tuple(audit.PAGES)))
        with self.assertRaises(KeyError):
            audit.scope('untrusted')

    def test_identifiers_stay_inside_observer(self):
        text = ('Your IP address:\t192.0.2.1\nWebRTC:\n2001:db8::1\n'
                'Canvas hash: ' + 'f' * 32 + '\nScreen Resolution\n1440 × 900\nDNS: 192.0.2.2')
        for site, (host, path, checks) in audit.SITES.items():
            fields = audit.web_observations(site, 'https://' + host + path, text)
            self.assertEqual(tuple(fields), checks)
            for field in checks:
                expected = {'canvas': 'signature', 'screen': 'dimensions'}.get(field, 'visible')
                self.assertEqual(fields[field], expected)
        self.assertEqual(audit.classify('ip', 'IP Address ::1'), 'visible')

    def test_redirected_or_pending_site_is_inconclusive(self):
        for site, (host, path, checks) in audit.SITES.items():
            expected = dict.fromkeys(checks, 'unknown')
            for invalid in ('http://' + host + path, 'https://' + host + '.example.org/',
                            'https://' + host + path + '?x', ''):
                self.assertEqual(audit.web_observations(site, invalid, 'IP: 192.0.2.1'), expected)
            text = ('IP: ---\nWebRTC: 0.0.0.0\nDNS: Pending\nCanvas hash: none\n'
                    'Screen Resolution 0 x 0\nBrowser fingerprint authenticity: 100%\nIP: 999.1.1.1')
            self.assertEqual(audit.web_observations(site, 'https://' + host + path, text), expected)

    def test_partial_or_ambiguous_evidence_is_not_a_verdict(self):
        for page, evidence in (
            ('webrtc', 'RTCPeerConnection false (example)\nRTCPeerConnection true'),
            ('ip', 'IP Address\nDNS Server 192.0.2.1'),
            ('ip', 'IP Address 999.999.999.999'),
            ('webgl', 'WebGL is not disabled'),
            ('quic', 'QUIC Connection falsehood'),
            ('geo', 'Permissions not denied'),
            ('dns', 'No errors detected'),
            ('fonts', 'Link https://example.org/' + 'a' * 32),
        ):
            with self.subTest(page=page):
                self.assertEqual(audit.classify(page, evidence), 'unknown')

    def test_explicit_values_without_returning_identifiers(self):
        for page, evidence, verdict in (
            ('ip', 'IP Address 2001:db8::1', 'visible'),
            ('geo', 'Permissions: denied', 'denied'),
            ('features', 'Geolocation API ✖ false', 'geo-off'),
            ('webgl', 'WebGL disabled', 'disabled'),
            ('http2', 'Akamai Hash n/a', 'unused'),
            ('quic', 'QUIC Connection false', 'unused'),
            ('donottrack', 'Sec-GPC 1', 'gpc'),
            ('javascript', 'hardwareConcurrency 4', 'cores'),
            ('tls', 'Fingerprint: ' + '1' * 32, 'signature'),
        ):
            with self.subTest(page=page):
                self.assertEqual(audit.classify(page, evidence), verdict)

    def test_no_raw_values(self):
        self.assertEqual(audit.classify('ip', 'IP Address\t192.0.2.1'), 'visible')
        self.assertEqual(audit.classify('fonts', 'Fingerprint\t' + 'a' * 32), 'signature')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\tfalse'), 'disabled')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\t✖ false'), 'disabled')
        self.assertEqual(audit.classify('webrtc', 'RTCPeerConnection\ttrue'), 'unknown')
        self.assertEqual(audit.classify('dns', 'DNS Error'), 'error')

    def test_secondary_sites_labels_newlines_and_webrtc_disabled(self):
        # Labels with newlines, blank lines, dashes, CRLF, and explicit WebRTC disabled
        text_crlf = (
            'Public IP address\r\n\r\n198.51.100.7\r\n'
            'WebRTC detection:\r\nNo leak detected\r\n'
            'DNS servers - 198.51.100.8\r\n'
            'Canvas 2D Fingerprint\r\n\r\na1b2c3d4e5f60718\r\n'
            'Display Size:\t1280 x 800 px\r\n'
        )
        self.assertEqual(
            audit.web_observations('ipleak', 'https://ipleak.net/', text_crlf),
            {'ip': 'visible', 'webrtc': 'unreported', 'dns': 'visible', 'screen': 'dimensions'},
        )
        self.assertEqual(
            audit.web_observations('browserscan', 'https://www.browserscan.net', text_crlf),
            {'ip': 'visible', 'webrtc': 'unreported', 'canvas': 'signature', 'screen': 'dimensions'},
        )
        self.assertEqual(
            audit.web_observations('pixelscan', 'https://pixelscan.net/fingerprint-check/', text_crlf),
            {'ip': 'visible', 'canvas': 'signature', 'screen': 'dimensions'},
        )
        self.assertEqual(
            audit.web_observations('whoer', '  https://whoer.net/ \n', text_crlf),
            {'ip': 'visible', 'webrtc': 'unreported', 'dns': 'visible', 'screen': 'dimensions'},
        )

    def test_secondary_sites_negative_redirects_ambiguity_and_interstitials(self):
        # Interstitial / error pages must yield all unknown even if IP-like text exists
        for bad_text in (
            'Just a moment...\nChecking your browser\nIP: 192.0.2.1',
            'Hmm. We’re having trouble finding that site.\nIP: 192.0.2.1',
            '403 Forbidden\nIP: 192.0.2.1',
            'WebRTC: not disabled\nCanvas hash: 00000000000000000000000000000000\nScreen: 99 x 99',
            # Contradictory WebRTC (both IP and disabled) => ambiguous => unknown
            'WebRTC IP: 192.0.2.9\nWebRTC: disabled',
            # English word of 16 hex-only letters (no digits, < 24 chars) rejected
            'Canvas: deadbeefcafebabe',
            # Missing value on same/next block, unrelated prose IP
            'IP Address\n\n\nSome other section\n192.0.2.1',
        ):
            with self.subTest(bad_text=bad_text[:30]):
                obs = audit.web_observations('browserscan', 'https://www.browserscan.net/', bad_text)
                self.assertEqual(obs, {'ip': 'unknown', 'webrtc': 'unknown', 'canvas': 'unknown', 'screen': 'unknown'})

        # Redirects / fragments / wrong paths rejected
        for bad_url in (
            'https://pixelscan.net/',
            'https://pixelscan.net/fingerprint-check?ref=1',
            'https://pixelscan.net/fingerprint-check#top',
            'https://evil.pixelscan.net/fingerprint-check',
            'http://pixelscan.net/fingerprint-check',
        ):
            self.assertEqual(
                audit.web_observations('pixelscan', bad_url, 'IP: 192.0.2.1\nScreen: 1280x720'),
                {'ip': 'unknown', 'canvas': 'unknown', 'screen': 'unknown'},
            )

    def test_stale_page_detection(self):
        self.assertTrue(audit._is_stale_page('', '', '', 'content'))
        self.assertTrue(audit._is_stale_page('https://browserleaks.com/ip', 'A', 'https://browserleaks.com/ip', 'B'))
        self.assertTrue(audit._is_stale_page('https://browserleaks.com/ip', 'SAME', 'https://browserleaks.com/js', 'SAME'))
        self.assertFalse(audit._is_stale_page('https://browserleaks.com/ip', 'A', 'https://browserleaks.com/js', 'B'))


if __name__ == '__main__':
    unittest.main()
