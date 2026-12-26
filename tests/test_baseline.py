import subprocess
import sys
import unittest
from pathlib import Path


class BaselineTest(unittest.TestCase):
    def call(self, mode, data, password=b"test-only-secret", ok=True):
        result = subprocess.run([sys.executable, "-I", "-B", str(
            Path(__file__).resolve().parents[1] / "tools/baseline.py"), mode],
            input=password + b"\n" + data, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok)
        self.assertFalse(result.stderr)
        if not ok:
            self.assertFalse(result.stdout)
        return result.stdout

    def test_roundtrip(self):
        raw = b'{"network_test":"unknown"}'
        blob = self.call("save", raw)
        self.assertNotIn(b"network_test", blob)
        self.assertNotEqual(blob, self.call("save", raw))
        self.assertEqual(self.call("open", blob), raw)
        self.call("open", blob, b"wrong-password", False)
        self.call("open", blob[:-6] + b"xxxxxx", ok=False)

    def test_reject(self):
        for bad in (b'{}', b'{"bad":"secret"}', b'{"/tmp/file":"fail"}', b'0' * 65537):
            self.call("save", bad, ok=False)
        self.call("save", b'{"test":"pass"}', b"short", False)


if __name__ == "__main__":
    unittest.main()
