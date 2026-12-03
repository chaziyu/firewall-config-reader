import io
import unittest
from tsf.readable_logs import scan, vpn_sessions, redact

class ReadableLogs(unittest.TestCase):
    def test_pair(self):
        data=b'date=2025-01-01 time=12:00:00 level=info vpnstate=connected vpntunnel="Lab"\ndate=2025-01-01 time=12:00:14 vpnstate=disconnected vpntunnel="Lab"\ndate=2025-01-01 time=12:00:15 vpnstate=disconnected vpntunnel="Lab"\n'
        rows,limited=scan(io.BytesIO(data),'lab.log')
        self.assertFalse(limited)
        self.assertEqual([r['Seconds'] for r in vpn_sessions(rows)],[14])
    def test_mask(self):
        self.assertNotIn('abcdef0123456789',redact('key=32 abcdef0123456789'))
    def test_limit(self):
        self.assertTrue(scan(io.BytesIO(b'abc\n'), 'x', max_bytes=1)[1])
