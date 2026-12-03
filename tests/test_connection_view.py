import unittest
from tsf.connection_view import conversations
class ConnectionTest(unittest.TestCase):
    def test_partial(self):
        rows=[{"File":"lab","Line":1,"Timestamp":"","Text":"0.1 port1 in 192.0.2.1.1234 -> 198.51.100.2.443: syn"}]
        self.assertEqual(conversations(rows)[0]["State"],"Partial handshake evidence")
