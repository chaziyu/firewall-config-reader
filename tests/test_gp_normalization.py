import unittest
from tsf.readable_logs import normalize, redact
class GPTest(unittest.TestCase):
    def test_timestamp(self):
        row=normalize("(P1-T2)Debug(10121): 11/13/26 01:58:45:734 portal status is Connected.",1,"PanGPS.log")
        self.assertEqual(row["Timestamp"],"2026-11-13 01:58:45.734")
        self.assertEqual(row["Level"],"debug")
    def test_bearer(self):
        self.assertNotIn("example-secret",redact("Authorization: Bearer example-secret"))
