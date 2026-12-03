import unittest
from tsf.log_review_summary import tunnel_summary, capture_summary
class SummaryTest(unittest.TestCase):
    def test_sa(self):
        rows=[{"File":"lab","Line":1,"Timestamp":"","Text":"IKE SA: created 1/1 established 0/1"}]
        self.assertEqual(tunnel_summary(rows)[0]["Established"],"0/1")
    def test_capture(self):
        rows=[{"File":"lab","Category":"Packet capture","Text":"icmp echo"}]
        self.assertEqual(capture_summary(rows)[0]["Protocol hint"],"ICMP")
