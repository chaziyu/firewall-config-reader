import unittest
from tsf.vpn_stages import stages
class StageTest(unittest.TestCase):
    def test_zero_sa_not_success(self):
        row={"Text":"IKE SA: created 1/1 established 0/1","Timestamp":"","File":"lab.log","Line":1}
        self.assertEqual(stages([row])[0]["Observed message"],"IKE SA: created 1/1 established 0/1")
    def test_portal(self):
        row={"Text":"portal status is Connected","Timestamp":"","File":"lab.log","Line":1}
        self.assertEqual(stages([row])[0]["Stage"],"Portal")
