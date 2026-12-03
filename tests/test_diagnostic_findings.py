import unittest
from tsf.diagnostic_findings import findings
class DiagnosticFindings(unittest.TestCase):
    def test_explicit(self):
        row={"Text":"IKE SA: created 1/31 established 1/31","Timestamp":"","File":"lab.log","Line":1}
        self.assertEqual(findings([row])[0]["Observation"],"IKE SA established")
    def test_unknown(self):
        row={"Text":"checking connection","Timestamp":"","File":"lab.log","Line":1}
        self.assertEqual(findings([row]),[])
