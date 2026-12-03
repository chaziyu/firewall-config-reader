import unittest
from tsf.health import parse_lines

class HealthTests(unittest.TestCase):
    def test_consolidated(self):
        sample = """> show system info
model: PA-TEST
> show system disk-space
/dev/test 20G 10G 10G 50% /
> show high-availability all
  Configuration Synchronization:
    Running Configuration: synchronized
> show session info
Session table utilization: 7%
> show system environmentals
 S1 CPU die Temperature False 43.80 0.00 80.00
> unrelated
model: WRONG
"""
        rows = {r["Metric"]:r for r in parse_lines(sample.splitlines(), "synthetic")}
        self.assertEqual(rows["Model"]["Value"], "PA-TEST")
        self.assertEqual(rows["Disk /"]["Value"], "50%")
        self.assertEqual(rows["HA configuration synchronization"]["Status"], "Healthy")
        self.assertEqual(rows["Session utilization"]["Value"], "7%")
        self.assertEqual(rows["Temperature / CPU die Temperature"]["Status"], "Healthy")

if __name__ == "__main__":
    unittest.main()
