import unittest
from tsf.log_groups import trace_groups
class GroupsTest(unittest.TestCase):
    def test_file_boundary(self):
        rows=[{"File":"a","Trace":"1","Line":1},{"File":"b","Trace":"1","Line":2}]
        self.assertEqual(len(trace_groups(rows)),2)
