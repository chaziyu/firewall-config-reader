import unittest
from parsers.config_compare import compare, _fortigate_statements

class FortigateMultilineTests(unittest.TestCase):
    def test_multiline(self):
        before = b'config system replacemsg\n edit "test"\n set buffer "first\nend\nlast"\n next\nend\n'
        after = before.replace(b"last", b"changed")
        rows = compare(before, after, "FortiGate")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Field"], "buffer")
        self.assertEqual(compare(before, before, "FortiGate"), [])

    def test_quotes_and_apostrophes(self):
        self.assertEqual(list(_fortigate_statements('set comment "it\'s \\"quoted\\""\n')), [["set", "comment", 'it\'s "quoted"']])
        self.assertEqual(list(_fortigate_statements("set comment don't\n")), [["set", "comment", "don't"]])

    def test_empty_and_crlf(self):
        self.assertEqual(list(_fortigate_statements('# header\r\nset comment ""\r\n')), [["set", "comment", ""]])

    def test_unterminated(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            list(_fortigate_statements('config system global\nset comment "unfinished'))

if __name__ == "__main__":
    unittest.main()
