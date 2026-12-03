import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from tsf.smart_search import search

class SmartSearchTests(unittest.TestCase):
    def test_extensionless_context(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"show_log_system"
            p.write_text("before\nERROR timeout\nnext\n")
            entry = SimpleNamespace(abs_path=p, rel_path=p.name, name=p.name)
            state = SimpleNamespace(session_root=Path(d), file_index={p.name:entry})
            rows, stats = search(state, "error, timeout", "All keywords")
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["Line"],2)
            self.assertIn("3: next",rows[0]["Context"])
            self.assertEqual(stats["files"],1)
