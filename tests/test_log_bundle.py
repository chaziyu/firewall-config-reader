import io
import zipfile
import unittest
from tsf.log_bundle import bundle
class BundleTest(unittest.TestCase):
    def test_zip(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:
            z.writestr('PanGPS.log','portal status is Connected\n')
            z.writestr('../bad.log','ignore\n')
        b.seek(0)
        rows,limited=bundle(b,'lab.zip')
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['File'],'PanGPS.log')
