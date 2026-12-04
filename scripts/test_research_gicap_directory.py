import io
import unittest
from zipfile import ZipFile
from research_gicap_directory import audit,RemoteZipDirectory,MAX_READ
class DirectoryTests(unittest.TestCase):
    def fixture(self):
        b=io.BytesIO()
        with ZipFile(b,"w") as z:
            z.writestr("source/03_Flows/session.csv","a,b\n1,2")
            z.writestr("source/04_Manifests/manifest.csv","test")
        return b.getvalue()
    def test_directory_only(self):
        b=self.fixture()
        def fetch(a,z,etag):return b[a:z+1],len(b),'"fixture"'
        r=audit(fetch)
        self.assertEqual(r["categories"],{"03_Flows":1,"04_Manifests":1})
        self.assertIsNone(r["archive_sha256"])
        self.assertFalse(r["member_content_read"])
        self.assertFalse(r["qualification_authorized"])
    def test_changed_archive_rejected(self):
        b=self.fixture()
        def fetch(a,z,etag):return b[a:z+1],len(b),'"new"' if etag else '"old"'
        with self.assertRaises(ValueError):audit(fetch)
    def test_read_budget(self):
        with RemoteZipDirectory(lambda a,z,e:(b"x",MAX_READ+100,'"fixture"')) as r:
            with self.assertRaises(ValueError):r.read(MAX_READ)
if __name__=="__main__":unittest.main()
