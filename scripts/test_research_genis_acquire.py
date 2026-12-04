import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from research_genis_acquire import acquire,verify_archive

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        buf=io.BytesIO()
        with ZipFile(buf,"w") as z:z.writestr("data.csv","a,b\n1,2\n")
        self.data=buf.getvalue()
        self.md5=hashlib.md5(self.data).hexdigest()
        self.sha=hashlib.sha256(self.data).hexdigest()
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name)
    def test_download_then_verified_cache(self):
        with patch("research_genis_acquire.urlopen",return_value=io.BytesIO(self.data)) as http:
            first=acquire("fixture.zip",self.md5,4096,self.folder,expected_sha256=self.sha)
            second=acquire("fixture.zip",self.md5,4096,self.folder,expected_sha256=self.sha)
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        self.assertEqual(second["sha256"],self.sha)
        http.assert_called_once()
    def test_corrupt_cache_rejected(self):
        (self.folder/"fixture.zip").write_bytes(b"wrong")
        with patch("research_genis_acquire.urlopen") as http:
            with self.assertRaises(ValueError):acquire("fixture.zip",self.md5,4096,self.folder,expected_sha256=self.sha)
            http.assert_not_called()
    def test_failed_download_never_published(self):
        with patch("research_genis_acquire.urlopen",return_value=io.BytesIO(b"wrong")):
            with self.assertRaises(ValueError):acquire("fixture.zip",self.md5,4096,self.folder,expected_sha256=self.sha)
        self.assertFalse((self.folder/"fixture.zip").exists())
        self.assertFalse((self.folder/"fixture.zip.partial").exists())
    def test_size_bound_and_sha(self):
        p=self.folder/"fixture.zip"
        p.write_bytes(self.data)
        for limit,sha in ((1,self.sha),(4096,"0"*64)):
            with self.assertRaises(ValueError):verify_archive(p,self.md5,limit,sha)
    def test_timeout_cleanup(self):
        with patch("research_genis_acquire.urlopen",return_value=io.BytesIO(self.data)),patch("research_genis_acquire.time.monotonic",side_effect=[0,601]):
            with self.assertRaises(TimeoutError):acquire("fixture.zip",self.md5,4096,self.folder,expected_sha256=self.sha)
        self.assertFalse((self.folder/"fixture.zip").exists())
        self.assertFalse((self.folder/"fixture.zip.partial").exists())

if __name__=="__main__":unittest.main()
