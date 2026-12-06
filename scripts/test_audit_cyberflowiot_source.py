import io
import json
import re
import unittest
from zipfile import ZipFile
from audit_cyberflowiot_source import RangeArchive, inventory, URL

class Response(io.BytesIO):
    def __init__(self,data,headers,status=206):
        super().__init__(data);self.headers=headers;self.status=status
    def geturl(self):return URL

class RangeTest(unittest.TestCase):
    def test_bounded_zip_inventory(self):
        b=io.BytesIO()
        with ZipFile(b,"w") as z:
            z.writestr("01_Raw/capture.pcapng",b"not a packet fixture")
            z.writestr("ATK_Metadata/event.json",json.dumps({"start":1,"end":2}))
        content=b.getvalue()
        def open_range(req,timeout):
            a,end=map(int,re.fullmatch(r"bytes=(\d+)-(\d+)",req.get_header("Range")).groups())
            return Response(content[a:end+1],{"Content-Range":f"bytes {a}-{end}/{len(content)}","ETag":'"fixture"'})
        r=RangeArchive(opener=open_range,budget=100000)
        with ZipFile(r) as z:result=inventory(z)
        self.assertEqual(result["groups"],{"raw_capture":1,"metadata":1})
        self.assertEqual(result["metadata_schema_samples"][0]["fields"],["end","start"])
        self.assertLessEqual(r.transferred,len(content)+1)
    def test_refuse_full_response(self):
        with self.assertRaisesRegex(ValueError,"bounded"):
            RangeArchive(opener=lambda *a,**kw:Response(b"x",{},200))
    def test_path_traversal(self):
        b=io.BytesIO()
        with ZipFile(b,"w") as z:z.writestr("../bad.json","{}")
        with ZipFile(b) as z:
            with self.assertRaisesRegex(ValueError,"Unsafe"):inventory(z)

if __name__=="__main__":unittest.main()
