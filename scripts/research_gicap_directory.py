"""Bounded official GICAP ZIP directory audit, without downloading packet data.

No labels, member contents, raw traffic or model inference. The remote archive
must support HTTP byte ranges and a stable strong ETag. An ETag is not a
cryptographic checksum. Actual acquisition and SHA256 verification remain
necessary before declaring usable evaluation data.
"""
import io
import json
import re
import time
import urllib.request
from collections import Counter
from zipfile import ZipFile

URL="https://ss3.scayle.es:443/riubu-1/GICAP/UBUGICAP_AI4SECIOT_v1-2026.zip"
MAX_READ=8*1024*1024
MAX_REQUESTS=32
CATEGORIES=frozenset(("01_Raw","02_Pcap","03_Flows","ATK_Metadata","04_Manifests","05_Labeled_Flows","06_Datasets"))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Unexpected redirect")
def fetch_range(start,end,etag=None):
    headers={"Range":f"bytes={start}-{end}","Accept-Encoding":"identity"}
    if etag is not None:headers["If-Match"]=etag
    req=urllib.request.Request(URL,headers=headers)
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=15) as response:
        if response.status!=206 or response.headers.get("Content-Encoding","identity")!="identity":
            raise ValueError("Server did not provide an identity byte range")
        m=re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)",response.headers.get("Content-Range",""))
        if not m or tuple(map(int,m.groups()[:2]))!=(start,end):raise ValueError("Unexpected range response")
        total=int(m.group(3))
        tag=response.headers.get("ETag","")
        if not re.fullmatch(r'"[^"\r\n]{1,256}"',tag) or (etag is not None and tag!=etag):
            raise ValueError("Stable strong ETag required")
        data=response.read(end-start+2)
        if len(data)!=end-start+1:raise ValueError("Incomplete or excessive response")
        return data,total,tag

class RemoteZipDirectory(io.RawIOBase):
    def __init__(self,fetch=fetch_range):
        self.fetch=fetch
        self.started=time.monotonic()
        self.pos=0;self.requests=1;self.bytes_read=1
        data,self.size,self.etag=self.fetch(0,0,None)
        if len(data)!=1 or not 22<=self.size<=2**43:raise ValueError("Invalid archive size")
    def seekable(self):return True
    def readable(self):return True
    def tell(self):return self.pos
    def seek(self,offset,whence=0):
        base={0:0,1:self.pos,2:self.size}.get(whence)
        if base is None or base+offset<0:raise ValueError("Invalid seek")
        self.pos=base+offset
        return self.pos
    def read(self,n=-1):
        if self.pos>=self.size:return b""
        n=self.size-self.pos if n<0 else min(n,self.size-self.pos)
        if n==0:return b""
        if self.bytes_read+n>MAX_READ or self.requests>=MAX_REQUESTS or time.monotonic()-self.started>90:
            raise ValueError("Directory audit budget exceeded")
        data,size,tag=self.fetch(self.pos,self.pos+n-1,self.etag)
        if size!=self.size or tag!=self.etag or len(data)!=n:raise ValueError("Archive changed or range incomplete")
        self.pos+=n;self.bytes_read+=n;self.requests+=1
        return data

def audit(fetch=fetch_range):
    with RemoteZipDirectory(fetch) as remote,ZipFile(remote) as archive:
        members=archive.infolist()
        if not 1<=len(members)<=100000:raise ValueError("Unexpected member count")
        counts=Counter();sizes=Counter()
        for m in members:
            if m.is_dir():continue
            parts=m.filename.split("/")
            matches=CATEGORIES.intersection(parts[:-1])
            group=next(iter(matches)) if len(matches)==1 else "other"
            counts[group]+=1;sizes[group]+=m.file_size
        return {"schema":"gicap-directory-audit-v1","source":URL,
            "archive_size_bytes":remote.size,"directory_bytes_read":remote.bytes_read,
            "range_requests":remote.requests,"categories":dict(counts),
            "category_uncompressed_bytes":dict(sizes),"archive_sha256":None,
            "member_content_read":False,"lineage_verified":False,
            "qualification_authorized":False,"deployment_authorized":False}

if __name__=="__main__":print(json.dumps(audit(),indent=2,sort_keys=True))
