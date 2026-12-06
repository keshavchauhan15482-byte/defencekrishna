"""Bounded, read-only publisher archive inventory. No packet execution or training."""
import argparse
import collections
import hashlib
import io
import json
import re
from pathlib import PurePosixPath, Path
from urllib.request import Request, urlopen
from zipfile import ZipFile

URL = "https://ss3.scayle.es:443/riubu-1/GICAP/UBUGICAP_AI4SECIOT_v1-2026.zip"
DOI = "10.71486/DYXT-2R24"
BUDGET = 32 * 1024 * 1024
BLOCK = 256 * 1024

class RangeArchive(io.RawIOBase):
    """Seekable ZIP reader; refuses servers that ignore byte ranges."""
    def __init__(self, opener=urlopen, budget=BUDGET):
        self.opener=opener
        self.budget=budget
        self.transferred=0
        self.pos=0
        self.cache={}
        self.validator=None
        with self._request(0,0) as r:
            header=r.headers.get("Content-Range","")
            match=re.fullmatch(r"bytes 0-0/([1-9][0-9]*)",header)
            if r.status!=206 or not match:
                raise ValueError("Publisher does not provide bounded byte ranges")
            self.size=int(match[1])
            self.validator=r.headers.get("ETag")
            if self.validator and self.validator.startswith("W/"):
                self.validator=None
            if not self.validator:
                self.validator=r.headers.get("Last-Modified")
            if not self.validator:
                raise ValueError("No stable publisher version validator")
            self._read_exact(r,1)
    def _request(self,a,b):
        headers={"Range":f"bytes={a}-{b}","Accept-Encoding":"identity","User-Agent":"Garuda-Research-Inventory/1"}
        if self.validator: headers["If-Range"]=self.validator
        r=self.opener(Request(URL,headers=headers),timeout=30)
        if r.geturl()!=URL and r.geturl()!=URL.replace(":443",""):
            r.close()
            raise ValueError("Unexpected archive redirect")
        if r.headers.get("Content-Encoding","identity")!="identity":
            r.close()
            raise ValueError("Unexpected encoding")
        return r
    def _read_exact(self,r,n):
        if n>self.budget-self.transferred:
            raise ValueError("Archive read budget exhausted")
        b=r.read(n+1)
        self.transferred+=len(b)
        if len(b)!=n:
            raise ValueError("Incomplete or oversized range")
        return b
    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self,offset,whence=0):
        pos=offset if whence==0 else self.pos+offset if whence==1 else self.size+offset if whence==2 else -1
        if pos<0: raise ValueError("Invalid seek")
        self.pos=pos
        return pos
    def read(self,n=-1):
        n=max(0,self.size-self.pos) if n is None or n<0 else min(n,max(0,self.size-self.pos))
        if n>self.budget: raise ValueError("Oversized ZIP read")
        out=bytearray()
        while n:
            start=self.pos//BLOCK*BLOCK
            end=min(start+BLOCK,self.size)-1
            if start not in self.cache:
                if end-start+1>self.budget-self.transferred:
                    raise ValueError("Archive read budget exhausted")
                with self._request(start,end) as r:
                    if r.status!=206 or r.headers.get("Content-Range")!=f"bytes {start}-{end}/{self.size}":
                        raise ValueError("Range/version changed")
                    if self.validator not in (r.headers.get("ETag"),r.headers.get("Last-Modified")):
                        raise ValueError("Publisher version changed")
                    self.cache[start]=self._read_exact(r,end-start+1)
            block=self.cache[start]
            offset=self.pos-start
            take=min(n,len(block)-offset)
            if take<=0: raise ValueError("Invalid range")
            out.extend(block[offset:offset+take])
            self.pos+=take;n-=take
        return bytes(out)

def inventory(z):
    members=[m for m in z.infolist() if not m.is_dir()]
    if not members or len(members)>20000: raise ValueError("Unexpected member count")
    if len({m.filename for m in members})!=len(members): raise ValueError("Duplicate archive paths")
    groups=collections.Counter()
    metadata=[]
    for m in members:
        path=PurePosixPath(m.filename)
        if path.is_absolute() or ".." in path.parts or "\\" in m.filename:
            raise ValueError("Unsafe archive path")
        parts=set(path.parts)
        suffix=path.suffix.lower()
        group="raw_capture" if suffix in (".pcap",".pcapng") else "metadata" if parts & {"ATK_Metadata","04_Manifests"} else "other"
        groups[group]+=1
        if group=="metadata" and suffix==".json" and 0<m.file_size<=65536 and len(metadata)<8:
            with z.open(m) as f: raw=f.read(65537)
            if len(raw)>65536: raise ValueError("Metadata exceeds bound")
            doc=json.loads(raw)
            # Report schema keys only, no payloads, addresses, or event instructions.
            row=doc if isinstance(doc,dict) else doc[0] if isinstance(doc,list) and doc and isinstance(doc[0],dict) else {}
            metadata.append({"kind":"manifest" if "04_Manifests" in parts else "event","sha256":hashlib.sha256(raw).hexdigest(),"fields":sorted(map(str,row.keys()))[:100]})
    return {"member_count":len(members),"groups":dict(groups),"metadata_schema_samples":metadata,
            "archive_uncompressed_bytes":sum(m.file_size for m in members)}

def run():
    r=RangeArchive()
    with ZipFile(r) as z: result=inventory(z)
    return {"doi":DOI,"status":"INVENTORY_ONLY","archive_bytes":r.size,
            "publisher_version_validator":r.validator,"downloaded_bytes":r.transferred,
            "full_archive_sha256_verified":False,"reviewed_labels":False,"training_authorized":False,**result}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try: result=run()
    except (OSError,ValueError,RuntimeError) as e:
        result={"doi":DOI,"status":"BLOCKED","reason_type":type(e).__name__,"training_authorized":False}
    with a.output.open("x") as f: json.dump(result,f,indent=2)
    print(json.dumps(result,indent=2))

if __name__=="__main__": main()
