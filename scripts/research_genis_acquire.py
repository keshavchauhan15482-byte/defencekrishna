"""Bounded acquisition/schema audit of a candidate public research dataset.

No training, live traffic, payload execution, or production state changes.
Keep raw archives in ephemeral runner storage; emit aggregate metadata only.
"""
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
from urllib.request import Request, urlopen
from zipfile import ZipFile

BASE="https://zenodo.org/records/14919237/files/"
FILES=(
    ("0-info.zip","432ada3813f0261ac8b5e371ea4d729e",1024*1024),
    ("2-flows.zip","063b7a2ec6e6b73cc302151d2b3ba6d7",450*1024*1024),
)

def acquire(name, expected_md5, limit, folder):
    path=folder/name
    md5,sha=hashlib.md5(),hashlib.sha256()
    total=0
    deadline=time.monotonic()+240
    request=Request(BASE+name+"?download=1",headers={"User-Agent":"Krishna-Research-Provenance/1.0"})
    with urlopen(request,timeout=30) as response,path.open("xb") as f:
        while True:
            if time.monotonic()>deadline:
                raise TimeoutError("Acquisition time budget exceeded")
            data=response.read(1024*1024)
            if not data:break
            total+=len(data)
            if total>limit:raise ValueError("Archive exceeds acquisition budget")
            md5.update(data);sha.update(data);f.write(data)
    if md5.hexdigest()!=expected_md5:
        raise ValueError("Published archive checksum mismatch")
    with ZipFile(path) as z:
        files=[m for m in z.infolist() if not m.is_dir()]
        if not files or len(files)>10000:
            raise ValueError("Unexpected archive member count")
        members=[]
        for m in files:
            # Inspect only bounded headers, never extract paths or execute content.
            if m.filename.lower().endswith(".csv"):
                with z.open(m) as raw:
                    line=raw.readline(65537)
                if len(line)>65536:
                    raise ValueError("CSV header exceeds audit bound")
                header=next(csv.reader([line.decode("utf-8-sig")]),[])
                members.append({"name":m.filename,"bytes":m.file_size,
                    "columns":len(header),"header_sha256":hashlib.sha256(line).hexdigest(),
                    "header_fields":header[:200]})
        return dict(file=name,bytes=total,sha256=sha.hexdigest(),published_md5_verified=True,
                    archive_members=len(files),csv_members=len(members),
                    total_uncompressed_bytes=sum(m.file_size for m in files),
                    csv_schema_samples=members[:12])

def main():
    result={"source":"10.5281/zenodo.14919237","scope":"candidate acquisition and schema audit only",
        "independent_qualification":False,"trained":False,"production_changed":False,"archives":[]}
    with tempfile.TemporaryDirectory(prefix="genis-acquisition-") as tmp:
        for name,digest,limit in FILES:
            result["archives"].append(acquire(name,digest,limit,Path(tmp)))
        print(json.dumps(result,indent=2,allow_nan=False),flush=True)
        from research_genis_state import run
        print(json.dumps(run(Path(tmp)/"2-flows.zip"),indent=2,allow_nan=False),flush=True)

if __name__=="__main__":main()
