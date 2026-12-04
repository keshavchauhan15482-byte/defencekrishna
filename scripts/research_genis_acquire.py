"""Bounded acquisition/schema audit of a candidate public research dataset.

No training, live traffic, payload execution, or production state changes.
Only official public archives may be cached; emit aggregate metadata only.
"""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import time
import os
from urllib.request import Request, urlopen
from zipfile import ZipFile

BASE="https://zenodo.org/records/14919237/files/"
FILES=(
    ("0-info.zip","432ada3813f0261ac8b5e371ea4d729e",1024*1024),
    ("2-flows.zip","063b7a2ec6e6b73cc302151d2b3ba6d7",450*1024*1024),
)

def verify_archive(path, expected_md5, limit, expected_sha256=None):
    md5,sha=hashlib.md5(),hashlib.sha256()
    total=0
    with path.open("rb") as f:
        for data in iter(lambda:f.read(1024*1024),b""):
            total+=len(data)
            if total>limit:raise ValueError("Archive exceeds acquisition budget")
            md5.update(data);sha.update(data)
    if md5.hexdigest()!=expected_md5:
        raise ValueError("Published archive checksum mismatch")
    if expected_sha256 is not None and sha.hexdigest()!=expected_sha256:
        raise ValueError("Frozen archive SHA256 mismatch")
    return total,sha.hexdigest()

def acquire(name, expected_md5, limit, folder, *, expected_sha256=None, deadline_seconds=600):
    if Path(name).name!=name or not name.endswith(".zip"):
        raise ValueError("Expected a plain archive filename")
    if not 1<=deadline_seconds<=600:raise ValueError("Invalid acquisition time budget")
    folder.mkdir(parents=True,exist_ok=True)
    path=folder/name
    cache_hit=path.is_file()
    if not cache_hit:
        # Incomplete transfers are never visible as completed archives.
        partial=folder/(name+".partial")
        total=0
        deadline=time.monotonic()+deadline_seconds
        request=Request(BASE+name+"?download=1",headers={"User-Agent":"Krishna-Research-Provenance/1.0"})
        try:
            with urlopen(request,timeout=45) as response,partial.open("xb") as f:
                while True:
                    if time.monotonic()>deadline:
                        raise TimeoutError("Acquisition time budget exceeded")
                    data=response.read(1024*1024)
                    if not data:break
                    total+=len(data)
                    if total>limit:raise ValueError("Archive exceeds acquisition budget")
                    f.write(data)
            verify_archive(partial,expected_md5,limit,expected_sha256)
            os.replace(partial,path)
        finally:
            partial.unlink(missing_ok=True)
    total,sha256=verify_archive(path,expected_md5,limit,expected_sha256)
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
        return dict(file=name,bytes=total,sha256=sha256,cache_hit=cache_hit,published_md5_verified=True,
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
