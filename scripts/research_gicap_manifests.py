"""Read bounded manifest schemas from the official archive."""
import csv
import hashlib
import io
import json
from pathlib import PurePosixPath
from zipfile import ZipFile
from research_gicap_directory import RemoteZipDirectory,fetch_range

def audit_manifests(fetch=fetch_range):
    results=[]
    total=0
    with RemoteZipDirectory(fetch) as remote,ZipFile(remote) as archive:
        members=[m for m in archive.infolist() if not m.is_dir() and "04_Manifests" in PurePosixPath(m.filename).parts[:-1]]
        if not 1<=len(members)<=12:
            raise ValueError("Unexpected manifest count")
        for m in sorted(members,key=lambda x:x.filename):
            p=PurePosixPath(m.filename)
            if p.is_absolute() or ".." in p.parts or m.file_size>524288 or total+m.file_size>1048576:
                raise ValueError("Manifest budget or path invalid")
            with archive.open(m) as stream:
                raw=stream.read(524289)
            if len(raw)!=m.file_size:
                raise ValueError("Incomplete manifest")
            total+=len(raw)
            info=dict(member=m.filename,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            if p.suffix.lower()==".csv":
                reader=csv.reader(io.StringIO(raw.decode("utf-8-sig")))
                header=next(reader,[])
                if not 1<=len(header)<=256 or any(len(k)>256 for k in header):
                    raise ValueError("Unexpected schema")
                count=0
                bad=0
                for row in reader:
                    count+=1
                    bad+=len(row)!=len(header)
                info.update(columns=header,rows=count,ragged_rows=bad)
            results.append(info)
        return dict(manifests=results,manifest_bytes=total,range_bytes_read=remote.bytes_read,archive_sha256=None,capture_lineage_verified=False,independent_qualification=False,deployment_authorized=False)
if __name__=="__main__":
    print(json.dumps(audit_manifests(),indent=2))
