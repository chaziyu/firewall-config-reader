"""Read selected diagnostic text members without extracting to disk."""
import zipfile
import tarfile
from pathlib import PurePosixPath
from tsf.readable_logs import scan

MAX_BYTES=32*1024*1024
MAX_ROWS=50000
def eligible(name):
    p=PurePosixPath(name)
    return not p.is_absolute() and '..' not in p.parts and (
        p.suffix.lower() in ('.txt','.log','.csv','.out') or
        p.name.lower().startswith(('pangps','pangpa','forticlient')))
def bundle(stream,name):
    rows=[]; limited=False; budget=MAX_BYTES
    def read(member,size,opener):
        nonlocal budget,limited
        if not eligible(member): return
        if size>budget or len(rows)>=MAX_ROWS:
            limited=True; return
        budget-=size
        with opener() as f:
            batch,partial=scan(f,member,max_bytes=size,max_rows=MAX_ROWS-len(rows))
        rows.extend(batch); limited|=partial
    if name.lower().endswith('.zip'):
        with zipfile.ZipFile(stream) as z:
            for i,m in enumerate(z.infolist()):
                if i>=2000: limited=True; break
                if not m.is_dir() and not m.flag_bits&1:
                    read(m.filename,m.file_size,lambda:z.open(m))
    else:
        with tarfile.open(fileobj=stream,mode='r|*') as t:
            expanded=0
            for i,m in enumerate(t):
                expanded+=m.size
                if i>=2000 or expanded>MAX_BYTES: limited=True; break
                if m.isfile(): read(m.name,m.size,lambda:t.extractfile(m))
    return rows,limited
