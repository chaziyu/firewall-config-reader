"""Bounded, offline search over extracted TSF files."""
from collections import deque
from pathlib import Path
import re

MAX_BYTES = 256 * 1024 * 1024
MAX_LINE = 65536
MAX_RESULTS = 1000

def search(state, query, mode="Any keyword", scope="All files", path_filter="", context=5):
    terms = [query.strip().casefold()] if mode == "Exact phrase" else [x.strip().casefold() for x in query.split(",") if x.strip()]
    if not terms or not terms[0]:
        return [], {}
    def matches(text):
        text = text.casefold()
        return (all if mode == "All keywords" else any)(t in text for t in terms)
    root = Path(state.session_root).resolve()
    rows = []
    stats = dict(files=0, bytes=0, skipped=0, limited=False, long_lines=0)
    entries = sorted(state.file_index.values(), key=lambda e: (not e.name.lower().startswith("techsupport"), e.rel_path))
    for entry in entries:
        if path_filter.casefold() not in entry.rel_path.casefold():
            continue
        if scope == "Filename and path":
            if matches(entry.rel_path):
                rows.append(dict(File=entry.rel_path, Line=0, Text=entry.name, Context=""))
            if len(rows) >= MAX_RESULTS:
                stats["limited"] = True
                break
            continue
        try:
            path = Path(entry.abs_path).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                stats["skipped"] += 1
                continue
            with path.open("rb") as f:
                sample = f.read(8192)
                if b"\x00" in sample or (sample and sum(b < 9 or 13 < b < 32 for b in sample)/len(sample) > .1):
                    stats["skipped"] += 1
                    continue
                f.seek(0)
                stats["files"] += 1
                before = deque(maxlen=context)
                pending = []
                n = 0
                while True:
                    remaining = MAX_BYTES - stats["bytes"]
                    if remaining <= 0:
                        stats["limited"] = True
                        break
                    raw = f.readline(min(MAX_LINE, remaining))
                    if not raw:
                        break
                    stats["bytes"] += len(raw)
                    n += 1
                    if not raw.endswith(b"\n") and len(raw) == MAX_LINE:
                        stats["long_lines"] += 1
                        while raw and not raw.endswith(b"\n") and stats["bytes"] < MAX_BYTES:
                            raw = f.readline(min(MAX_LINE, MAX_BYTES-stats["bytes"]))
                            stats["bytes"] += len(raw)
                        before.clear()
                        pending.clear()
                        continue
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    excerpt = f"{n}: {line[:2000]}"
                    for record, end in pending:
                        record["Context"] += "\n" + excerpt
                    pending = [(record,end) for record,end in pending if n < end]
                    if len(rows) < MAX_RESULTS and matches(line):
                        record = dict(File=entry.rel_path, Line=n, Text=line[:4000], Context="\n".join([*before, excerpt]))
                        rows.append(record)
                        if context: pending.append((record,n+context))
                    before.append(excerpt)
                    if len(rows) >= MAX_RESULTS and not pending:
                        stats["limited"] = True
                        break
        except OSError:
            stats["skipped"] += 1
        if stats["limited"] or len(rows) >= MAX_RESULTS:
            stats["limited"] = True
            break
    return rows, stats
