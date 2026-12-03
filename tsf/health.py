"""Bounded, evidence-based offline diagnostic snapshot reader."""
import re
from pathlib import Path

RULES = {
    "Model": r"^\s*model:\s*([A-Za-z0-9_.-]+)\s*$",
    "Hostname": r"^\s*hostname:\s*([A-Za-z0-9_.-]+)\s*$",
    "PAN-OS version": r"^\s*sw-version:\s*([A-Za-z0-9_.-]+)\s*$",
    "Uptime": r"^\s*uptime:\s*([0-9][0-9a-zA-Z ,:.()-]{0,100})\s*$",
}
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 24 * 1024 * 1024

def analyze(state):
    root = Path(state.session_root).resolve()
    observations = {}
    disks = []
    scanned = skipped = consumed = 0
    for entry in sorted(state.file_index.values(), key=lambda e: e.rel_path):
        name = entry.name.lower().replace("_", "-")
        system = "system-info" in name or "system info" in name
        disk = "disk-space" in name or "disk space" in name or name in ("df", "df.txt", "df-h.txt")
        resource = "resource" in name and ("system" in name or "monitor" in name)
        ha = "high-availability" in name or "high availability" in name
        if not (system or disk or resource or ha):
            continue
        try:
            path = Path(entry.abs_path).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                skipped += 1
                continue
            if path.stat().st_size > MAX_FILE or consumed + path.stat().st_size > MAX_TOTAL or scanned >= 100:
                skipped += 1
                continue
            with path.open("rb") as f:
                raw = f.read(MAX_FILE + 1)
            consumed += len(raw)
            if len(raw) > MAX_FILE or b"\x00" in raw:
                skipped += 1
                continue
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            skipped += 1
            continue
        scanned += 1
        for n, line in enumerate(text.splitlines(), 1):
            def add(metric, value, status="Observed"):
                record = {"Metric":metric,"Value":value,"Status":status,"Source":entry.rel_path,"Line":n}
                bucket = observations.setdefault(metric, [])
                if len(bucket) < 20 and not any(x["Value"] == value for x in bucket):
                    bucket.append(record)
            if system:
                for metric, pattern in RULES.items():
                    m = re.match(pattern, line, re.I)
                    if m:
                        add(metric, m.group(1))
            if disk:
                m = re.match(r"^\s*\S+\s+\S+\s+\S+\s+\S+\s+(\d{1,3})%\s+(/\S*)\s*$", line)
                if m and int(m.group(1)) <= 100 and len(disks) < 100:
                    pct = int(m.group(1))
                    disks.append({"Metric":"Disk "+m.group(2)[:150],"Value":f"{pct}%","Status":"Review" if pct >= 80 else "Observed","Source":entry.rel_path,"Line":n})
            if resource:
                m = re.search(r"(?i)(\d+(?:\.\d+)?)\s*id(?:le)?(?:\s*,|\s*$)", line)
                if m and "cpu" in line.lower() and 0 <= float(m.group(1)) <= 100:
                    add("CPU busy (snapshot)", f"{100-float(m.group(1)):.1f}%")
                m = re.match(r"(?i)^\s*(?:memory utilization|memory usage)\s*:\s*(\d+(?:\.\d+)?)\s*%\s*$",line)
                if m and float(m.group(1)) <= 100:
                    add("Memory utilization", m.group(1)+"%")
            if ha:
                m = re.match(r"(?i)^\s*(?:running configuration synchronization|configuration synchronization)\s*:\s*(synchronized|not synchronized|out of sync)\s*$",line)
                if m:
                    add("HA configuration synchronization",m.group(1),"Observed" if m.group(1).lower()=="synchronized" else "Review")
    rows = []
    for metric in [*RULES,"CPU busy (snapshot)","Memory utilization","HA configuration synchronization"]:
        values = observations.get(metric, [])
        if not values:
            rows.append({"Metric":metric,"Value":"Unknown","Status":"Unknown","Source":"","Line":None})
        else:
            if len(values)>1:
                for value in values:
                    value["Status"]="Multiple observations"
            rows.extend(values)
    rows.extend(disks or [{"Metric":"Disk utilization","Value":"Unknown","Status":"Unknown","Source":"","Line":None}])
    return rows, scanned, skipped
