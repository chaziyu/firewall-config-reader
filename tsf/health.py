"""Bounded, command-aware offline diagnostic snapshot reader."""
import re
from pathlib import Path

MAX_FILE = 20 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
COMMAND = re.compile(r"^\s*>\s+(.+?)\s*$")
RULES = {"Model":"model", "Hostname":"hostname", "PAN-OS version":"sw-version",
         "Uptime":"uptime", "Device certificate":"device-certificate-status"}
SECTIONS = ("show system info", "show system disk-space", "show system resources",
            "show running resource-monitor", "show high-availability all",
            "show high-availability state-synchronization", "show system environmentals",
            "show chassis-ready", "show session info", "show system software status")

def severity(pct, warn=70, critical=90):
    return "Critical" if pct >= critical else "Warning" if pct >= warn else "Healthy"

def parse_lines(lines, source, initial=""):
    command = initial
    local = False
    group = False
    for n, line in enumerate(lines, 1):
        heading = COMMAND.match(line)
        if heading:
            command = " ".join(heading.group(1).lower().split())
            local = group = False
            continue
        def row(metric, value, status="Observed"):
            return dict(Metric=metric, Value=str(value), Status=status, Source=source,
                        Line=n, Command=command, Evidence=line.strip()[:500])
        def percent(metric, value, warn=70):
            pct = float(value)
            if 0 <= pct <= 100:
                return row(metric, f"{pct:g}%", severity(pct, warn))
        if command == "show system info":
            key, sep, value = line.partition(":")
            if sep and value.strip():
                for metric, field in RULES.items():
                    if key.strip().lower() == field:
                        yield row(metric, value.strip()[:200])
        elif command == "show system disk-space":
            m = re.match(r"^\s*\S+\s+\S+\s+\S+\s+\S+\s+(\d{1,3})%\s+(/\S*)\s*$", line)
            if m:
                result = percent("Disk " + m[2], m[1], 80)
                if result: yield result
        elif command == "show system resources":
            m = re.search(r"(\d+(?:\.\d+)?)\s*id(?:le)?(?:\s*,|\s*$)", line, re.I)
            if m and "cpu" in line.lower() and 0 <= float(m[1]) <= 100:
                yield percent("MP CPU busy (snapshot)", round(100-float(m[1]), 1))
            m = re.match(r"\s*memory (?:utilization|usage)\s*:\s*(\d+(?:\.\d+)?)\s*%", line, re.I)
            if m:
                result = percent("Memory utilization", m[1], 80)
                if result: yield result
        elif command == "show running resource-monitor":
            if "CPU load sampling by group:" in line:
                group = True
                continue
            if "CPU load (%)" in line or "Resource utilization" in line:
                group = False
            if group:
                m = re.fullmatch(r"\s*([\w-]+)\s*:\s*(\d+)%\s*", line)
                if m:
                    result = percent("DP CPU / " + m[1], m[2])
                    if result: yield result
        elif command == "show high-availability all":
            if "Local Information:" in line: local = True
            if "Peer Information:" in line: local = False
            m = re.match(r"\s*Running Configuration:\s*(.+)", line, re.I)
            if m:
                yield row("HA configuration synchronization", m[1], "Healthy" if m[1].strip().lower()=="synchronized" else "Warning")
            m = re.match(r"\s*State:\s*(.+)", line)
            if local and m:
                yield row("Local HA state", m[1])
        elif command == "show high-availability state-synchronization":
            m = re.match(r"\s*State Synchronization Status:\s*(.+)", line)
            if m:
                yield row("HA state synchronization", m[1], "Healthy" if m[1].strip().lower()=="complete" else "Warning")
        elif command == "show system environmentals":
            m = re.match(r"\s*\S+\s+(.+?)\s+(True|False)\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s*$", line)
            if m:
                temp, low, high = map(float, m.group(3,4,5))
                yield row("Temperature / "+m[1], f"{temp:g} C (range {low:g}–{high:g} C)", "Critical" if m[2]=="True" or not low <= temp <= high else "Healthy")
        elif command == "show chassis-ready" and line.strip().lower() in ("yes","no"):
            yield row("Chassis ready", line.strip(), "Healthy" if line.strip().lower()=="yes" else "Warning")
        elif command == "show session info":
            m = re.match(r"\s*Session table utilization:\s*(\d+)%", line)
            if m:
                result = percent("Session utilization", m[1])
                if result: yield result
            m = re.match(r"\s*(Packet rate|Throughput|New connection establish rate):\s*(.+)", line)
            if m: yield row(m[1], m[2])
        elif command == "show system software status":
            m = re.match(r"\s*Process\s+(\S+)\s+(running|stopped|failed|exited|down)\b", line, re.I)
            if m and m[2].lower() != "running":
                yield row("Process / "+m[1], m[2], "Warning")

def analyze(state):
    root = Path(state.session_root).resolve()
    observations = {}
    scanned = skipped = consumed = 0
    for entry in sorted(state.file_index.values(), key=lambda e: e.rel_path):
        name = entry.name.lower().replace("_", "-")
        initial = next((s for s in SECTIONS if s[5:].replace(" ", "-") in name), "")
        if name in ("df", "df.txt", "df-h.txt"): initial = "show system disk-space"
        if not initial and not name.startswith("techsupport"):
            continue
        try:
            path = Path(entry.abs_path).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                skipped += 1
                continue
            size = path.stat().st_size
            if size > MAX_FILE or consumed + size > MAX_TOTAL or scanned >= 100:
                skipped += 1
                continue
            consumed += size
            with path.open("rb") as f:
                if b"\x00" in f.read(4096):
                    skipped += 1
                    continue
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for record in parse_lines(f, entry.rel_path, initial):
                    bucket = observations.setdefault(record["Metric"], [])
                    if len(bucket) < 20 and not any(x["Value"] == record["Value"] for x in bucket):
                        bucket.append(record)
            scanned += 1
        except OSError:
            skipped += 1
    rows = []
    expected = [*RULES, "MP CPU busy (snapshot)", "Memory utilization",
                "HA configuration synchronization", "HA state synchronization",
                "Local HA state", "Chassis ready", "Session utilization"]
    for metric in expected:
        if metric not in observations:
            rows.append(dict(Metric=metric, Value="Unknown", Status="Unknown", Source="", Line=None, Command="", Evidence=""))
    for metric, values in observations.items():
        if len(values)>1:
            for value in values:
                value["Status"] += " (multiple observations)"
        rows.extend(values)
    for prefix in ("Disk ", "DP CPU / ", "Temperature / "):
        if not any(k.startswith(prefix) for k in observations):
            rows.append(dict(Metric=prefix.strip(" /"), Value="Unknown", Status="Unknown", Source="", Line=None, Command="", Evidence=""))
    return rows, scanned, skipped
