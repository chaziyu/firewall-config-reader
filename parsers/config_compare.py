"""Offline structural configuration comparison."""
import re
import xml.etree.ElementTree as ET

_SECRET = re.compile(r"password|passwd|secret|private.key|psk|auth.key|community|token|api.key|passphrase", re.I)

def _safe(key, value):
    return "[redacted]" if _SECRET.search(key) and value else value

def _fortigate_statements(text):
    """Tokenize complete CLI statements, preserving quoted multiline values."""
    parts, token = [], []
    quoted = False
    active = False
    escaped = False
    comment = False
    start = line = 1
    for ch in text.replace("\r\n", "\n").replace("\r", "\n"):
        if comment:
            if ch == "\n":
                comment = False
                line += 1
                start = line
            continue
        if escaped:
            if ch in ('"', "\\", " ") or ch == "\n":
                token.append(ch)
            else:
                token.extend(("\\", ch))
            escaped = False
        elif ch == "\\":
            escaped = True
            active = True
        elif ch == '"':
            quoted = not quoted
            active = True
        elif not quoted and ch == "#" and not parts and not active:
            comment = True
        elif not quoted and ch.isspace():
            if active:
                parts.append("".join(token))
                token = []
                active = False
            if ch == "\n":
                if parts:
                    yield parts
                parts = []
                start = line + 1
        else:
            token.append(ch)
            active = True
        if ch == "\n":
            line += 1
    if quoted or escaped:
        raise ValueError(f"Unterminated quoted value or escape in FortiGate statement starting at line {start}.")
    if active:
        parts.append("".join(token))
    if parts:
        yield parts


def _fortigate(raw):
    text = raw.decode("utf-8-sig", errors="strict")
    if not re.search(r"(?m)^\s*config\s+", text):
        raise ValueError("No FortiGate configuration blocks found.")
    stack = []
    records = {}
    orders = {}
    for parts in _fortigate_statements(text):
        cmd = parts[0]
        if cmd in ("config", "edit") and len(parts) > 1:
            stack.append((cmd, " ".join(parts[1:])))
            path = tuple(stack)
            if cmd == "edit":
                records.setdefault(path, {})
                orders.setdefault(path[:-1], []).append(path[-1][1])
        elif cmd in ("next", "end"):
            expected = "edit" if cmd == "next" else "config"
            if not stack or stack[-1][0] != expected:
                raise ValueError("Unbalanced FortiGate configuration blocks.")
            stack.pop()
        elif cmd in ("set", "unset", "append", "unselect") and len(parts) > 1 and stack:
            key = parts[1]
            fields = records.setdefault(tuple(stack), {})
            value = (cmd, *parts[2:])
            if cmd in ("append", "unselect"):
                fields[key] = fields.get(key, ()) + (value,)
            else:
                fields[key] = value
    if stack:
        raise ValueError("Incomplete FortiGate configuration.")
    for path, order in orders.items():
        if "policy" in path[-1][1] or "central-snat" in path[-1][1]:
            records.setdefault(path, {})["@entry-order"] = tuple(order)
    return records

def _palo(raw):
    if re.search(br"<!\s*(DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("XML declarations containing DTDs or entities are not supported.")
    root = ET.fromstring(raw)
    if root.tag != "config":
        raise ValueError("Expected a Palo Alto config XML root.")
    records = {}
    def walk(node, path, depth=0):
        if depth > 100:
            raise ValueError("XML nesting limit exceeded.")
        fields = {}
        if node.attrib:
            fields["@attributes"] = tuple(sorted(node.attrib.items()))
        if node.text and node.text.strip():
            fields["@text"] = node.text.strip()
        members = [c.text.strip() if c.text else "" for c in node if c.tag == "member"]
        if members:
            fields["@members"] = tuple(sorted(members))
        entries = [c.get("name", "") for c in node if c.tag == "entry"]
        if node.tag == "rules" and entries:
            fields["@entry-order"] = tuple(entries)
        if fields or node.tag == "entry" or not len(node):
            records[path] = fields
        seen = {}
        for child in node:
            if child.tag == "member":
                continue
            label = child.tag + ("[" + child.get("name") + "]" if child.get("name") is not None else "")
            seen[label] = seen.get(label, 0) + 1
            if seen[label] > 1:
                label += "#" + str(seen[label])
            walk(child, path + (label,), depth+1)
    walk(root, ("config",))
    return records

def compare(before, after, vendor, include_unchanged=False):
    parse = _palo if vendor == "Palo Alto" else _fortigate
    left, right = parse(before), parse(after)
    rows = []
    for path in sorted(left.keys() | right.keys()):
        a, b = left.get(path), right.get(path)
        label = " / ".join(" ".join(p) if isinstance(p, tuple) else p for p in path)
        keys = sorted((a or {}).keys() | (b or {}).keys())
        for key in keys or ["(entry)"]:
            old, new = (a or {}).get(key), (b or {}).get(key)
            has_old = a is not None and (key in a or not keys)
            has_new = b is not None and (key in b or not keys)
            status = "Added" if not has_old else "Removed" if not has_new else "Unchanged" if old == new else "Modified"
            if status == "Unchanged" and not include_unchanged:
                continue
            def display(value, present):
                if not present:
                    return ""
                if value is None:
                    return "(entry)"
                if vendor == "FortiGate" and key != "@entry-order" and value and isinstance(value[0], str):
                    return _safe(label + "/" + key, value[0] + " " + key + " " + " ".join(repr(v) for v in value[1:]))
                return _safe(label + "/" + key, repr(value))
            rows.append({"Status": status, "Path": label, "Field": key,
                         "Before": display(old, has_old), "After": display(new, has_new)})
    return rows
