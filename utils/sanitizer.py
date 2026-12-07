"""Syntax-aware deterministic configuration sanitizer for FortiGate and Palo Alto."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
import xml.etree.ElementTree as ET

from parsers.fortigate import FortiGateParser

_SECRET_KEYS_FG = {
    "password",
    "passwd",
    "psksecret",
    "secret",
    "secondary-secret",
    "tertiary-secret",
    "auth-password",
    "priv-password",
    "auth-pwd",
    "priv-pwd",
    "api-key",
    "key",
    "private-key",
    "pre-shared-key",
    "group-password",
    "shared-secret",
    "bindpw",
    "client-secret",
    "token",
    "auth-token",
}

_PEM_KEYS_FG = {"private-key", "certificate", "ca", "crl", "csr"}

_SECRET_TAGS_PA = {
    "phash",
    "password",
    "pre-shared-key",
    "psk",
    "secret",
    "bind-password",
    "private-key",
    "certificate",
    "public-key",
    "community",
    "authpwd",
    "privpwd",
    "api-key",
    "master-key",
    "key",
    "shared-secret",
    "token",
}

_BUILTIN_USERNAMES = {"admin", "root", "guest", "system", "all", "any"}

_ALLOWLIST_DOMAINS = {
    "fortiguard.net",
    "fortinet.com",
    "fortinet.net",
    "paloaltonetworks.com",
    "ntp.org",
    "pool.ntp.org",
    "example.com",
    "example.invalid",
    "localdomain",
    "localhost.localdomain",
}

_BUILTIN_PA_NAMES = {
    "vsys1",
    "shared",
    "global",
    "localhost.localdomain",
    "any",
    "all",
    "none",
    "application-default",
    "trust",
    "untrust",
    "default",
}

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
_FQDN_RE = re.compile(
    r"\b(?:[A-Za-z0-9-]{1,63}\.)+(?:[A-Za-z]{2,24}|local|internal|lan|corp)\b"
)

_DOC_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_DOC_PREFIX_BASES = ("198.51.100", "203.0.113", "192.0.2")


@dataclass
class SanitizeOptions:
    """User-selected sanitization mode and options."""

    mode: str = "secrets_only"  # "secrets_only" | "full_anonymize"
    shift_private_ips: bool = False
    mask_comments: bool = True
    custom_keywords: tuple[str, ...] = ()


@dataclass
class SanitizeResult:
    """Sanitized configuration text, counts, mapping table, and validation status."""

    vendor: str
    mode: str
    sanitized_text: str
    counts: dict[str, int] = field(default_factory=dict)
    mapping: dict[str, dict[str, str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    parser_valid: bool = True


def detect_config_vendor(text: str, filename: str = "") -> str:
    """Detect whether text/filename is a Palo Alto XML or FortiGate CLI configuration."""
    if filename.lower().endswith(".xml"):
        return "Palo Alto"
    head = text.lstrip()
    if head.startswith(("<?xml", "<config")):
        return "Palo Alto"
    return "FortiGate"


def _is_ipv4_netmask(ip_obj: ipaddress.IPv4Address) -> bool:
    """Return True for 0.0.0.0 and valid contiguous-1-bit IPv4 subnet masks."""
    val = int(ip_obj)
    if val == 0:
        return True
    inv = (~val) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def _is_allowlisted_domain(domain: str) -> bool:
    dlow = domain.strip().lower().rstrip(".")
    return any(
        dlow == allowed or dlow.endswith(f".{allowed}")
        for allowed in _ALLOWLIST_DOMAINS
    )


class _DeterministicMapper:
    """Prefix-preserving and deterministic identifier mapper."""

    def __init__(self, options: SanitizeOptions) -> None:
        self.options = options
        self.counts: dict[str, int] = {
            "secrets": 0,
            "certificates": 0,
            "public_ips": 0,
            "private_ips": 0,
            "hostnames": 0,
            "serials": 0,
            "usernames": 0,
            "domains": 0,
            "comments": 0,
            "keywords": 0,
        }
        self.mapping: dict[str, dict[str, str]] = {
            "public_ips": {},
            "private_ips": {},
            "hostnames": {},
            "serials": {},
            "usernames": {},
            "domains": {},
            "keywords": {},
        }
        self._pub_prefix_map: dict[tuple[int, int, int], str] = {}
        self._priv_prefix_map: dict[tuple[int, int, int], str] = {}
        self._sorted_keywords = tuple(
            sorted(
                {kw.strip() for kw in options.custom_keywords if kw and kw.strip()},
                key=len,
                reverse=True,
            )
        )
        for idx, kw in enumerate(self._sorted_keywords, start=1):
            self.mapping["keywords"][kw] = f"ORG-{idx:02d}"

    def map_hostname(self, original: str) -> str:
        orig = original.strip()
        if not orig:
            return orig
        if orig not in self.mapping["hostnames"]:
            idx = len(self.mapping["hostnames"]) + 1
            self.mapping["hostnames"][orig] = f"FW-SANITIZED-{idx:02d}"
        self.counts["hostnames"] += 1
        return self.mapping["hostnames"][orig]

    def map_serial(self, original: str) -> str:
        orig = original.strip()
        if not orig:
            return orig
        if orig not in self.mapping["serials"]:
            m = re.match(r"^(FG[A-Z0-9]{4}|FGT[A-Z0-9]{3})([A-Z0-9]{6,})$", orig, re.IGNORECASE)
            if m:
                prefix = m.group(1).upper()
                suffix_len = len(m.group(2))
                idx = len(self.mapping["serials"]) + 1
                fake = prefix + f"{idx:0{suffix_len}d}"[-suffix_len:]
            else:
                idx = len(self.mapping["serials"]) + 1
                fake = f"0000000000{idx:02d}"[-12:]
            self.mapping["serials"][orig] = fake
        self.counts["serials"] += 1
        return self.mapping["serials"][orig]

    def map_username(self, original: str) -> str:
        orig = original.strip()
        if not orig or orig.lower() in _BUILTIN_USERNAMES:
            return orig
        if orig not in self.mapping["usernames"]:
            idx = len(self.mapping["usernames"]) + 1
            self.mapping["usernames"][orig] = f"user-{idx:02d}"
        self.counts["usernames"] += 1
        return self.mapping["usernames"][orig]

    def apply_keywords(self, text: str) -> str:
        if not self._sorted_keywords or not text:
            return text
        out = text
        for kw in self._sorted_keywords:
            repl = self.mapping["keywords"][kw]
            pattern = re.compile(re.escape(kw), re.IGNORECASE)
            out, n = pattern.subn(repl, out)
            self.counts["keywords"] += n
        return out

    def _next_public_prefix(self, prefix_key: tuple[int, int, int]) -> str:
        if prefix_key not in self._pub_prefix_map:
            idx = len(self._pub_prefix_map)
            if idx < len(_DOC_PREFIX_BASES):
                self._pub_prefix_map[prefix_key] = _DOC_PREFIX_BASES[idx]
            else:
                off = idx - len(_DOC_PREFIX_BASES)
                third = (off % 250) + 1
                second = 18 + (off // 250) % 2
                self._pub_prefix_map[prefix_key] = f"198.{second}.{third}"
        return self._pub_prefix_map[prefix_key]

    def _next_private_prefix(self, prefix_key: tuple[int, int, int]) -> str:
        if prefix_key not in self._priv_prefix_map:
            idx = len(self._priv_prefix_map) + 1
            third = ((idx - 1) % 250) + 1
            second = 240 + ((idx - 1) // 250) % 15
            self._priv_prefix_map[prefix_key] = f"10.{second}.{third}"
        return self._priv_prefix_map[prefix_key]

    def map_ipv4_text(self, text: str) -> str:
        if not text:
            return text

        def _repl(match: re.Match[str]) -> str:
            ip_str = match.group(1)
            cidr = match.group(2)
            parts = ip_str.split(".")
            if any(int(p) > 255 for p in parts):
                return match.group(0)
            if cidr is not None and int(cidr) > 32:
                return match.group(0)

            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ValueError:
                return match.group(0)

            if _is_ipv4_netmask(ip_obj):
                return match.group(0)
            if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                return match.group(0)
            if int(ip_obj) >= int(ipaddress.IPv4Address("224.0.0.0")):
                return match.group(0)

            a, b, c, d = (int(p) for p in parts)
            if ip_obj.is_private:
                if not self.options.shift_private_ips:
                    return match.group(0)
                if ip_str not in self.mapping["private_ips"]:
                    base = self._next_private_prefix((a, b, c))
                    self.mapping["private_ips"][ip_str] = f"{base}.{d}"
                self.counts["private_ips"] += 1
                mapped = self.mapping["private_ips"][ip_str]
                return f"{mapped}/{cidr}" if cidr is not None else mapped

            # Skip CGNAT (100.64.0.0/10) and RFC 5737 doc ranges
            if ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
                return match.group(0)
            if any(ip_obj in net for net in _DOC_NETS):
                return match.group(0)

            if ip_str not in self.mapping["public_ips"]:
                base = self._next_public_prefix((a, b, c))
                self.mapping["public_ips"][ip_str] = f"{base}.{d}"
            self.counts["public_ips"] += 1
            mapped = self.mapping["public_ips"][ip_str]
            return f"{mapped}/{cidr}" if cidr is not None else mapped

        return _IPV4_RE.sub(_repl, text)

    def map_domains_and_emails(self, text: str) -> str:
        if not text:
            return text

        def _email_repl(match: re.Match[str]) -> str:
            full = match.group(0)
            dom = match.group(1)
            if _is_allowlisted_domain(dom):
                return full
            if full not in self.mapping["domains"]:
                idx = len(self.mapping["domains"]) + 1
                self.mapping["domains"][full] = f"user-{idx:02d}@example.invalid"
            self.counts["domains"] += 1
            return self.mapping["domains"][full]

        out = _EMAIL_RE.sub(_email_repl, text)

        def _fqdn_repl(match: re.Match[str]) -> str:
            fqdn = match.group(0)
            if _is_allowlisted_domain(fqdn):
                return fqdn
            if fqdn not in self.mapping["domains"]:
                idx = len(self.mapping["domains"]) + 1
                self.mapping["domains"][fqdn] = f"host-{idx:02d}.corp.example.invalid"
            self.counts["domains"] += 1
            return self.mapping["domains"][fqdn]

        return _FQDN_RE.sub(_fqdn_repl, out)

    def pruned_mapping(self) -> dict[str, dict[str, str]]:
        return {k: v for k, v in self.mapping.items() if v}


def _count_unescaped_quotes(text: str) -> int:
    count = 0
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            count += 1
    return count


def _sanitize_fortigate(text: str, options: SanitizeOptions, mapper: _DeterministicMapper) -> str:
    full = options.mode == "full_anonymize"
    lines = text.splitlines()
    had_trailing_nl = text.endswith("\n")

    out_lines: list[str] = []
    config_stack: list[str] = []
    in_pem_key: str | None = None
    in_pem_indent = ""
    in_multiline_comment = False

    for line in lines:
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]

        # Continue consuming multi-line PEM block
        if in_pem_key is not None:
            if "-----END " in line or (stripped.endswith('"') and not stripped.startswith("-----")):
                out_lines.append(f'{in_pem_indent}set {in_pem_key} "-----REDACTED PEM-----"')
                mapper.counts["certificates"] += 1
                in_pem_key = None
            continue

        # Continue consuming multi-line comment block
        if in_multiline_comment:
            if _count_unescaped_quotes(line) % 2 == 1:
                in_multiline_comment = False
            continue

        # Track config stack
        if stripped.startswith("config "):
            config_stack.append(stripped[7:].strip())
        elif stripped == "end" and config_stack:
            config_stack.pop()

        current_section = config_stack[-1] if config_stack else ""

        # Header lines (#config-version=..., #serial_number=...)
        if stripped.startswith("#"):
            if full and stripped.startswith("#serial_number="):
                sn_val = stripped.split("=", 1)[1].strip()
                masked_sn = mapper.map_serial(sn_val)
                out_lines.append(f"{indent}#serial_number={masked_sn}")
                continue
            if stripped.startswith("#config-version="):
                out_lines.append(line)
                continue
            new_line = line
            if full:
                new_line = mapper.apply_keywords(new_line)
                new_line = mapper.map_ipv4_text(new_line)
                new_line = mapper.map_domains_and_emails(new_line)
            out_lines.append(new_line)
            continue

        # Multi-line PEM start
        pem_m = re.match(r'^(\s*)set\s+(\S+)\s+"-----BEGIN\b', line)
        if pem_m and pem_m.group(2).lower() in _PEM_KEYS_FG:
            key_name = pem_m.group(2)
            # Single-line PEM check
            if "-----END " in line and stripped.endswith('"'):
                out_lines.append(f'{pem_m.group(1)}set {key_name} "-----REDACTED PEM-----"')
                mapper.counts["certificates"] += 1
            else:
                in_pem_key = key_name
                in_pem_indent = pem_m.group(1)
            continue

        # Tier 1: Secret `set <key> ...` lines
        set_m = re.match(r'^(\s*)set\s+(\S+)\s+(.+)$', line)
        if set_m:
            s_indent, key_name, raw_val = set_m.group(1), set_m.group(2), set_m.group(3)
            key_low = key_name.lower()

            if key_low in _SECRET_KEYS_FG or re.match(r"^ENC\s+\S+", raw_val.strip()):
                out_lines.append(f'{s_indent}set {key_name} "<REDACTED>"')
                mapper.counts["secrets"] += 1
                continue

            if current_section == "system snmp community" and key_low == "name":
                out_lines.append(f'{s_indent}set name "snmp-community-01"')
                mapper.counts["secrets"] += 1
                continue

            if full and key_low == "hostname":
                host_val = raw_val.strip().strip('"')
                masked_host = mapper.map_hostname(host_val)
                out_lines.append(f'{s_indent}set hostname "{masked_host}"')
                continue

            if full and key_low == "sn" and current_section in ("system global", ""):
                sn_val = raw_val.strip().strip('"')
                masked_sn = mapper.map_serial(sn_val)
                out_lines.append(f'{s_indent}set sn "{masked_sn}"')
                continue

            if full and options.mask_comments and key_low in ("comment", "comments"):
                out_lines.append(f'{s_indent}set {key_name} "[REDACTED]"')
                mapper.counts["comments"] += 1
                if _count_unescaped_quotes(raw_val) % 2 == 1:
                    in_multiline_comment = True
                continue

        # Tier 3: Admin / local usernames
        if full and current_section in ("system admin", "user local"):
            edit_m = re.match(r'^(\s*)edit\s+"([^"]+)"\s*$', line)
            if edit_m:
                e_indent, uname = edit_m.group(1), edit_m.group(2)
                masked_user = mapper.map_username(uname)
                out_lines.append(f'{e_indent}edit "{masked_user}"')
                continue

        new_line = line
        if full:
            new_line = mapper.apply_keywords(new_line)
            new_line = mapper.map_ipv4_text(new_line)
            new_line = mapper.map_domains_and_emails(new_line)
        out_lines.append(new_line)

    result_text = "\n".join(out_lines)
    if had_trailing_nl:
        result_text += "\n"
    return result_text


def _sanitize_paloalto(text: str, options: SanitizeOptions, mapper: _DeterministicMapper) -> str:
    full = options.mode == "full_anonymize"
    root = ET.fromstring(text)

    # Track admin usernames under mgt-config/users/entry[@name]
    admin_user_entries: set[int] = set()
    for users_el in root.findall(".//mgt-config/users"):
        for entry in users_el.findall("entry"):
            admin_user_entries.add(id(entry))

    for elem in root.iter():
        tag_low = (elem.tag or "").split("}")[-1].lower()

        if full and id(elem) in admin_user_entries:
            uname = elem.get("name", "")
            if uname:
                elem.set("name", mapper.map_username(uname))

        if full and "name" in elem.attrib:
            name_val = elem.attrib["name"]
            if name_val and name_val.lower() not in _BUILTIN_PA_NAMES:
                new_name = mapper.apply_keywords(name_val)
                new_name = mapper.map_ipv4_text(new_name)
                if not _is_allowlisted_domain(new_name):
                    new_name = mapper.map_domains_and_emails(new_name)
                elem.attrib["name"] = new_name

        if elem.text is not None and elem.text.strip():
            txt = elem.text
            if tag_low in _SECRET_TAGS_PA:
                if "-----BEGIN" in txt:
                    elem.text = "-----REDACTED PEM-----"
                    mapper.counts["certificates"] += 1
                else:
                    elem.text = "<REDACTED>"
                    mapper.counts["secrets"] += 1
                continue

            if full:
                if tag_low == "hostname":
                    elem.text = mapper.map_hostname(txt)
                    continue
                if tag_low == "serial":
                    elem.text = mapper.map_serial(txt)
                    continue
                if options.mask_comments and tag_low == "description":
                    elem.text = "[REDACTED]"
                    mapper.counts["comments"] += 1
                    continue

                updated = mapper.apply_keywords(txt)
                updated = mapper.map_ipv4_text(updated)
                updated = mapper.map_domains_and_emails(updated)
                elem.text = updated

    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def _post_verify(
    vendor: str, sanitized_text: str, options: SanitizeOptions, mapper: _DeterministicMapper
) -> tuple[bool, list[str]]:
    warnings: list[str] = []

    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", sanitized_text):
        warnings.append("Private key PEM header still detected in sanitized output.")
    if re.search(r"\bENC\s+[A-Za-z0-9+/=]{16,}", sanitized_text):
        warnings.append("Unredacted FortiGate ENC secret blob detected in sanitized output.")

    if options.mode == "full_anonymize":
        for kw in mapper._sorted_keywords:
            if re.search(re.escape(kw), sanitized_text, re.IGNORECASE):
                warnings.append(f"Custom keyword '{kw}' still appears in sanitized output.")

    parser_valid = True
    try:
        if vendor == "Palo Alto":
            ET.fromstring(sanitized_text)
        else:
            FortiGateParser(sanitized_text)
    except Exception as exc:
        parser_valid = False
        warnings.append(f"Sanitized output parser verification failed: {exc}")

    return parser_valid, warnings


def sanitize_config(
    text: str,
    options: SanitizeOptions,
    *,
    filename: str = "",
    vendor: str | None = None,
) -> SanitizeResult:
    """Sanitize a FortiGate CLI or Palo Alto XML configuration in memory."""
    if options.mode not in ("secrets_only", "full_anonymize"):
        raise ValueError(f"Unsupported sanitize mode: {options.mode}")

    detected_vendor = vendor or detect_config_vendor(text, filename)
    mapper = _DeterministicMapper(options)

    if detected_vendor == "Palo Alto":
        sanitized_text = _sanitize_paloalto(text, options, mapper)
    else:
        sanitized_text = _sanitize_fortigate(text, options, mapper)

    parser_valid, warnings = _post_verify(detected_vendor, sanitized_text, options, mapper)

    return SanitizeResult(
        vendor=detected_vendor,
        mode=options.mode,
        sanitized_text=sanitized_text,
        counts=mapper.counts,
        mapping=mapper.pruned_mapping(),
        warnings=warnings,
        parser_valid=parser_valid,
    )
