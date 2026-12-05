"""Unified firewall configuration audit engine (object usage & tiered policy risk)."""

from __future__ import annotations

from dataclasses import dataclass
import re

from parsers.models import AddressObject, ConfigBundle, PolicyRule, ServiceObject

_SKIP_OBJECT_TOKENS = {
    "",
    "-",
    "all",
    "any",
    "none",
    "application-default",
}

_ANY_ADDR_TOKENS = {"all", "any", "0.0.0.0/0", "::/0"}
_ANY_SVC_TOKENS = {"all", "any"}

_WAN_ZONE_RE = re.compile(
    r"(?:^|[-_\s.])(wan\d*|untrust|internet|outside|external|ext|isp)(?:$|[-_\s.])",
    re.IGNORECASE,
)

_HIGH_RISK_SERVICE_TOKENS = {
    "rdp",
    "ms-rdp",
    "ssh",
    "telnet",
    "smb",
    "cifs",
    "ftp",
    "winrm",
    "mysql",
    "ms-sql",
    "mssql",
    "postgres",
    "postgresql",
    "oracle",
    "ldap",
    "snmp",
    "vnc",
}

_HIGH_RISK_PORTS = {
    "21",
    "22",
    "23",
    "161",
    "389",
    "445",
    "1433",
    "1521",
    "3306",
    "3389",
    "5432",
    "5900",
    "5985",
    "5986",
}

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class PolicyRiskFinding:
    """Single policy risk or compliance finding."""

    severity: str  # "high" | "medium" | "low"
    rule_code: str
    scope: str
    rule_id: str
    rule_name: str
    summary: str
    recommendation: str
    src_zones: str
    dst_zones: str
    src_addrs: str
    dst_addrs: str
    services: str
    action: str


@dataclass
class ObjectUsageEntry:
    """Usage breakdown for a single defined address or service object."""

    scope: str
    kind: str  # "Address" | "Service"
    name: str
    obj_type: str
    value_or_members: str
    direct_refs: int
    indirect_refs: int
    status: str  # "Used" | "Orphan"
    referenced_by: str
    comment: str


@dataclass
class ObjectUsageReport:
    """Aggregated object reference analysis including orphans and detected cycles."""

    entries: list[ObjectUsageEntry]
    orphan_addresses: list[ObjectUsageEntry]
    orphan_services: list[ObjectUsageEntry]
    cycles: list[str]


@dataclass
class ConfigAuditReport:
    """Complete configuration audit result for UI rendering and Excel export."""

    vendor: str
    hostname: str
    summary: dict[str, int | str]
    policy_risks: list[PolicyRiskFinding]
    object_usage: ObjectUsageReport


def _resolve_key(
    index: dict[tuple[str, str], object], scope: str, name: str
) -> tuple[str, str] | None:
    if (scope, name) in index:
        return (scope, name)
    for fallback_scope in ("shared", "global"):
        if (fallback_scope, name) in index:
            return (fallback_scope, name)
    return None


def _is_skip_token(token: str) -> bool:
    return token.strip().lower() in _SKIP_OBJECT_TOKENS


def analyze_object_usage(bundle: ConfigBundle) -> ObjectUsageReport:
    """Build directed group reference graph and detect orphan objects and cycles."""
    addr_index: dict[tuple[str, str], AddressObject] = {
        (obj.scope, obj.name): obj for obj in bundle.addresses
    }
    svc_index: dict[tuple[str, str], ServiceObject] = {
        (obj.scope, obj.name): obj for obj in bundle.services
    }

    direct_refs: dict[tuple[str, str, str], list[str]] = {}
    indirect_refs: dict[tuple[str, str, str], list[str]] = {}
    cycles_seen: set[str] = set()
    cycles: list[str] = []

    def _record_cycle(path_names: list[str]) -> None:
        text = " -> ".join(path_names)
        if text not in cycles_seen:
            cycles_seen.add(text)
            cycles.append(text)

    def _expand_group(
        kind: str,
        index: dict[tuple[str, str], AddressObject | ServiceObject],
        start_key: tuple[str, str],
        root_label: str,
    ) -> None:
        visited_from_root: set[tuple[str, str]] = set()

        def _dfs(curr_key: tuple[str, str], path: list[str], ancestors: set[tuple[str, str]]) -> None:
            obj = index.get(curr_key)
            if obj is None or not obj.members:
                return
            for member_name in obj.members:
                if _is_skip_token(member_name):
                    continue
                m_key = _resolve_key(index, curr_key[0], member_name)
                if m_key is None:
                    continue
                if m_key in ancestors:
                    _record_cycle(path + [m_key[1]])
                    continue
                if m_key in visited_from_root:
                    continue
                visited_from_root.add(m_key)
                chain = " -> ".join(path)
                indirect_refs.setdefault((kind, m_key[0], m_key[1]), []).append(
                    f"via {chain} ({root_label})"
                )
                _dfs(m_key, path + [m_key[1]], ancestors | {m_key})

        _dfs(start_key, [start_key[1]], {start_key})

    # Collect root references from firewall policies
    for pol in bundle.policies:
        disabled_suffix = ", disabled" if not pol.enabled else ""
        pol_label = f"Policy #{pol.rule_id} ({pol.name}{disabled_suffix})"
        for field_name, tokens in (
            ("srcaddr", pol.src_addrs),
            ("dstaddr", pol.dst_addrs),
        ):
            for tok in tokens:
                if _is_skip_token(tok):
                    continue
                resolved = _resolve_key(addr_index, pol.scope, tok)
                if resolved is None:
                    continue
                direct_refs.setdefault(("address", resolved[0], resolved[1]), []).append(
                    f"{pol_label} [{field_name}]"
                )
                _expand_group("address", addr_index, resolved, pol_label)

        for tok in pol.services:
            if _is_skip_token(tok):
                continue
            resolved = _resolve_key(svc_index, pol.scope, tok)
            if resolved is None:
                continue
            direct_refs.setdefault(("service", resolved[0], resolved[1]), []).append(
                f"{pol_label} [service]"
            )
            _expand_group("service", svc_index, resolved, pol_label)

    # Collect root references from non-policy sections (NAT, VIP, Local-In, VPN, PBF, SD-WAN, etc.)
    for ref in bundle.extra_references:
        if _is_skip_token(ref.obj_name):
            continue
        index = addr_index if ref.obj_kind == "address" else svc_index
        resolved = _resolve_key(index, ref.scope, ref.obj_name)
        if resolved is None:
            continue
        src_label = f"{ref.source_type} ({ref.source_name})"
        direct_refs.setdefault((ref.obj_kind, resolved[0], resolved[1]), []).append(
            f"{src_label} [{ref.field}]"
        )
        _expand_group(ref.obj_kind, index, resolved, src_label)

    # Also detect structural cycles among unreferenced groups without marking them used
    for kind, index in (("address", addr_index), ("service", svc_index)):
        for key, obj in index.items():
            if not obj.members:
                continue

            def _scan_cycle(curr: tuple[str, str], path: list[str], ancestors: set[tuple[str, str]], seen_local: set[tuple[str, str]]) -> None:
                c_obj = index.get(curr)
                if c_obj is None or not c_obj.members:
                    return
                for member_name in c_obj.members:
                    if _is_skip_token(member_name):
                        continue
                    m_key = _resolve_key(index, curr[0], member_name)
                    if m_key is None:
                        continue
                    if m_key in ancestors:
                        _record_cycle(path + [m_key[1]])
                        continue
                    if m_key in seen_local:
                        continue
                    seen_local.add(m_key)
                    _scan_cycle(m_key, path + [m_key[1]], ancestors | {m_key}, seen_local)

            _scan_cycle(key, [key[1]], {key}, {key})

    entries: list[ObjectUsageEntry] = []
    orphan_addresses: list[ObjectUsageEntry] = []
    orphan_services: list[ObjectUsageEntry] = []

    def _dedup_refs(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    for obj in bundle.addresses:
        d_list = _dedup_refs(direct_refs.get(("address", obj.scope, obj.name), []))
        i_list = _dedup_refs(indirect_refs.get(("address", obj.scope, obj.name), []))
        status = "Used" if (d_list or i_list) else "Orphan"
        val_disp = ", ".join(obj.members) if obj.members else (obj.value or "-")
        refs_disp = "; ".join(d_list + i_list) if (d_list or i_list) else "-"
        entry = ObjectUsageEntry(
            scope=obj.scope,
            kind="Address",
            name=obj.name,
            obj_type=obj.obj_type,
            value_or_members=val_disp,
            direct_refs=len(d_list),
            indirect_refs=len(i_list),
            status=status,
            referenced_by=refs_disp,
            comment=obj.comment or "-",
        )
        entries.append(entry)
        if status == "Orphan":
            orphan_addresses.append(entry)

    for obj in bundle.services:
        d_list = _dedup_refs(direct_refs.get(("service", obj.scope, obj.name), []))
        i_list = _dedup_refs(indirect_refs.get(("service", obj.scope, obj.name), []))
        status = "Used" if (d_list or i_list) else "Orphan"
        if obj.members:
            val_disp = ", ".join(obj.members)
        else:
            val_disp = f"{obj.protocol} {obj.ports}".strip() if (obj.protocol or obj.ports) else "-"
        refs_disp = "; ".join(d_list + i_list) if (d_list or i_list) else "-"
        entry = ObjectUsageEntry(
            scope=obj.scope,
            kind="Service",
            name=obj.name,
            obj_type=obj.obj_type,
            value_or_members=val_disp,
            direct_refs=len(d_list),
            indirect_refs=len(i_list),
            status=status,
            referenced_by=refs_disp,
            comment=obj.comment or "-",
        )
        entries.append(entry)
        if status == "Orphan":
            orphan_services.append(entry)

    return ObjectUsageReport(
        entries=entries,
        orphan_addresses=orphan_addresses,
        orphan_services=orphan_services,
        cycles=cycles,
    )


def _is_allow(action: str) -> bool:
    return action.strip().lower() in {"accept", "allow"}


def _is_any_addr(addrs: tuple[str, ...]) -> bool:
    return any(tok.strip().lower() in _ANY_ADDR_TOKENS for tok in addrs if tok)


def _is_any_svc(svcs: tuple[str, ...]) -> bool:
    return any(tok.strip().lower() in _ANY_SVC_TOKENS for tok in svcs if tok)


def _is_wan_zone(scope: str, zone: str, wan_set: set[tuple[str, str]]) -> bool:
    zlow = zone.strip().lower()
    if not zlow:
        return False
    if (scope, zlow) in wan_set:
        return True
    return bool(_WAN_ZONE_RE.search(zlow))


def _service_is_high_risk(
    svc_name: str,
    scope: str,
    svc_index: dict[tuple[str, str], ServiceObject],
    visited: set[tuple[str, str]] | None = None,
) -> bool:
    low = svc_name.strip().lower()
    if not low:
        return False
    tokens = {t for t in re.split(r"[^a-z0-9]+", low) if t}
    if low in _HIGH_RISK_SERVICE_TOKENS or bool(tokens & _HIGH_RISK_SERVICE_TOKENS):
        return True
    if any(tok in low for tok in ("rdp", "telnet", "winrm", "mssql", "ms-sql", "mysql", "postgres", "vnc")):
        return True

    key = _resolve_key(svc_index, scope, svc_name)
    if key is not None:
        seen = visited if visited is not None else set()
        if key in seen:
            return False
        seen.add(key)
        svc_obj = svc_index[key]
        port_tokens = set(re.findall(r"\b\d{1,5}\b", svc_obj.ports or ""))
        if port_tokens & _HIGH_RISK_PORTS:
            return True
        for member in svc_obj.members:
            if _service_is_high_risk(member, key[0], svc_index, seen):
                return True
    return False


def analyze_policy_risks(bundle: ConfigBundle) -> list[PolicyRiskFinding]:
    """Evaluate tiered security and hygiene findings for normalized PolicyRule items."""
    svc_index: dict[tuple[str, str], ServiceObject] = {
        (obj.scope, obj.name): obj for obj in bundle.services
    }
    findings: list[PolicyRiskFinding] = []

    for rule in bundle.policies:
        src_z = ", ".join(rule.src_zones) or "-"
        dst_z = ", ".join(rule.dst_zones) or "-"
        src_a = ("! " if rule.src_negate else "") + (", ".join(rule.src_addrs) or "-")
        dst_a = ("! " if rule.dst_negate else "") + (", ".join(rule.dst_addrs) or "-")
        svcs = ", ".join(rule.services) or "-"
        action_disp = rule.action.upper() if rule.action else "-"

        def _add(severity: str, rule_code: str, summary: str, recommendation: str) -> None:
            findings.append(
                PolicyRiskFinding(
                    severity=severity,
                    rule_code=rule_code,
                    scope=rule.scope,
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    summary=summary,
                    recommendation=recommendation,
                    src_zones=src_z,
                    dst_zones=dst_z,
                    src_addrs=src_a,
                    dst_addrs=dst_a,
                    services=svcs,
                    action=action_disp,
                )
            )

        if not rule.enabled:
            _add(
                "medium",
                "DISABLED_POLICY",
                "Disabled policy — cleanup candidate",
                "Review whether this disabled rule is still needed; remove stale rules during maintenance.",
            )
            continue

        if not _is_allow(rule.action):
            continue

        any_src = not rule.src_negate and _is_any_addr(rule.src_addrs)
        any_dst = not rule.dst_negate and _is_any_addr(rule.dst_addrs)
        any_svc = _is_any_svc(rule.services)
        any_app = (not rule.applications) or _is_any_svc(rule.applications)

        is_any_any_allow = any_src and any_dst and any_svc and any_app
        if is_any_any_allow:
            _add(
                "high",
                "ANY_ANY_ALLOW",
                "Unrestricted any-to-any allow policy (Source=ALL, Destination=ALL, Service=ALL)",
                "Restrict source, destination, and service/application to least-privilege objects.",
            )

        has_wan_src = any(_is_wan_zone(rule.scope, z, bundle.wan_interfaces) for z in rule.src_zones)
        has_non_wan_dst = any(
            not _is_wan_zone(rule.scope, z, bundle.wan_interfaces) for z in rule.dst_zones
        )
        inbound_wan_to_internal = has_wan_src and has_non_wan_dst
        high_risk_svc = any(
            _service_is_high_risk(s, rule.scope, svc_index) for s in rule.services
        ) or any(
            _service_is_high_risk(a, rule.scope, svc_index) for a in rule.applications
        )

        is_inbound_permissive = (
            (not is_any_any_allow)
            and inbound_wan_to_internal
            and (any_svc or high_risk_svc or (any_src and any_dst))
        )
        if is_inbound_permissive:
            _add(
                "high",
                "INBOUND_WAN_PERMISSIVE",
                "Inbound WAN/Untrust rule permits broad or high-risk administrative/database services",
                "Restrict inbound access via VPN/ZTNA, narrow source IPs, and avoid exposing high-risk ports.",
            )

        if rule.log_enabled is False:
            _add(
                "medium",
                "LOGGING_DISABLED",
                "Traffic logging is disabled on an active allow policy",
                "Enable policy traffic logging (logtraffic all/utm or log-end) for audit visibility.",
            )

        if (not rule.has_security_profile) and (any_dst or any_svc or inbound_wan_to_internal):
            _add(
                "medium",
                "NO_SECURITY_PROFILE",
                "Permissive or inbound allow policy has no UTM / Security Profile attached",
                "Attach an IPS/AV/Web/App security profile or profile group to inspect allowed traffic.",
            )

        if any_svc and not is_any_any_allow and not is_inbound_permissive:
            _add(
                "low",
                "BROAD_SERVICE_ALL",
                "Policy permits Service=ALL/any",
                "Replace ALL/any service with explicit required service/port objects where possible.",
            )

    def _sort_key(item: PolicyRiskFinding) -> tuple[int, str, int, str]:
        rid_num = int(item.rule_id) if item.rule_id.isdigit() else 999999
        return (_SEVERITY_ORDER.get(item.severity, 9), item.scope, rid_num, item.rule_id)

    findings.sort(key=_sort_key)
    return findings


def run_config_audit(bundle: ConfigBundle) -> ConfigAuditReport:
    """Run full policy risk and object usage audit on a ConfigBundle."""
    risks = analyze_policy_risks(bundle)
    usage = analyze_object_usage(bundle)

    total_policies = len(bundle.policies)
    enabled_policies = sum(1 for p in bundle.policies if p.enabled)
    disabled_policies = total_policies - enabled_policies

    high_cnt = sum(1 for r in risks if r.severity == "high")
    med_cnt = sum(1 for r in risks if r.severity == "medium")
    low_cnt = sum(1 for r in risks if r.severity == "low")

    summary: dict[str, int | str] = {
        "hostname": bundle.hostname,
        "vendor": "FortiGate" if bundle.vendor == "fortigate" else "Palo Alto",
        "total_policies": total_policies,
        "enabled_policies": enabled_policies,
        "disabled_policies": disabled_policies,
        "high_risks": high_cnt,
        "medium_risks": med_cnt,
        "low_risks": low_cnt,
        "total_addresses": len(bundle.addresses),
        "orphan_addresses": len(usage.orphan_addresses),
        "total_services": len(bundle.services),
        "orphan_services": len(usage.orphan_services),
        "total_orphans": len(usage.orphan_addresses) + len(usage.orphan_services),
        "group_cycles": len(usage.cycles),
    }

    return ConfigAuditReport(
        vendor=bundle.vendor,
        hostname=bundle.hostname,
        summary=summary,
        policy_risks=risks,
        object_usage=usage,
    )
