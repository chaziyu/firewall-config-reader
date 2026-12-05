"""Adapters that normalize FortiGate and Palo Alto parser outputs into ConfigBundle."""

from __future__ import annotations

import re
from typing import Any

from parsers.models import (
    AddressObject,
    ConfigBundle,
    ObjectReference,
    PolicyRule,
    RouteEntry,
    ServiceObject,
)

_FG_SECURITY_PROFILE_KEYS = (
    "av-profile",
    "ips-sensor",
    "webfilter-profile",
    "application-list",
    "dnsfilter-profile",
    "profile-group",
    "file-filter-profile",
    "waf-profile",
    "emailfilter-profile",
    "dlp-sensor",
    "icap-profile",
    "voip-profile",
    "ssh-filter-profile",
    "ssl-ssh-profile",
)

_PA_WAN_ZONE_TOKENS = (
    "untrust",
    "wan",
    "ext",
    "external",
    "internet",
    "outside",
    "isp",
)


def _unwrap_parser(parser: Any) -> Any:
    """Return underlying parser when wrapped in CachedParser."""
    return getattr(parser, "_parser", parser)


def _norm_vdom(vdom_ctx: str) -> str:
    v = (vdom_ctx or "").strip()
    return "root" if v in ("", "global") else v


def _strip_fg_comments(body: str) -> str:
    """Drop `#` comment lines from an edit entry body without altering quoted strings."""
    return "\n".join(
        line for line in body.splitlines() if not line.lstrip().startswith("#")
    )


def _fg_quoted_field(body: str, keyword: str) -> str:
    """Extract a single string field supporting multi-line quotes."""
    m = re.search(
        rf'^\s*set\s+{re.escape(keyword)}\s+"((?:\\.|[^"])*)"',
        body,
        re.MULTILINE | re.DOTALL,
    )
    if m:
        return m.group(1).strip()
    m2 = re.search(rf"^\s*set\s+{re.escape(keyword)}\s+(\S+)", body, re.MULTILINE)
    return m2.group(1).strip() if m2 else ""


def _fg_scalar(body: str, keyword: str) -> str:
    m = re.search(rf"^\s*set\s+{re.escape(keyword)}\s+(\S+)", body, re.MULTILINE)
    return m.group(1).strip().strip('"') if m else ""


def _fg_tokens(body: str, keyword: str) -> tuple[str, ...]:
    """Extract multi-value tokens from `set <keyword> ...`, ignoring trailing `#` comments."""
    m = re.search(rf"^\s*set\s+{re.escape(keyword)}\s+([^\r\n]+)", body, re.MULTILINE)
    if not m:
        return ()
    raw = m.group(1).strip()
    quoted = re.findall(r'"([^"]+)"', raw)
    if quoted:
        return tuple(tok.strip() for tok in quoted if tok.strip())
    return tuple(tok.strip() for tok in raw.split() if tok.strip())


def _fg_top_level_body(body: str) -> str:
    """Return only top-level lines of an edit body, excluding nested `config ... end` blocks."""
    out: list[str] = []
    depth = 0
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("config "):
            depth += 1
            continue
        if stripped == "end":
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            out.append(line)
    return "\n".join(out)


def _fg_has_security_profile(body: str) -> bool:
    if _fg_scalar(body, "utm-status").lower() == "enable":
        return True
    for key in _FG_SECURITY_PROFILE_KEYS:
        val = _fg_quoted_field(body, key)
        if val and val.lower() not in {"disable", "none", "no-inspection"}:
            return True
    return False


def build_fortigate_bundle(fg_parser: Any) -> ConfigBundle:
    """Normalize a FortiGateParser into a vendor-neutral ConfigBundle."""
    fg = _unwrap_parser(fg_parser)
    hostname = fg.get_hostname()

    policies: list[PolicyRule] = []
    for vdom_ctx, block in fg._extract_blocks_with_vdom("firewall policy"):
        vdom = _norm_vdom(vdom_ctx)
        for pol_id, raw_body in fg._split_edit_entries(block):
            body = _strip_fg_comments(raw_body)
            top = _fg_top_level_body(body)
            action = (_fg_scalar(top, "action") or "deny").lower()
            status = (_fg_scalar(top, "status") or "enable").lower()
            log_raw = _fg_scalar(top, "logtraffic").lower()
            if log_raw == "disable":
                log_enabled: bool | None = False
            elif log_raw in ("all", "utm"):
                log_enabled = True
            else:
                log_enabled = None

            policies.append(
                PolicyRule(
                    vendor="fortigate",
                    scope=vdom,
                    rule_id=str(pol_id),
                    name=_fg_quoted_field(top, "name") or f"Policy {pol_id}",
                    src_zones=_fg_tokens(top, "srcintf"),
                    dst_zones=_fg_tokens(top, "dstintf"),
                    src_addrs=_fg_tokens(top, "srcaddr"),
                    dst_addrs=_fg_tokens(top, "dstaddr"),
                    src_negate=_fg_scalar(top, "srcaddr-negate").lower() == "enable",
                    dst_negate=_fg_scalar(top, "dstaddr-negate").lower() == "enable",
                    services=_fg_tokens(top, "service"),
                    applications=_fg_tokens(top, "application"),
                    action=action,
                    enabled=(status != "disable"),
                    log_enabled=log_enabled,
                    has_security_profile=_fg_has_security_profile(top),
                    nat_enabled=_fg_scalar(top, "nat").lower() == "enable",
                    comment=_fg_quoted_field(body, "comments"),
                )
            )

    addresses: list[AddressObject] = []
    for vdom_ctx, block in fg._extract_blocks_with_vdom("firewall address"):
        vdom = _norm_vdom(vdom_ctx)
        for name, raw_body in fg._split_edit_entries(block):
            body = _strip_fg_comments(raw_body)
            raw_type = (_fg_scalar(body, "type") or "ipmask").lower()
            if raw_type == "fqdn":
                obj_type = "fqdn"
                value = _fg_quoted_field(body, "fqdn")
            elif raw_type == "iprange":
                obj_type = "iprange"
                start_ip = _fg_scalar(body, "start-ip")
                end_ip = _fg_scalar(body, "end-ip")
                value = f"{start_ip}-{end_ip}" if start_ip or end_ip else ""
            elif raw_type in ("ipmask", "subnet"):
                obj_type = "subnet"
                sub_m = re.search(r"^\s*set\s+subnet\s+([^\r\n]+)", body, re.MULTILINE)
                value = sub_m.group(1).strip() if sub_m else ""
            else:
                obj_type = raw_type
                sub_m = re.search(r"^\s*set\s+subnet\s+([^\r\n]+)", body, re.MULTILINE)
                value = sub_m.group(1).strip() if sub_m else ""

            addresses.append(
                AddressObject(
                    name=name,
                    scope=vdom,
                    obj_type=obj_type,
                    value=value,
                    comment=_fg_quoted_field(body, "comment"),
                )
            )

    for vdom_ctx, block in fg._extract_blocks_with_vdom("firewall addrgrp"):
        vdom = _norm_vdom(vdom_ctx)
        for name, raw_body in fg._split_edit_entries(block):
            body = _strip_fg_comments(raw_body)
            addresses.append(
                AddressObject(
                    name=name,
                    scope=vdom,
                    obj_type="group",
                    members=_fg_tokens(body, "member"),
                    comment=_fg_quoted_field(body, "comment"),
                )
            )

    services: list[ServiceObject] = []
    for vdom_ctx, block in fg._extract_blocks_with_vdom("firewall service custom"):
        vdom = _norm_vdom(vdom_ctx)
        for name, raw_body in fg._split_edit_entries(block):
            body = _strip_fg_comments(raw_body)
            proto = (_fg_scalar(body, "protocol") or "TCP/UDP").upper()
            port_parts: list[str] = []
            for p_key, p_lbl in (("tcp-portrange", "TCP"), ("udp-portrange", "UDP")):
                m_p = re.search(rf"^\s*set\s+{p_key}\s+([^\r\n]+)", body, re.MULTILINE)
                if m_p:
                    port_parts.append(f"{p_lbl}:{m_p.group(1).strip()}")
            ipproto = _fg_scalar(body, "protocol-number")
            if ipproto:
                port_parts.append(f"IP:{ipproto}")
            services.append(
                ServiceObject(
                    name=name,
                    scope=vdom,
                    obj_type="service",
                    protocol=proto,
                    ports=" | ".join(port_parts),
                    comment=_fg_quoted_field(body, "comment"),
                )
            )

    for vdom_ctx, block in fg._extract_blocks_with_vdom("firewall service group"):
        vdom = _norm_vdom(vdom_ctx)
        for name, raw_body in fg._split_edit_entries(block):
            body = _strip_fg_comments(raw_body)
            services.append(
                ServiceObject(
                    name=name,
                    scope=vdom,
                    obj_type="group",
                    members=_fg_tokens(body, "member"),
                    comment=_fg_quoted_field(body, "comment"),
                )
            )

    routes: list[RouteEntry] = []
    for r in fg.parse_static_routes() or ():
        routes.append(
            RouteEntry(
                scope="root",
                destination=str(r.get("Destination") or ""),
                gateway=str(r.get("Gateway") or ""),
                interface=str(r.get("Interface") or ""),
                distance=str(r.get("Distance") or ""),
                comment=str(r.get("Comment") or ""),
            )
        )

    wan_interfaces: set[tuple[str, str]] = set()
    sdwan_members = fg.parse_sdwan_member_interfaces() or set()
    for vdom_ctx, iface in sdwan_members:
        if iface:
            wan_interfaces.add((_norm_vdom(vdom_ctx), iface.strip().lower()))
    for iface in fg.parse_interface_endpoints() or ():
        vdom = _norm_vdom(iface.get("vdom") or "root")
        iname = str(iface.get("name") or "").strip()
        role = str(iface.get("role") or "").strip().lower()
        if iname and (role == "wan" or iname.lower().startswith("wan") or (vdom, iname) in sdwan_members):
            wan_interfaces.add((vdom, iname.lower()))

    extra_refs: list[ObjectReference] = []
    _fg_ref_blocks = (
        ("firewall local-in-policy", "Local-In Policy", (("srcaddr", "address"), ("dstaddr", "address"), ("service", "service"))),
        ("firewall proxy-policy", "Proxy Policy", (("srcaddr", "address"), ("dstaddr", "address"), ("service", "service"))),
        ("firewall vip", "VIP", (("src-filter", "address"),)),
        ("router policy", "Policy Route", (("srcaddr", "address"), ("dstaddr", "address"))),
        ("vpn ipsec phase2-interface", "VPN Phase2", (("src-name", "address"), ("dst-name", "address"))),
    )
    for sec_name, src_type, field_map in _fg_ref_blocks:
        for vdom_ctx, block in fg._extract_blocks_with_vdom(sec_name):
            vdom = _norm_vdom(vdom_ctx)
            for entry_id, raw_body in fg._split_edit_entries(block):
                body = _strip_fg_comments(raw_body)
                src_label = _fg_quoted_field(body, "name") or str(entry_id)
                for field_name, obj_kind in field_map:
                    for tok in _fg_tokens(body, field_name):
                        extra_refs.append(
                            ObjectReference(
                                scope=vdom,
                                obj_kind=obj_kind,
                                obj_name=tok,
                                source_type=src_type,
                                source_name=src_label,
                                field=field_name,
                            )
                        )

    for vdom_ctx, block in fg._extract_blocks_with_vdom("system sdwan"):
        vdom = _norm_vdom(vdom_ctx)
        svc_sub = fg._extract_sub_block(block, "service")
        if svc_sub:
            for entry_id, raw_body in fg._split_edit_entries(svc_sub):
                body = _strip_fg_comments(raw_body)
                src_label = _fg_quoted_field(body, "name") or str(entry_id)
                for field_name in ("dst", "src"):
                    for tok in _fg_tokens(body, field_name):
                        extra_refs.append(
                            ObjectReference(
                                scope=vdom,
                                obj_kind="address",
                                obj_name=tok,
                                source_type="SD-WAN",
                                source_name=src_label,
                                field=field_name,
                            )
                        )

    return ConfigBundle(
        vendor="fortigate",
        hostname=hostname,
        policies=policies,
        addresses=addresses,
        services=services,
        routes=routes,
        extra_references=extra_refs,
        wan_interfaces=wan_interfaces,
    )


def _xml_members(parent_el, tag: str) -> tuple[str, ...]:
    if parent_el is None:
        return ()
    sub = parent_el.find(tag)
    if sub is None:
        return ()
    members = [m.text.strip() for m in sub.findall("member") if m.text and m.text.strip()]
    return tuple(members)


def _pa_has_security_profile(entry) -> bool:
    ps = entry.find("profile-setting")
    if ps is None:
        return False
    grp = ps.find("group/member")
    if grp is not None and grp.text and grp.text.strip():
        return True
    profiles = ps.find("profiles")
    if profiles is not None:
        for child in profiles:
            m = child.find("member")
            if m is not None and m.text and m.text.strip() and m.text.strip().lower() != "none":
                return True
    return False


def _pa_collect_addresses(container_el, scope: str, out: list[AddressObject]) -> None:
    if container_el is None:
        return
    addr_el = container_el.find("address")
    if addr_el is not None:
        for entry in addr_el.findall("entry"):
            name = entry.get("name", "")
            if not name:
                continue
            atype, value = "other", ""
            for t in ("ip-netmask", "ip-range", "fqdn", "ip-wildcard"):
                el = entry.find(t)
                if el is not None and el.text:
                    atype = "subnet" if t == "ip-netmask" else t.replace("-", "")
                    value = el.text.strip()
                    break
            out.append(
                AddressObject(
                    name=name,
                    scope=scope,
                    obj_type=atype,
                    value=value,
                    comment=(entry.findtext("description") or "").strip(),
                )
            )

    grp_el = container_el.find("address-group")
    if grp_el is not None:
        for entry in grp_el.findall("entry"):
            name = entry.get("name", "")
            if not name:
                continue
            static = entry.find("static")
            dynamic = entry.find("dynamic")
            if static is not None:
                members = tuple(
                    m.text.strip() for m in static.findall("member") if m.text and m.text.strip()
                )
                out.append(
                    AddressObject(
                        name=name,
                        scope=scope,
                        obj_type="group",
                        members=members,
                        comment=(entry.findtext("description") or "").strip(),
                    )
                )
            elif dynamic is not None:
                filt = (entry.findtext("dynamic/filter") or "").strip()
                out.append(
                    AddressObject(
                        name=name,
                        scope=scope,
                        obj_type="dynamic-group",
                        value=filt,
                        comment=(entry.findtext("description") or "").strip(),
                    )
                )


def _pa_collect_services(container_el, scope: str, out: list[ServiceObject]) -> None:
    if container_el is None:
        return
    svc_el = container_el.find("service")
    if svc_el is not None:
        for entry in svc_el.findall("entry"):
            name = entry.get("name", "")
            if not name:
                continue
            proto, ports = "", ""
            for p in ("tcp", "udp", "sctp"):
                pel = entry.find(f"protocol/{p}/port")
                if pel is not None and pel.text:
                    proto, ports = p.upper(), pel.text.strip()
                    break
            out.append(
                ServiceObject(
                    name=name,
                    scope=scope,
                    obj_type="service",
                    protocol=proto,
                    ports=ports,
                    comment=(entry.findtext("description") or "").strip(),
                )
            )

    sgrp_el = container_el.find("service-group")
    if sgrp_el is not None:
        for entry in sgrp_el.findall("entry"):
            name = entry.get("name", "")
            if not name:
                continue
            members = tuple(
                m.text.strip()
                for m in entry.findall("members/member")
                if m.text and m.text.strip()
            )
            out.append(
                ServiceObject(
                    name=name,
                    scope=scope,
                    obj_type="group",
                    members=members,
                    comment=(entry.findtext("description") or "").strip(),
                )
            )


def build_paloalto_bundle(
    pa_policies_parser: Any,
    pa_objects_parser: Any,
    pa_network_parser: Any = None,
    pa_dashboard_parser: Any = None,
) -> ConfigBundle:
    """Normalize Palo Alto XML parsers into a vendor-neutral ConfigBundle."""
    pol_p = _unwrap_parser(pa_policies_parser)
    obj_p = _unwrap_parser(pa_objects_parser)
    dash_p = _unwrap_parser(pa_dashboard_parser) if pa_dashboard_parser is not None else None

    if dash_p is not None:
        hostname = dash_p.get_hostname()
    elif pol_p is not None:
        hostname = pol_p.get_hostname()
    else:
        hostname = "Unknown"

    vsys_el = getattr(pol_p, "vsys", None)
    if vsys_el is None and obj_p is not None:
        vsys_el = getattr(obj_p, "vsys", None)
    vsys_name = vsys_el.get("name", "vsys1") if vsys_el is not None else "vsys1"

    policies: list[PolicyRule] = []
    rb = getattr(pol_p, "rb", None)
    if rb is not None:
        sec_rules = rb.find("security/rules")
        if sec_rules is not None:
            for idx, entry in enumerate(sec_rules.findall("entry"), start=1):
                rname = entry.get("name", f"Rule {idx}")
                log_start = (entry.findtext("log-start") or "").strip().lower()
                log_end = (entry.findtext("log-end") or "").strip().lower()
                if log_end == "no" and log_start != "yes":
                    log_enabled: bool | None = False
                else:
                    # PAN-OS logs at session end by default unless explicitly set to "no".
                    log_enabled = True

                policies.append(
                    PolicyRule(
                        vendor="paloalto",
                        scope=vsys_name,
                        rule_id=str(idx),
                        name=rname,
                        src_zones=_xml_members(entry, "from"),
                        dst_zones=_xml_members(entry, "to"),
                        src_addrs=_xml_members(entry, "source"),
                        dst_addrs=_xml_members(entry, "destination"),
                        src_negate=(entry.findtext("negate-source") or "").strip().lower() == "yes",
                        dst_negate=(entry.findtext("negate-destination") or "").strip().lower() == "yes",
                        services=_xml_members(entry, "service"),
                        applications=_xml_members(entry, "application"),
                        action=(entry.findtext("action") or "allow").strip().lower(),
                        enabled=(entry.findtext("disabled") or "").strip().lower() != "yes",
                        log_enabled=log_enabled,
                        has_security_profile=_pa_has_security_profile(entry),
                        nat_enabled=False,
                        comment=(entry.findtext("description") or "").strip(),
                    )
                )

    addresses: list[AddressObject] = []
    services: list[ServiceObject] = []
    obj_vsys = getattr(obj_p, "vsys", None) if obj_p is not None else None
    obj_root = getattr(obj_p, "root", None) if obj_p is not None else None
    shared_el = obj_root.find("shared") if obj_root is not None else None

    _pa_collect_addresses(obj_vsys, vsys_name, addresses)
    _pa_collect_addresses(shared_el, "shared", addresses)
    _pa_collect_services(obj_vsys, vsys_name, services)
    _pa_collect_services(shared_el, "shared", services)

    wan_interfaces: set[tuple[str, str]] = set()
    if vsys_el is not None:
        for z_entry in vsys_el.findall("zone/entry"):
            zname = (z_entry.get("name") or "").strip()
            zlow = zname.lower()
            if zname and any(tok in zlow for tok in _PA_WAN_ZONE_TOKENS):
                wan_interfaces.add((vsys_name, zlow))

    extra_refs: list[ObjectReference] = []
    if rb is not None:
        nat_rules = rb.find("nat/rules")
        if nat_rules is not None:
            for entry in nat_rules.findall("entry"):
                rname = entry.get("name", "-")
                for tag in ("source", "destination"):
                    for tok in _xml_members(entry, tag):
                        extra_refs.append(
                            ObjectReference(vsys_name, "address", tok, "NAT Rule", rname, tag)
                        )
                svc = (entry.findtext("service") or "").strip()
                if svc:
                    extra_refs.append(
                        ObjectReference(vsys_name, "service", svc, "NAT Rule", rname, "service")
                    )
                for xpath, fld in (
                    ("source-translation/dynamic-ip-and-port/translated-address", "snat"),
                    ("source-translation/dynamic-ip/translated-address", "snat"),
                ):
                    el = entry.find(xpath)
                    if el is not None:
                        for m in el.findall("member"):
                            if m.text and m.text.strip():
                                extra_refs.append(
                                    ObjectReference(
                                        vsys_name, "address", m.text.strip(), "NAT Rule", rname, fld
                                    )
                                )
                for xpath, fld in (
                    ("source-translation/static-ip/translated-address", "snat"),
                    ("destination-translation/translated-address", "dnat"),
                ):
                    txt = (entry.findtext(xpath) or "").strip()
                    if txt:
                        extra_refs.append(
                            ObjectReference(vsys_name, "address", txt, "NAT Rule", rname, fld)
                        )

        pbf_rules = rb.find("pbf/rules")
        if pbf_rules is not None:
            for entry in pbf_rules.findall("entry"):
                rname = entry.get("name", "-")
                for subpath, fld in (("source/address", "source"), ("destination/address", "destination")):
                    el = entry.find(subpath)
                    if el is not None:
                        for m in el.findall("member"):
                            if m.text and m.text.strip():
                                extra_refs.append(
                                    ObjectReference(
                                        vsys_name, "address", m.text.strip(), "PBF Rule", rname, fld
                                    )
                                )
                for tok in _xml_members(entry, "service"):
                    extra_refs.append(
                        ObjectReference(vsys_name, "service", tok, "PBF Rule", rname, "service")
                    )

        for rb_tag, label in (
            ("decryption/rules", "Decryption Rule"),
            ("dos/rules", "DoS Rule"),
            ("authentication/rules", "Auth Rule"),
            ("application-override/rules", "App Override"),
        ):
            r_el = rb.find(rb_tag)
            if r_el is not None:
                for entry in r_el.findall("entry"):
                    rname = entry.get("name", "-")
                    for tag in ("source", "destination"):
                        for tok in _xml_members(entry, tag):
                            extra_refs.append(
                                ObjectReference(vsys_name, "address", tok, label, rname, tag)
                            )
                    for tok in _xml_members(entry, "service"):
                        extra_refs.append(
                            ObjectReference(vsys_name, "service", tok, label, rname, "service")
                        )

    routes: list[RouteEntry] = []
    net_p = _unwrap_parser(pa_network_parser) if pa_network_parser is not None else None
    if net_p is not None and hasattr(net_p, "get_virtual_routers"):
        try:
            for vr in net_p.get_virtual_routers() or ():
                vr_name = str(vr.get("Name") or "default")
                for sr in vr.get("Static Routes") or ():
                    routes.append(
                        RouteEntry(
                            scope=vr_name,
                            destination=str(sr.get("Destination") or ""),
                            gateway=str(sr.get("Next Hop") or ""),
                            interface=str(sr.get("Interface") or ""),
                            distance=str(sr.get("Metric") or ""),
                        )
                    )
        except Exception:
            pass

    return ConfigBundle(
        vendor="paloalto",
        hostname=hostname,
        policies=policies,
        addresses=addresses,
        services=services,
        routes=routes,
        extra_references=extra_refs,
        wan_interfaces=wan_interfaces,
    )
