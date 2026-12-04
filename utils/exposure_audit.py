"""FortiGate and Palo Alto public management & high-risk VIP exposure analyzers."""

from __future__ import annotations

from typing import Any

from utils.exposure import (
    CRITICAL_VIP_PORTS,
    HIGH_RISK_VIP_PORTS,
    bare_ip,
    build_exposure_targets,
    clean_interface_name,
    is_public_ip,
)

_MGMT_PROTOCOLS = ("HTTP", "HTTPS", "SSH")
_PA_PORT_MAP = {"HTTP": 80, "HTTPS": 443, "SSH": 22}


def _safe_port(raw: Any, default: int) -> int:
    try:
        val = int(str(raw).strip())
        return val if 1 <= val <= 65535 else default
    except (TypeError, ValueError):
        return default


def _is_disabled(status: Any) -> bool:
    return str(status or "").strip().lower() in {"disable", "disabled", "down"}


def _is_yes(value: Any) -> bool:
    return str(value or "").strip().lower() in {"yes", "true", "1", "✓"}


def _permitted_is_restricted(permitted: list[str] | None) -> bool:
    tokens = [p.strip().lower() for p in (permitted or ()) if p and p.strip()]
    if not tokens:
        return False
    return not any(tok in {"any", "-", "none", "0.0.0.0/0", "::/0"} for tok in tokens)


def find_fortigate_exposure(fg_parser: Any) -> list[dict[str, Any]]:
    """Detect public-IP management access, WAN-behind-NAT exposure, and high-risk public VIP DNAT."""
    sys_cfg = fg_parser.parse_system_settings() or {}
    port_map = {
        "HTTP": _safe_port(sys_cfg.get("http_port"), 80),
        "HTTPS": _safe_port(sys_cfg.get("https_port"), 443),
        "SSH": _safe_port(sys_cfg.get("ssh_port"), 22),
    }

    local_in_by_vdom: dict[str, set[str]] = {}
    for pol in fg_parser.parse_local_in_policies() or ():
        if _is_disabled(pol.get("status")):
            continue
        action = str(pol.get("action") or "accept").strip().lower()
        srcaddrs = [str(s).strip() for s in (pol.get("srcaddr") or ()) if str(s).strip()]
        if action == "deny" or any(s.lower() != "all" for s in srcaddrs):
            bucket = local_in_by_vdom.setdefault(pol.get("vdom") or "root", set())
            for iface in pol.get("intf") or ():
                if str(iface).strip():
                    bucket.add(str(iface).strip())

    admins = fg_parser.parse_admins() or []
    has_admins = bool(admins)
    all_trusthost = bool(admins) and all(
        str(admin.get("Trusted Hosts") or "Any").strip().lower() not in {"any", "-", ""}
        for admin in admins
    )

    sdwan_members = fg_parser.parse_sdwan_member_interfaces() or set()
    vips = fg_parser.parse_vip_details() or []
    policies = fg_parser.parse_policy_endpoints() or []

    intf_to_vip_public_ips: dict[tuple[str, str], list[str]] = {}
    for vip in vips:
        if _is_disabled(vip.get("status")):
            continue
        v_intf = str(vip.get("extintf") or "").strip()
        v_ext = bare_ip(vip.get("extip"))
        if v_intf and v_intf.lower() != "any" and is_public_ip(v_ext):
            bucket = intf_to_vip_public_ips.setdefault((vip.get("vdom") or "root", v_intf), [])
            if v_ext not in bucket:
                bucket.append(v_ext)

    findings: list[dict[str, Any]] = []
    for iface in fg_parser.parse_interface_endpoints() or ():
        if str(iface.get("type") or "").strip().lower() == "zone":
            continue
        if _is_disabled(iface.get("status")):
            continue

        vdom = iface.get("vdom") or "root"
        iface_name = clean_interface_name(iface.get("name"))
        local_in_ifaces = local_in_by_vdom.get(vdom, set())

        primary_access = list(iface.get("allowaccess") or ())
        candidate_endpoints: list[tuple[str, list[str]]] = []
        if iface.get("ip") or primary_access:
            candidate_endpoints.append((str(iface.get("ip") or ""), primary_access))
        for sec in iface.get("secondary_ips") or ():
            candidate_endpoints.append(
                (str(sec.get("ip") or ""), list(sec.get("allowaccess") or primary_access))
            )
        if iface.get("ip6"):
            candidate_endpoints.append(
                (str(iface.get("ip6") or ""), list(iface.get("ip6_allowaccess") or primary_access))
            )

        matched_primary = False
        for ip_field, raw_access in candidate_endpoints:
            tokens = {str(t).strip().upper() for t in raw_access if str(t).strip()}
            protocols = [p for p in _MGMT_PROTOCOLS if p in tokens]
            if not protocols:
                continue

            bare = bare_ip(ip_field)
            if is_public_ip(bare):
                matched_primary = True
                if iface_name in local_in_ifaces or "any" in local_in_ifaces:
                    restricted = True
                    note = "Restricted (local-in-policy)"
                elif has_admins and all_trusthost:
                    restricted = True
                    note = "Restricted (admin trusthost)"
                else:
                    restricted = False
                    note = "Unrestricted (no trusthost / local-in-policy)"

                severity = "critical" if ("HTTP" in protocols or not restricted) else "warn"
                findings.append(
                    {
                        "interface": iface_name,
                        "scope": vdom,
                        "ip": bare,
                        "protocols": protocols,
                        "display_protocols": [f"{p} ({port_map[p]})" for p in protocols],
                        "note": note,
                        "restricted": restricted,
                        "severity": severity,
                        "targets": build_exposure_targets([bare], protocols, port_map),
                    }
                )
            elif not matched_primary:
                role_low = str(iface.get("role") or "").strip().lower()
                is_wan_like = (
                    role_low == "wan"
                    or iface_name.lower().startswith("wan")
                    or (vdom, iface_name) in sdwan_members
                )
                if is_wan_like and ip_field.strip():
                    matched_primary = True
                    inferred_ips = intf_to_vip_public_ips.get((vdom, iface_name), [])
                    if inferred_ips:
                        note = (
                            f"WAN Behind NAT (inferred public IP via VIP: {', '.join(inferred_ips)})"
                            " — verify upstream DMZ/forwarding"
                        )
                        targets = build_exposure_targets(inferred_ips, protocols, port_map)
                    else:
                        note = "WAN Behind NAT (private IP) — check upstream router DMZ / port-forwarding"
                        targets = []
                    findings.append(
                        {
                            "interface": iface_name,
                            "scope": vdom,
                            "ip": ip_field.strip(),
                            "protocols": protocols,
                            "display_protocols": [f"{p} ({port_map[p]})" for p in protocols],
                            "note": note,
                            "restricted": False,
                            "severity": "warn",
                            "targets": targets,
                        }
                    )

    if vips and policies:
        for vip in vips:
            if _is_disabled(vip.get("status")):
                continue
            ext_ip = bare_ip(vip.get("extip"))
            if not vip.get("name") or not is_public_ip(ext_ip):
                continue
            port_str = str(vip.get("extport") or vip.get("mappedport") or "").strip()
            if not port_str.isdigit():
                continue
            vip_port = int(port_str)
            if vip_port not in HIGH_RISK_VIP_PORTS:
                continue
            vdom = vip.get("vdom") or "root"
            matching_pols = [
                pol
                for pol in policies
                if (pol.get("vdom") or "root") == vdom
                and not _is_disabled(pol.get("status"))
                and str(pol.get("action") or "").strip().lower() == "accept"
                and vip["name"] in (pol.get("dstaddr") or ())
            ]
            if not matching_pols:
                continue

            proto_label = HIGH_RISK_VIP_PORTS[vip_port]
            any_src_all = any(
                str(s).strip().lower() in {"all", "any"}
                for pol in matching_pols
                for s in (pol.get("srcaddr") or ())
            )
            severity = "critical" if (vip_port in CRITICAL_VIP_PORTS and any_src_all) else "warn"
            pol_ids = ", ".join(
                f"#{pol['policy_id'] if pol.get('policy_id') is not None else '?'}"
                for pol in matching_pols
            )
            mapped_to = ", ".join(vip.get("mappedip") or ()) or "-"
            findings.append(
                {
                    "interface": f"VIP: {vip['name']} ({vip.get('extintf') or 'any'})",
                    "scope": vdom,
                    "ip": ext_ip,
                    "protocols": [proto_label],
                    "display_protocols": [f"{proto_label} ({vip_port}) → {mapped_to}"],
                    "note": (
                        f"Public DNAT via Policy {pol_ids} · Source: "
                        f"{'all (Unrestricted)' if any_src_all else 'Restricted'}"
                    ),
                    "restricted": not any_src_all,
                    "severity": severity,
                    "targets": [{"ip": ext_ip, "port": vip_port, "protocol": proto_label}],
                }
            )

    return findings


def find_paloalto_exposure(pa_device_parser: Any, pa_network_parser: Any) -> list[dict[str, Any]]:
    """Detect public management interface (MGT) and dataplane interface exposures on PAN-OS."""
    findings: list[dict[str, Any]] = []

    mgmt = pa_device_parser.get_mgmt_interface() or {}
    mgt_ips = [
        bare_ip(ip)
        for ip in (mgmt.get("IP Address"), mgmt.get("IPv6 Address"))
        if is_public_ip(ip)
    ]
    if mgt_ips:
        svc = pa_device_parser.get_mgmt_services() or {}
        # PAN-OS MGT HTTP/HTTPS/SSH are enabled unless disable-* is explicitly "yes".
        enabled_protos = [
            proto
            for proto, flag in (("HTTP", "disable_http"), ("HTTPS", "disable_https"), ("SSH", "disable_ssh"))
            if not _is_yes(svc.get(flag))
        ]
        if enabled_protos:
            permitted = pa_device_parser.get_mgmt_permitted_ips() or []
            restricted = _permitted_is_restricted(permitted)
            permitted_text = ", ".join(permitted) or "any (Unrestricted)"
            severity = "critical" if ("HTTP" in enabled_protos or not restricted) else "warn"
            findings.append(
                {
                    "interface": "Management (MGT)",
                    "scope": "device",
                    "ip": ", ".join(mgt_ips),
                    "protocols": enabled_protos,
                    "display_protocols": [f"{p} ({_PA_PORT_MAP[p]})" for p in enabled_protos],
                    "note": f"Permitted IPs: {permitted_text}",
                    "restricted": restricted,
                    "severity": severity,
                    "targets": build_exposure_targets(mgt_ips, enabled_protos, _PA_PORT_MAP),
                }
            )

    profile_map: dict[str, tuple[list[str], list[str]]] = {}
    for prof in pa_network_parser.get_intf_mgmt_profiles() or ():
        pname = str(prof.get("Name") or "").strip()
        if not pname or pname == "-":
            continue
        protos = [proto for proto in _MGMT_PROTOCOLS if _is_yes(prof.get(proto))]
        if not protos:
            continue
        perm_raw = str(prof.get("Permitted IPs") or "").strip()
        permitted_list = (
            []
            if not perm_raw or perm_raw.lower() == "any"
            else [tok.strip() for tok in perm_raw.split(",") if tok.strip()]
        )
        profile_map[pname] = (protos, permitted_list)

    if not profile_map:
        return findings

    seen: set[str] = set()
    for cand in pa_network_parser.get_interface_exposure_candidates() or ():
        if str(cand.get("link_state") or "").strip().lower() == "down":
            continue
        if str(cand.get("parent_link_state") or "").strip().lower() == "down":
            continue
        prof_name = str(cand.get("management_profile") or "").strip()
        if not prof_name or prof_name not in profile_map:
            continue

        public_ips = [
            bare_ip(ip)
            for ip in (*(cand.get("ipv4_addresses") or ()), *(cand.get("ipv6_addresses") or ()))
            if is_public_ip(ip)
        ]
        if not public_ips:
            continue
        iface_name = clean_interface_name(cand.get("interface"))
        if not iface_name or iface_name in seen:
            continue
        seen.add(iface_name)

        protos, permitted_ips = profile_map[prof_name]
        restricted = _permitted_is_restricted(permitted_ips)
        permitted_text = ", ".join(permitted_ips) or "any (Unrestricted)"
        severity = "critical" if ("HTTP" in protos or not restricted) else "warn"
        findings.append(
            {
                "interface": iface_name,
                "scope": str(cand.get("kind") or "dataplane"),
                "ip": ", ".join(public_ips),
                "protocols": protos,
                "display_protocols": [f"{p} ({_PA_PORT_MAP[p]})" for p in protos],
                "note": f"Profile: {prof_name} · Permitted IPs: {permitted_text}",
                "restricted": restricted,
                "severity": severity,
                "targets": build_exposure_targets(public_ips, protos, _PA_PORT_MAP),
            }
        )

    return findings
