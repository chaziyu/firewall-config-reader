"""Palo Alto — Network tab. Every table: search + column filter + CSV via st_table."""

import streamlit as st
import pandas as pd
from parsers.palo_network import PaloNetworkParser
from views.table_utils import st_table
from views.ui_theme import (
    get_interface_category_colors,
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_color_legend,
    render_section_heading,
)


def _show(
    rows,
    key: str,
    empty="Not configured.",
    export_filename=None,
    style_fn=None,
    caption="",
):
    if not rows:
        st.info(empty)
        return
    st_table(
        rows,
        key=key,
        style_fn=style_fn,
        caption=caption,
        export_filename=export_filename or f"{key}.csv",
    )


def _render_pa_net_tab(parser: PaloNetworkParser, tab: str) -> None:
    pal = get_palette()
    is_dark = get_theme_mode() == "dark"

    # ── Interfaces ────────────────────────────────────────────
    if tab == "Interfaces":
        tab_col, legend_col = st.columns([3, 2], vertical_alignment="center")
        with tab_col:
            intf_tab = lazy_tabs(
                ["Ethernet / Aggregate", "VLAN", "Loopback", "Tunnel", "SD-WAN"],
                key="pa_net_intf_sub",
            )

        if intf_tab == "Ethernet / Aggregate":
            cat_colors = get_interface_category_colors()
            eth_colors = {
                "HA": cat_colors["ha"],
                "Aggregate (Parent)": cat_colors["aggregate"],
                "Sub-Interface": cat_colors["subinterface"],
                "Virtual Wire": cat_colors["zone"],
            }
            with legend_col:
                render_color_legend(list(eth_colors.items()), align="flex-end")

            rows = parser.get_ethernet_interfaces()

            def _hl_eth(row):
                t = str(row.get("Type", ""))
                matched = (
                    "HA" if t == "HA"
                    else "Aggregate (Parent)" if "Aggregate (Parent)" in t
                    else "Sub-Interface" if "Sub-Interface" in t
                    else "Virtual Wire" if t == "Virtual Wire"
                    else None
                )
                if matched:
                    bg, fg = eth_colors[matched]
                    return [f"background-color:{bg};color:{fg}"] * len(row)
                return [""] * len(row)

            _show(
                rows,
                key="pa_eth_ifaces",
                empty="No ethernet/aggregate interfaces.",
                style_fn=_hl_eth,
                export_filename="pa_ethernet_interfaces.csv",
            )

        elif intf_tab == "VLAN":
            _show(
                parser.get_vlan_interfaces(),
                key="pa_vlan_ifaces",
                empty="No VLAN interfaces.",
                export_filename="pa_vlan_interfaces.csv",
            )

        elif intf_tab == "Loopback":
            _show(
                parser.get_loopback_interfaces(),
                key="pa_lo_ifaces",
                empty="No loopback interfaces.",
                export_filename="pa_loopback_interfaces.csv",
            )

        elif intf_tab == "Tunnel":
            _show(
                parser.get_tunnel_interfaces(),
                key="pa_tun_ifaces",
                empty="No tunnel interfaces.",
                export_filename="pa_tunnel_interfaces.csv",
            )

        elif intf_tab == "SD-WAN":
            _show(
                parser.get_sdwan_interfaces(),
                key="pa_sdwan_ifaces",
                empty="No SD-WAN interfaces.",
                export_filename="pa_sdwan_interfaces.csv",
            )

    # ── Zones ─────────────────────────────────────────────────
    elif tab == "Zones":
        rows = parser.get_zones()
        _show(
            rows,
            key="pa_zones",
            empty="No zones configured.",
            export_filename="pa_zones.csv",
            caption=f"{len(rows)} zones" if rows else "",
        )

    # ── VLANs ─────────────────────────────────────────────────
    elif tab == "VLANs":
        _show(
            parser.get_vlans(),
            key="pa_vlans",
            empty="No VLAN objects.",
            export_filename="pa_vlans.csv",
        )

    # ── Virtual Wires ─────────────────────────────────────────
    elif tab == "Virtual Wires":
        _show(
            parser.get_virtual_wires(),
            key="pa_vwires",
            empty="No virtual wires.",
            export_filename="pa_virtual_wires.csv",
        )

    # ── Virtual Router ────────────────────────────────────────
    elif tab == "Virtual Router":
        vrs = parser.get_virtual_routers()
        if not vrs:
            st.info("No virtual routers.")
        else:
            df_vr = pd.DataFrame(
                [{k: v for k, v in r.items() if k != "_vr_el"} for r in vrs]
            )
            st_table(
                df_vr,
                key="pa_vr_list",
                export_filename="pa_virtual_routers.csv",
                caption=f"{len(vrs)} virtual routers",
            )
            for vr_row in vrs:
                detail = parser.get_vr_detail(vr_row["_vr_el"])
                with st.expander(f"📋 {detail['name']} — Details"):
                    vr_sub = lazy_tabs(
                        ["General / ECMP", "Static Routes", "BGP"],
                        key=f"pa_vr_{detail['name']}_sub",
                    )
                    if vr_sub == "General / ECMP":
                        st.markdown(
                            f"**Interfaces ({len(detail['interfaces'])}):** {', '.join(detail['interfaces'])}"
                        )
                        ad = detail.get("ad", {})
                        if ad:
                            ad_rows = [
                                {"Metric": k.replace("-", " ").title(), "Distance": v}
                                for k, v in ad.items()
                                if v != "-"
                            ]
                            if ad_rows:
                                st_table(
                                    ad_rows,
                                    key=f"pa_vr_{detail['name']}_ad",
                                    export_filename=f"pa_vr_{detail['name']}_ad.csv",
                                )
                        ecmp = detail["ecmp"]
                        enabled = ecmp.get("enabled") == "yes"
                        st.markdown(
                            f"**ECMP:** {'✅ Enabled' if enabled else '❌ Disabled'}"
                        )
                        if enabled:
                            c1, c2, c3 = st.columns(3)
                            c1.metric("Method", ecmp.get("method", "-"))
                            c2.metric(
                                "Symmetric Return", ecmp.get("symmetric_return", "-")
                            )
                            c3.metric("Strict Source", ecmp.get("strict_source", "-"))
                    elif vr_sub == "Static Routes":
                        sr = detail.get("static_v4", [])
                        sr_mon_bg = "#193524" if is_dark else "#e8f8f0"

                        def _hl_sr(row):
                            if row.get("Path Mon") == "yes":
                                return [f"background-color:{sr_mon_bg};color:{pal['text']}"] * len(row)
                            return [""] * len(row)

                        mon_count = sum(1 for r in sr if r.get("Path Mon") == "yes")
                        _show(
                            sr,
                            key=f"pa_vr_{detail['name']}_routes",
                            style_fn=_hl_sr,
                            empty="No static routes.",
                            export_filename=f"pa_vr_{detail['name']}_static_routes.csv",
                            caption=f"{len(sr)} IPv4 routes · Highlighted = Path Monitored ({mon_count})",
                        )
                    elif vr_sub == "BGP":
                        bgp = detail.get("bgp", {})
                        if bgp:
                            c1, c2, c3 = st.columns(3)
                            c1.metric("Enabled", bgp.get("Enabled", "-"))
                            c2.metric("Local AS", bgp.get("Local AS", "-"))
                            c3.metric("GR", bgp.get("Graceful Restart", "-"))
                        else:
                            st.info("BGP not configured.")

    # ── IPSec & GRE Tunnels ───────────────────────────────────
    elif tab == "IPSec & GRE Tunnels":
        ipsec_tab = lazy_tabs(["IPSec Tunnels", "GRE Tunnels"], key="pa_net_ipsec_sub")
        if ipsec_tab == "IPSec Tunnels":
            _show(
                parser.get_ipsec_tunnels(),
                key="pa_ipsec",
                empty="No IPSec tunnels.",
                export_filename="pa_ipsec_tunnels.csv",
            )
        elif ipsec_tab == "GRE Tunnels":
            _show(
                parser.get_gre_tunnels(),
                key="pa_gre",
                empty="No GRE tunnels.",
                export_filename="pa_gre_tunnels.csv",
            )

    # ── DHCP ──────────────────────────────────────────────────
    elif tab == "DHCP":
        dhcp_tab = lazy_tabs(["DHCP Servers", "DHCP Relay"], key="pa_net_dhcp_sub")
        if dhcp_tab == "DHCP Servers":
            _show(
                parser.get_dhcp_servers(),
                key="pa_dhcp_srv",
                empty="No DHCP servers.",
                export_filename="pa_dhcp_servers.csv",
            )
        elif dhcp_tab == "DHCP Relay":
            _show(
                parser.get_dhcp_relays(),
                key="pa_dhcp_relay",
                empty="No DHCP relays.",
                export_filename="pa_dhcp_relays.csv",
            )

    # ── DNS Proxy ─────────────────────────────────────────────
    elif tab == "DNS Proxy":
        _show(
            parser.get_dns_proxies(),
            key="pa_dns_proxy",
            empty="No DNS proxy.",
            export_filename="pa_dns_proxy.csv",
        )

    # ── GlobalProtect ─────────────────────────────────────────
    elif tab == "GlobalProtect":
        gp_tab = lazy_tabs(
            ["Portals", "Gateways", "MDM", "Clientless Apps", "Clientless Groups"],
            key="pa_net_gp_sub",
        )
        if gp_tab == "Portals":
            _show(
                parser.get_gp_portals(),
                key="pa_gp_portals",
                empty="No GP portals.",
                export_filename="pa_gp_portals.csv",
            )
        elif gp_tab == "Gateways":
            _show(
                parser.get_gp_gateways(),
                key="pa_gp_gw",
                empty="No GP gateways.",
                export_filename="pa_gp_gateways.csv",
            )
        elif gp_tab == "MDM":
            _show(
                parser.get_gp_mdm(),
                key="pa_gp_mdm",
                empty="No MDM configured.",
                export_filename="pa_gp_mdm.csv",
            )
        elif gp_tab == "Clientless Apps":
            _show(
                parser.get_gp_clientless_apps(),
                key="pa_gp_apps",
                empty="No clientless apps.",
                export_filename="pa_gp_clientless_apps.csv",
            )
        elif gp_tab == "Clientless Groups":
            _show(
                parser.get_gp_clientless_groups(),
                key="pa_gp_grps",
                empty="No clientless groups.",
                export_filename="pa_gp_clientless_groups.csv",
            )

    # ── QoS ───────────────────────────────────────────────────
    elif tab == "QoS":
        qos_tab = lazy_tabs(["QoS Interfaces", "QoS Profiles"], key="pa_net_qos_sub")
        if qos_tab == "QoS Interfaces":
            _show(
                parser.get_qos_interfaces(),
                key="pa_qos_intf",
                empty="No QoS interfaces.",
                export_filename="pa_qos_interfaces.csv",
            )
        elif qos_tab == "QoS Profiles":
            profiles = parser.get_qos_profiles()
            if not profiles:
                st.info("No QoS profiles.")
            else:
                qos_colors = {
                    "Real-Time": pal["row_disabled_bg"],
                    "High": "#3d2f18" if is_dark else "#fef3e2",
                    "Medium": "#193524" if is_dark else "#e8f8f0",
                }
                render_color_legend(list(qos_colors.items()), align="flex-start")
                st.markdown("<div style='margin-bottom:6px'></div>", unsafe_allow_html=True)

                for prof in profiles:
                    with st.expander(f"**{prof['name']}**"):

                        def _hl_qos(row):
                            pri = str(row.get("Priority", "")).lower()
                            if pri == "real-time":
                                return [f"background-color:{qos_colors['Real-Time']};color:{pal['text']}"] * len(row)
                            if pri == "high":
                                return [f"background-color:{qos_colors['High']};color:{pal['text']}"] * len(row)
                            if pri == "medium":
                                return [f"background-color:{qos_colors['Medium']};color:{pal['text']}"] * len(row)
                            return [""] * len(row)

                        if prof["classes"]:
                            st_table(
                                prof["classes"],
                                key=f"pa_qos_{prof['name']}",
                                style_fn=_hl_qos,
                                export_filename=f"pa_qos_{prof['name']}.csv",
                            )
                        else:
                            st.info("No classes.")
                st.caption(f"Total: {len(profiles)} profiles")

    # ── Network Profiles ──────────────────────────────────────
    elif tab == "Network Profiles":
        np_specs = {
            "GP-IPSec Crypto": (
                "get_gp_ipsec_crypto",
                "pa_gp_ipsec_c",
                "pa_gp_ipsec_crypto.csv",
                "No GP IPSec crypto profiles.",
            ),
            "IKE Gateways": (
                "get_ike_gateways",
                "pa_ike_gw",
                "pa_ike_gateways.csv",
                "No IKE gateways.",
            ),
            "IKE Crypto": (
                "get_ike_crypto_profiles",
                "pa_ike_c",
                "pa_ike_crypto.csv",
                "No IKE crypto profiles.",
            ),
            "IPSec Crypto": (
                "get_ipsec_crypto_profiles",
                "pa_ipsec_c",
                "pa_ipsec_crypto.csv",
                "No IPSec crypto profiles.",
            ),
            "Monitor": (
                "get_monitor_profiles",
                "pa_mon_p",
                "pa_monitor_profiles.csv",
                "No monitor profiles.",
            ),
            "Interface Mgmt": (
                "get_intf_mgmt_profiles",
                "pa_intf_mgmt",
                "pa_intf_mgmt_profiles.csv",
                "No interface management profiles.",
            ),
            "Zone Protection": (
                "get_zone_protection_profiles",
                "pa_zp_p",
                "pa_zone_protection_profiles.csv",
                "No zone protection profiles.",
            ),
            "LLDP Profiles": (
                "get_lldp_profiles",
                "pa_lldp_p",
                "pa_lldp_profiles.csv",
                "No LLDP profiles.",
            ),
            "BFD Profiles": (
                "get_bfd_profiles",
                "pa_bfd_p",
                "pa_bfd_profiles.csv",
                "No BFD profiles.",
            ),
        }
        np_tab = lazy_tabs(list(np_specs), key="pa_net_np_sub")
        meth, key, fname, empty = np_specs[np_tab]
        _show(getattr(parser, meth)(), key=key, empty=empty, export_filename=fname)

    # ── SD-WAN Interface Profiles ─────────────────────────────
    elif tab == "SD-WAN Profiles":
        _show(
            parser.get_sdwan_interface_profiles(),
            key="pa_sdwan_profs",
            empty="No SD-WAN interface profiles.",
            export_filename="pa_sdwan_interface_profiles.csv",
        )

    # ── IKE & IPSec Profiles (focused VPN view) ───────────────
    elif tab == "IKE & IPSec Profiles":
        vpn_np_specs = {
            "IKE Gateways": (
                "get_ike_gateways",
                "pa_vpn_ike_gw",
                "pa_ike_gateways.csv",
                "No IKE gateways.",
            ),
            "IKE Crypto": (
                "get_ike_crypto_profiles",
                "pa_vpn_ike_c",
                "pa_ike_crypto.csv",
                "No IKE crypto profiles.",
            ),
            "IPSec Crypto": (
                "get_ipsec_crypto_profiles",
                "pa_vpn_ipsec_c",
                "pa_ipsec_crypto.csv",
                "No IPSec crypto profiles.",
            ),
            "GP-IPSec Crypto": (
                "get_gp_ipsec_crypto",
                "pa_vpn_gp_ipsec_c",
                "pa_gp_ipsec_crypto.csv",
                "No GP IPSec crypto profiles.",
            ),
        }
        vpn_np_tab = lazy_tabs(list(vpn_np_specs), key="pa_vpn_np_sub")
        meth, key, fname, empty = vpn_np_specs[vpn_np_tab]
        _show(getattr(parser, meth)(), key=key, empty=empty, export_filename=fname)


def render_pa_network(parser: PaloNetworkParser):
    tab = lazy_tabs(
        [
            "Interfaces",
            "Zones",
            "VLANs",
            "Virtual Wires",
            "Virtual Router",
            "IPSec & GRE Tunnels",
            "DHCP",
            "DNS Proxy",
            "GlobalProtect",
            "QoS",
            "Network Profiles",
            "SD-WAN Profiles",
        ],
        key="pa_net_tab",
    )
    _render_pa_net_tab(parser, tab)


def render_pa_interfaces_section(parser: PaloNetworkParser) -> None:
    tab = lazy_tabs(
        ["Interfaces", "Zones", "VLANs", "Virtual Wires"],
        key="pa_intf_top_tab",
    )
    _render_pa_net_tab(parser, tab)


def render_pa_network_unified(parser: PaloNetworkParser) -> None:
    tab = lazy_tabs(
        [
            "Virtual Router",
            "DHCP",
            "DNS Proxy",
            "QoS",
            "SD-WAN Profiles",
            "Network Profiles",
        ],
        key="pa_net_unified_tab",
    )
    _render_pa_net_tab(parser, tab)


def render_pa_vpn_section(parser: PaloNetworkParser) -> None:
    tab = lazy_tabs(
        ["IPSec & GRE Tunnels", "GlobalProtect", "IKE & IPSec Profiles"],
        key="pa_vpn_top_tab",
    )
    _render_pa_net_tab(parser, tab)
