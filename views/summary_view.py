import streamlit as st


def render_summary(parser, vendor="FortiGate"):
    if vendor == "FortiGate":
        from views.overview_view import render_fg_overview

        render_fg_overview(parser)
        return

    from views.overview_view import render_pa_overview

    render_pa_overview(parser)


def render_device_details(parser):
    """Render full device details card — FortiGate specific."""

    serial = parser.get_serial_number()
    firmware = parser.get_firmware_version()
    wan_ip = parser.get_wan_ip()
    ha = parser.get_ha_config()
    dns = parser.get_dns()

    st.subheader("🖥️ Device Details")

    # ── Row 1: Basic info ──────────────────────────────────────────────
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("**Hostname**")
        st.code(parser.get_hostname(), language=None)
    with c2:
        st.markdown("**Serial Number**")
        st.code(serial, language=None)
    with c3:
        st.markdown("**Firmware Version**")
        st.code(firmware, language=None)

    # ── Row 2: WAN + DNS ───────────────────────────────────────────────
    c4, c5, c6 = st.columns(3)
    with c4:
        st.markdown("**WAN IP / Netmask**")
        st.code(wan_ip, language=None)
    with c5:
        st.markdown("**Primary DNS**")
        st.code(dns["primary"], language=None)
    with c6:
        st.markdown("**Secondary DNS**")
        st.code(dns["secondary"], language=None)

    # ── Row 3: HA ──────────────────────────────────────────────────────
    st.markdown("**High Availability (HA)**")

    if not ha["enabled"]:
        st.info("HA: Disabled (Standalone)")
    else:
        ha_cols = st.columns(5)
        fields = [
            ("Status", "✅ Enabled"),
            ("Mode", ha.get("mode", "-")),
            ("Group Name", ha.get("group_name", "-")),
            ("Device Priority", ha.get("priority", "-")),
            ("Session Pickup", ha.get("session_pickup", "-")),
        ]
        for col, (label, value) in zip(ha_cols, fields):
            with col:
                st.markdown(f"**{label}**")
                st.code(value, language=None)
