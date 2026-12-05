import hashlib
import io
import os
import unittest
import zipfile
from pathlib import Path

from streamlit.testing.v1 import AppTest

import app as app_module

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")

SAMPLE_PA_XML = b"""<?xml version="1.0"?>
<config version="11.1.0" detail-version="11.1.13">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>klfo-fw</hostname>
          <ip-address>10.1.11.16</ip-address>
          <netmask>255.255.255.0</netmask>
          <timezone>Asia/Kuala_Lumpur</timezone>
        </system>
        <high-availability>
          <enabled>no</enabled>
        </high-availability>
      </deviceconfig>
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <ip><entry name="10.1.11.16/24"/></ip>
              </layer3>
            </entry>
          </ethernet>
        </interface>
      </network>
      <vsys>
        <entry name="vsys1">
          <zone>
            <entry name="trust">
              <network><layer3><member>ethernet1/1</member></layer3></network>
            </entry>
          </zone>
          <address>
            <entry name="web-srv"><ip-netmask>10.1.11.50/32</ip-netmask></entry>
          </address>
          <rulebase>
            <security>
              <rules>
                <entry name="Allow-Web">
                  <from><member>trust</member></from>
                  <to><member>trust</member></to>
                  <source><member>web-srv</member></source>
                  <destination><member>any</member></destination>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""

SAMPLE_FG_CONF = b"""#config-version=FG2H0G-7.4.13-FW-build2795-250101:opmode=0:vdom=0:user=admin
#serial_number=FG3H0E5818903787
config system global
    set hostname "deleumHQ"
    set timezone 57
end
config system dns
    set primary 192.168.42.43
    set secondary 192.168.42.44
end
config system ha
    set mode standalone
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 172.16.1.100 255.255.255.0
        set allowaccess ping
        set role wan
    next
end
config firewall address
    edit "LAN_NET"
        set subnet 10.0.0.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "Allow-Outbound"
        set srcintf "wan1"
        set dstintf "wan1"
        set srcaddr "LAN_NET"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""


class TestUnifiedUI(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_disable = os.environ.get("DISABLE_ONLINE_CHECKS")
        os.environ["DISABLE_ONLINE_CHECKS"] = "1"

    def tearDown(self) -> None:
        if self._prev_disable is None:
            os.environ.pop("DISABLE_ONLINE_CHECKS", None)
        else:
            os.environ["DISABLE_ONLINE_CHECKS"] = self._prev_disable

    def _run_vendor_sections(self, vendor: str, filename: str, raw: bytes) -> None:
        content_hash = hashlib.sha256(raw).hexdigest()
        for section in app_module.UNIFIED_SECTIONS:
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["parsed_data"] = True
            at.session_state["vendor"] = vendor
            at.session_state["filename"] = filename
            at.session_state["raw_content"] = raw
            at.session_state["content_hash"] = content_hash
            at.session_state["active_section"] = section
            at.run()
            self.assertFalse(
                at.exception,
                f"{vendor} section '{section}' raised exception: {at.exception}",
            )

    def test_palo_alto_all_unified_sections_render(self) -> None:
        self._run_vendor_sections("Palo Alto", "PA820_15092026.xml", SAMPLE_PA_XML)

    def test_fortigate_all_unified_sections_render(self) -> None:
        self._run_vendor_sections("FortiGate", "Deleum HQ.conf", SAMPLE_FG_CONF)

    def test_overview_consistency_between_vendors(self) -> None:
        for vendor, filename, raw, expected_text in [
            ("Palo Alto", "PA820_15092026.xml", SAMPLE_PA_XML, "klfo-fw"),
            ("FortiGate", "Deleum HQ.conf", SAMPLE_FG_CONF, "deleumHQ"),
        ]:
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["parsed_data"] = True
            at.session_state["vendor"] = vendor
            at.session_state["filename"] = filename
            at.session_state["raw_content"] = raw
            at.session_state["content_hash"] = hashlib.sha256(raw).hexdigest()
            at.session_state["active_section"] = "Overview"
            at.run()
            self.assertFalse(at.exception)
            rendered_md = "\n".join(m.value for m in at.markdown)
            self.assertIn("General Information", rendered_md)
            self.assertIn("High Availability", rendered_md)
            self.assertIn("Lifecycle &amp; Firmware" if "Lifecycle &amp; Firmware" in rendered_md else "Lifecycle & Firmware", rendered_md)
            self.assertIn(expected_text, rendered_md)

    def test_fortigate_overview_shows_full_dns_without_truncation(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=15)
        at.session_state["parsed_data"] = True
        at.session_state["vendor"] = "FortiGate"
        at.session_state["filename"] = "Deleum HQ.conf"
        at.session_state["raw_content"] = SAMPLE_FG_CONF
        at.session_state["content_hash"] = hashlib.sha256(SAMPLE_FG_CONF).hexdigest()
        at.session_state["active_section"] = "Overview"
        at.run()
        rendered_md = "\n".join(m.value for m in at.markdown)
        self.assertIn("192.168.42.43", rendered_md)
        self.assertIn("192.168.42.44", rendered_md)
        self.assertIn("Standalone mode", rendered_md)

    def test_secondary_subtabs_render_cleanly(self) -> None:
        # FortiGate VPN subtabs (covers _show_table regression fix)
        fg_hash = hashlib.sha256(SAMPLE_FG_CONF).hexdigest()
        for vpn_tab in ("IPSec Concentrator", "SSL-VPN Clients"):
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["parsed_data"] = True
            at.session_state["vendor"] = "FortiGate"
            at.session_state["filename"] = "Deleum HQ.conf"
            at.session_state["raw_content"] = SAMPLE_FG_CONF
            at.session_state["content_hash"] = fg_hash
            at.session_state["active_section"] = "VPN & Remote Access"
            at.session_state["fg_vpn_tab"] = vpn_tab
            at.run()
            self.assertFalse(at.exception, f"VPN subtab {vpn_tab} failed: {at.exception}")

        # FortiGate Security Profiles inside Objects & Security
        at = AppTest.from_file(APP_PATH, default_timeout=15)
        at.session_state["parsed_data"] = True
        at.session_state["vendor"] = "FortiGate"
        at.session_state["filename"] = "Deleum HQ.conf"
        at.session_state["raw_content"] = SAMPLE_FG_CONF
        at.session_state["content_hash"] = fg_hash
        at.session_state["active_section"] = "Objects & Security"
        at.session_state["fg_objects_sec_tab"] = "Security Profiles"
        at.run()
        self.assertFalse(at.exception)

        # Palo Alto Security Profiles subtabs
        pa_hash = hashlib.sha256(SAMPLE_PA_XML).hexdigest()
        for sp_tab in ("Anti-Spyware", "Vulnerability", "URL Filtering", "DoS Protection"):
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["parsed_data"] = True
            at.session_state["vendor"] = "Palo Alto"
            at.session_state["filename"] = "PA820_15092026.xml"
            at.session_state["raw_content"] = SAMPLE_PA_XML
            at.session_state["content_hash"] = pa_hash
            at.session_state["active_section"] = "Objects & Security"
            at.session_state["pa_obj_tab"] = "Security Profiles"
            at.session_state["pa_obj_sp_sub"] = sp_tab
            at.run()
            self.assertFalse(at.exception, f"PA Security subtab {sp_tab} failed: {at.exception}")

    def test_tsf_explorer_and_log_analyzer_fragments(self) -> None:
        from tsf.extractor import cleanup_session, validate_and_extract
        from tsf.indexer import build_file_index, drop_index

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("dir1/sample.log", "\n".join(f"line {i} ok" for i in range(600)))

        res = validate_and_extract(buf.getvalue(), filename="sample_tsf.zip")
        self.assertTrue(res.success, res.error)
        build_file_index(res.session_id, res.session_path)
        try:
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["tsf_session_id"] = res.session_id
            at.session_state["tsf_filename"] = "sample_tsf.zip"
            at.session_state["vendor"] = "TSF"
            at.session_state["tsf_section"] = "File Explorer"
            at.run()
            self.assertFalse(at.exception, f"TSF Explorer initial render failed: {at.exception}")

            at.button(key="dir_dir1").click().run()
            self.assertFalse(at.exception, f"TSF folder expand failed: {at.exception}")

            at.button(key="file_dir1/sample.log").click().run()
            self.assertFalse(at.exception, f"TSF file open failed: {at.exception}")

            at.button(key="tsf_page_next").click().run()
            self.assertFalse(at.exception, f"TSF pagination failed: {at.exception}")
            self.assertEqual(at.session_state["tsf_page"], 1)
        finally:
            drop_index(res.session_id)
            cleanup_session(res.session_id)

        at_log = AppTest.from_file(APP_PATH, default_timeout=15)
        at_log.session_state["workspace_mode"] = "Log Analyzer"
        at_log.session_state["readable_root"] = "standalone"
        at_log.session_state["readable_result"] = (
            [
                {
                    "File": "a.log",
                    "Timestamp": "2026-01-01 00:00:00",
                    "Level": "info",
                    "Category": "System",
                    "Event": "ok",
                    "State": "",
                    "Source": "",
                    "Destination": "",
                    "Session": "",
                    "Trace": "",
                    "Line": 1,
                    "Text": "line 1 ok",
                }
            ],
            False,
        )
        at_log.run()
        self.assertFalse(at_log.exception, f"Log Analyzer fragment failed: {at_log.exception}")
