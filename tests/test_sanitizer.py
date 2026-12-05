import os
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

from parsers.fortigate import FortiGateParser
from parsers.palo_objects import PaloObjectsParser
from parsers.palo_policies import PaloPoliciesParser
from parsers.paloalto import PaloAltoParser
from utils.config_adapters import build_fortigate_bundle, build_paloalto_bundle
from utils.config_audit import run_config_audit
from utils.sanitizer import SanitizeOptions, sanitize_config

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")


SAMPLE_FG_RAW = """#config-version=FG200F-7.2.8-FW-build1639-240101:opmode=0:vdom=0:user=admin
#serial_number=FG200FT920999888
config system global
    set hostname "AcmeCorp-HQ-FW"
    set sn "FG200FT920999888"
end
config system admin
    edit "admin"
        set password ENC SH2abcdef1234567890abcdef1234567890
        set custom-sso-secret ENC ZZ9911223344556677889900aabbccdd
    next
    edit "john.doe"
        set password ENC SH2zyxwvuts9876543210zyxwvuts987654
    next
end
config system snmp community
    edit 1
        set name "SecretSnmpStr!"
    next
end
config system interface
    edit "wan1"
        set ip 203.10.20.1 255.255.255.0
        set allowaccess ping
        set role wan
    next
    edit "lan1"
        set ip 10.20.30.1 255.255.255.0
        set role lan
    next
end
config vpn certificate local
    edit "vpn_cert"
        set private-key "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAsecretkeydata12345
MIIEowIBAAKCAQEAsecretkeydata67890
-----END RSA PRIVATE KEY-----"
    next
end
config vpn ipsec phase1-interface
    edit "Branch-VPN"
        set remote-gw 203.10.20.2
        set psksecret ENC AAAAbbbbCCCCddddEEEEffff11112222
    next
end
config firewall address
    edit "AcmeCorp-App"
        set type fqdn
        set fqdn "app.acme.internal"
        set comment "Circuit ID 99123
Owner: Alice"
    next
    edit "FGD-Update"
        set type fqdn
        set fqdn "service.fortiguard.net"
    next
end
config firewall policy
    edit 1
        set name "Allow-AcmeCorp-App"
        set srcintf "lan1"
        set dstintf "wan1"
        set srcaddr "AcmeCorp-App"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set comments "Internal ticket #4412"
    next
end
"""


SAMPLE_PA_RAW = """<?xml version="1.0"?>
<config version="11.1.0">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>$5$supersecrethashvalue123456</phash>
      </entry>
      <entry name="netops.jane">
        <phash>$5$anothersecrethash987654</phash>
      </entry>
    </users>
  </mgt-config>
  <shared>
    <certificate>
      <entry name="gw-cert">
        <private-key>-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw
-----END PRIVATE KEY-----</private-key>
      </entry>
    </certificate>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>AcmeCorp-PA820</hostname>
          <serial>012801099887</serial>
          <ip-address>203.10.20.10</ip-address>
          <netmask>255.255.255.248</netmask>
          <snmp-setting>
            <access-setting>
              <version>
                <v2c>
                  <snmp-community-string>
                    <community>PrivateCommString</community>
                  </snmp-community-string>
                </v2c>
              </version>
            </access-setting>
          </snmp-setting>
        </system>
      </deviceconfig>
      <network>
        <ike>
          <gateway>
            <entry name="Branch-GW">
              <authentication>
                <pre-shared-key>
                  <key>SuperSecretIKEKey</key>
                </pre-shared-key>
              </authentication>
            </entry>
          </gateway>
        </ike>
      </network>
      <vsys>
        <entry name="vsys1">
          <address>
            <entry name="AcmeCorp-Server">
              <ip-netmask>203.10.20.10/29</ip-netmask>
              <description>Hosted by AcmeCorp DC team</description>
            </entry>
            <entry name="LDAP-Srv">
              <fqdn>ldap.acme.internal</fqdn>
            </entry>
          </address>
          <server-profile>
            <ldap>
              <entry name="Corp-LDAP">
                <bind-password>LdapBindSecret99</bind-password>
              </entry>
            </ldap>
          </server-profile>
          <rulebase>
            <security>
              <rules>
                <entry name="Allow-AcmeCorp">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>AcmeCorp-Server</member></source>
                  <destination><member>any</member></destination>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                  <description>Change ticket CHG-7788</description>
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


class TestConfigSanitizer(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_disable = os.environ.get("DISABLE_ONLINE_CHECKS")
        os.environ["DISABLE_ONLINE_CHECKS"] = "1"

    def tearDown(self) -> None:
        if self._prev_disable is None:
            os.environ.pop("DISABLE_ONLINE_CHECKS", None)
        else:
            os.environ["DISABLE_ONLINE_CHECKS"] = self._prev_disable

    def test_fortigate_secrets_only_preserves_topology_and_scrubs_secrets(self) -> None:
        res = sanitize_config(
            SAMPLE_FG_RAW,
            SanitizeOptions(mode="secrets_only"),
            filename="fg.conf",
        )
        self.assertTrue(res.parser_valid)
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.vendor, "FortiGate")

        # Secrets & PEM & SNMP scrubbed
        self.assertNotIn("SH2abcdef1234567890abcdef1234567890", res.sanitized_text)
        self.assertNotIn("ZZ9911223344556677889900aabbccdd", res.sanitized_text)
        self.assertNotIn("AAAAbbbbCCCCddddEEEEffff11112222", res.sanitized_text)
        self.assertNotIn("MIIEowIBAAKCAQEAsecretkeydata12345", res.sanitized_text)
        self.assertNotIn("SecretSnmpStr!", res.sanitized_text)
        self.assertIn("-----REDACTED PEM-----", res.sanitized_text)
        self.assertGreaterEqual(res.counts["secrets"], 4)
        self.assertEqual(res.counts["certificates"], 1)

        # Real IPs, hostname, serial, comments preserved for troubleshooting
        self.assertIn("203.10.20.1 255.255.255.0", res.sanitized_text)
        self.assertIn("10.20.30.1 255.255.255.0", res.sanitized_text)
        self.assertIn("AcmeCorp-HQ-FW", res.sanitized_text)
        self.assertIn("FG200FT920999888", res.sanitized_text)
        self.assertIn("Circuit ID 99123", res.sanitized_text)

    def test_fortigate_full_anonymize_preserves_subnets_model_and_references(self) -> None:
        res = sanitize_config(
            SAMPLE_FG_RAW,
            SanitizeOptions(
                mode="full_anonymize",
                shift_private_ips=False,
                mask_comments=True,
                custom_keywords=("AcmeCorp",),
            ),
            filename="fg.conf",
        )
        self.assertTrue(res.parser_valid)
        self.assertEqual(res.warnings, [])

        # Public IPs in same /24 map to same /24, netmask intact, private IP untouched
        self.assertIn("198.51.100.1 255.255.255.0", res.sanitized_text)
        self.assertIn("198.51.100.2", res.sanitized_text)
        self.assertIn("10.20.30.1 255.255.255.0", res.sanitized_text)

        # Shift private IPs when requested
        res_priv = sanitize_config(
            SAMPLE_FG_RAW,
            SanitizeOptions(mode="full_anonymize", shift_private_ips=True),
            filename="fg.conf",
        )
        self.assertNotIn("10.20.30.1", res_priv.sanitized_text)
        self.assertIn("255.255.255.0", res_priv.sanitized_text)

        # Hostname, serial (preserving FG200F model prefix), username, comments, domains
        self.assertIn('set hostname "FW-SANITIZED-01"', res.sanitized_text)
        fg = FortiGateParser(res.sanitized_text)
        self.assertEqual(fg.get_hardware_model(), "FG200F")
        self.assertNotIn("FG200FT920999888", res.sanitized_text)
        self.assertNotIn("john.doe", res.sanitized_text)
        self.assertNotIn("Circuit ID 99123", res.sanitized_text)
        self.assertNotIn("Internal ticket #4412", res.sanitized_text)
        self.assertIn("service.fortiguard.net", res.sanitized_text)
        self.assertNotIn("app.acme.internal", res.sanitized_text)

        # Custom keyword replacement keeps address <-> policy link intact
        self.assertNotIn("AcmeCorp", res.sanitized_text)
        audit = run_config_audit(build_fortigate_bundle(fg))
        addr_map = {e.name: e for e in audit.object_usage.entries if e.kind == "Address"}
        self.assertIn("ORG-01-App", addr_map)
        self.assertEqual(addr_map["ORG-01-App"].status, "Used")

    def test_paloalto_secrets_only(self) -> None:
        res = sanitize_config(
            SAMPLE_PA_RAW,
            SanitizeOptions(mode="secrets_only"),
            filename="pa.xml",
        )
        self.assertTrue(res.parser_valid)
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.vendor, "Palo Alto")

        for secret in (
            "$5$supersecrethashvalue123456",
            "SuperSecretIKEKey",
            "PrivateCommString",
            "LdapBindSecret99",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
        ):
            self.assertNotIn(secret, res.sanitized_text)

        self.assertIn("203.10.20.10/29", res.sanitized_text)
        self.assertIn("AcmeCorp-PA820", res.sanitized_text)
        self.assertIn("Hosted by AcmeCorp DC team", res.sanitized_text)

    def test_paloalto_full_anonymize_preserves_xml_and_references(self) -> None:
        res = sanitize_config(
            SAMPLE_PA_RAW,
            SanitizeOptions(
                mode="full_anonymize",
                mask_comments=True,
                custom_keywords=("AcmeCorp",),
            ),
            filename="pa.xml",
        )
        self.assertTrue(res.parser_valid)
        self.assertEqual(res.warnings, [])

        self.assertIn("198.51.100.10/29", res.sanitized_text)
        self.assertIn("255.255.255.248", res.sanitized_text)
        self.assertIn("<hostname>FW-SANITIZED-01</hostname>", res.sanitized_text)
        self.assertNotIn("012801099887", res.sanitized_text)
        self.assertNotIn("netops.jane", res.sanitized_text)
        self.assertNotIn("CHG-7788", res.sanitized_text)
        self.assertNotIn("ldap.acme.internal", res.sanitized_text)
        self.assertNotIn("AcmeCorp", res.sanitized_text)

        pol_p = PaloPoliciesParser(res.sanitized_text)
        obj_p = PaloObjectsParser(res.sanitized_text)
        dash_p = PaloAltoParser(res.sanitized_text)
        audit = run_config_audit(
            build_paloalto_bundle(pol_p, obj_p, pa_dashboard_parser=dash_p)
        )
        addr_map = {e.name: e for e in audit.object_usage.entries if e.kind == "Address"}
        self.assertIn("ORG-01-Server", addr_map)
        self.assertEqual(addr_map["ORG-01-Server"].status, "Used")

    def test_sanitizer_workspace_ui_smoke(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=15)
        at.session_state["workspace_mode"] = "Configuration Sanitizer"
        at.run()
        self.assertFalse(at.exception, f"Sanitizer workspace raised: {at.exception}")
        radio_opts = [opt for r in at.radio for opt in r.options]
        self.assertIn("Secrets Only (Internal Troubleshooting)", radio_opts)
        self.assertIn("Full Anonymization (Project & Knowledge Sharing)", radio_opts)

        # When a config is loaded, New Config button remains visible in sidebar
        at2 = AppTest.from_file(APP_PATH, default_timeout=15)
        at2.session_state["parsed_data"] = True
        at2.session_state["vendor"] = "FortiGate"
        at2.session_state["filename"] = "fg.conf"
        at2.session_state["raw_content"] = SAMPLE_FG_RAW.encode("utf-8")
        at2.session_state["workspace_mode"] = "Configuration Sanitizer"
        at2.run()
        self.assertFalse(at2.exception, f"Sanitizer with loaded config raised: {at2.exception}")
        sidebar_btn_labels = [b.label for b in at2.sidebar.button]
        self.assertIn("New Config", sidebar_btn_labels)


if __name__ == "__main__":
    unittest.main()
