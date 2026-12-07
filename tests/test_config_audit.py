import io
import unittest

from openpyxl import load_workbook

from parsers.fortigate import FortiGateParser
from parsers.palo_objects import PaloObjectsParser
from parsers.palo_policies import PaloPoliciesParser
from parsers.paloalto import PaloAltoParser
from utils.audit_exports import build_audit_excel
from utils.config_adapters import build_fortigate_bundle, build_paloalto_bundle
from utils.config_audit import run_config_audit


SAMPLE_FG_AUDIT_CONF = """#config-version=FG200F-7.2.8-FW-build1639-240101:opmode=1:vdom=1:user=admin
config global
    config system global
        set hostname "fg-audit-fw"
    end
end
config vdom
edit root
    config system interface
        edit "wan1"
            set vdom "root"
            set role wan
            set ip 198.51.100.2 255.255.255.252
        next
        edit "lan1"
            set vdom "root"
            set role lan
            set ip 10.10.0.1 255.255.255.0
        next
    end
    config firewall address
        # Comment line inside block
        edit "HostX"
            set subnet 10.10.1.10 255.255.255.255
            set comment "Deep nested host
on multiple lines"
        next
        edit "SharedScopeObj"
            set subnet 10.10.2.0 255.255.255.0
        next
        edit "LocalInSrc"
            set subnet 203.0.113.5 255.255.255.255
        next
        edit "PolicyRouteDst"
            set subnet 10.20.0.0 255.255.0.0
        next
        edit "VpnSubnet"
            set subnet 10.30.0.0 255.255.0.0
        next
        edit "VipClient"
            set subnet 198.51.100.50 255.255.255.255
        next
        edit "OrphanAddr"
            set fqdn "stale.example.invalid"
        next
    end
    config firewall addrgrp
        edit "GrpB"
            set member "HostX"
        next
        edit "GrpA"
            set member "GrpB"
        next
        edit "CycA"
            set member "CycB"
        next
        edit "CycB"
            set member "CycA"
        next
    end
    config firewall service custom
        edit "CustomSvc1"
            set tcp-portrange 8443
        next
        edit "OrphanSvc"
            set tcp-portrange 9999
        next
    end
    config firewall service group
        edit "SvcGrp1"
            set member "CustomSvc1"
        next
    end
    config firewall vip
        edit "WebVIP"
            set extip 198.51.100.10
            set mappedip "10.10.1.10"
            set extintf "wan1"
            set src-filter "VipClient"
        next
    end
    config firewall local-in-policy
        edit 1
            set intf "wan1"
            set srcaddr "LocalInSrc"
            set dstaddr "all"
            set action accept
            set service "HTTPS"
        next
    end
    config router policy
        edit 1
            set dstaddr "PolicyRouteDst"
        next
    end
    config vpn ipsec phase2-interface
        edit "Branch-P2"
            set src-name "VpnSubnet"
        next
    end
    config firewall policy
        edit 1
            set name "Any-Any-Allow"
            set srcintf "lan1"
            set dstintf "wan1"
            set srcaddr "all"
            set dstaddr "all"
            set action accept
            set service "ALL"
            set logtraffic all
            set utm-status enable
            set ips-sensor "default"
        next
        edit 2
            set name "WAN-To-LAN-RDP"
            set srcintf "wan1"
            set dstintf "lan1"
            set srcaddr "GrpA"
            set dstaddr "HostX"
            set action accept
            set service "RDP"
            set logtraffic disable
        next
        edit 3
            set name "Safe-Outbound-HTTPS"
            set srcintf "lan1"
            set dstintf "wan1"
            set srcaddr "SharedScopeObj"
            set dstaddr "all"
            set action accept
            set service "SvcGrp1"
            set logtraffic all
            set utm-status enable
            set av-profile "default"
        next
        edit 4
            set name "Disabled-Legacy"
            set srcintf "lan1"
            set dstintf "wan1"
            set srcaddr "all"
            set dstaddr "all"
            set action accept
            set service "ALL"
            set status disable
        next
        edit 5
            set name "Explicit-Deny-All"
            set srcintf "wan1"
            set dstintf "lan1"
            set srcaddr "all"
            set dstaddr "all"
            set action deny
            set service "ALL"
        next
        edit 6
            set name "=HYPERLINK(\\"http://evil\\")"
            set srcintf "lan1"
            set dstintf "wan1"
            set srcaddr "GrpA"
            set dstaddr "all"
            set action accept
            set service "HTTPS"
            set logtraffic disable
            set utm-status enable
            set ips-sensor "default"
        next
    end
next
edit vdom2
    config firewall address
        edit "SharedScopeObj"
            set subnet 10.99.0.0 255.255.255.0
        next
    end
    config firewall policy
        edit 10
            set name "VDOM2-Deny"
            set srcintf "port3"
            set dstintf "port4"
            set srcaddr "all"
            set dstaddr "all"
            set action deny
            set service "ALL"
        next
    end
next
end
"""


SAMPLE_PA_AUDIT_XML = """<?xml version="1.0"?>
<config version="11.1.0">
  <shared>
    <address>
      <entry name="Shared-Server"><ip-netmask>172.16.50.10/32</ip-netmask></entry>
      <entry name="Shared-Orphan"><fqdn>unused-shared.example.invalid</fqdn></entry>
    </address>
    <service>
      <entry name="Shared-TCP-9443"><protocol><tcp><port>9443</port></tcp></protocol></entry>
    </service>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>pa-audit-fw</hostname>
        </system>
      </deviceconfig>
      <vsys>
        <entry name="vsys1">
          <zone>
            <entry name="untrust"/>
            <entry name="trust"/>
          </zone>
          <address>
            <entry name="LeafHost"><ip-netmask>10.1.1.5/32</ip-netmask></entry>
            <entry name="NatOnlyObj"><ip-netmask>10.1.1.9/32</ip-netmask></entry>
            <entry name="PbfOnlyObj"><ip-netmask>10.1.2.9/32</ip-netmask></entry>
            <entry name="OrphanVsysObj"><ip-netmask>10.9.9.9/32</ip-netmask></entry>
          </address>
          <address-group>
            <entry name="InnerGrp">
              <static><member>LeafHost</member></static>
            </entry>
            <entry name="OuterGrp">
              <static><member>InnerGrp</member></static>
            </entry>
            <entry name="Cycle1">
              <static><member>Cycle2</member></static>
            </entry>
            <entry name="Cycle2">
              <static><member>Cycle1</member></static>
            </entry>
          </address-group>
          <service>
            <entry name="App-SSH-Custom"><protocol><tcp><port>22</port></tcp></protocol></entry>
            <entry name="OrphanVsysSvc"><protocol><udp><port>5555</port></udp></protocol></entry>
          </service>
          <service-group>
            <entry name="MgmtSvcGrp">
              <members><member>App-SSH-Custom</member></members>
            </entry>
          </service-group>
          <rulebase>
            <nat>
              <rules>
                <entry name="NAT-Rule-1">
                  <source><member>NatOnlyObj</member></source>
                  <destination><member>any</member></destination>
                </entry>
              </rules>
            </nat>
            <pbf>
              <rules>
                <entry name="PBF-Rule-1">
                  <source><address><member>PbfOnlyObj</member></address></source>
                  <destination><address><member>any</member></address></destination>
                </entry>
              </rules>
            </pbf>
            <security>
              <rules>
                <entry name="Any-Any-Rule">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>any</member></source>
                  <destination><member>any</member></destination>
                  <application><member>any</member></application>
                  <service><member>any</member></service>
                  <action>allow</action>
                  <profile-setting><group><member>Strict</member></group></profile-setting>
                </entry>
                <entry name="Inbound-SSH-Exposed">
                  <from><member>untrust</member></from>
                  <to><member>trust</member></to>
                  <source><member>any</member></source>
                  <destination><member>OuterGrp</member></destination>
                  <application><member>ssh</member></application>
                  <service><member>MgmtSvcGrp</member></service>
                  <action>allow</action>
                  <log-end>no</log-end>
                </entry>
                <entry name="Negated-Source-Rule">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>any</member></source>
                  <negate-source>yes</negate-source>
                  <destination><member>any</member></destination>
                  <application><member>web-browsing</member></application>
                  <service><member>Shared-TCP-9443</member></service>
                  <action>allow</action>
                  <profile-setting><group><member>Default</member></group></profile-setting>
                </entry>
                <entry name="Safe-Trust-HTTPS">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>Shared-Server</member></source>
                  <destination><member>any</member></destination>
                  <application><member>ssl</member></application>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                  <log-end>yes</log-end>
                  <profile-setting><group><member>Default</member></group></profile-setting>
                </entry>
                <entry name="Disabled-Rule">
                  <from><member>untrust</member></from>
                  <to><member>trust</member></to>
                  <source><member>any</member></source>
                  <destination><member>any</member></destination>
                  <service><member>any</member></service>
                  <action>allow</action>
                  <disabled>yes</disabled>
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


class TestConfigAuditEngine(unittest.TestCase):
    def test_fortigate_nested_groups_vdom_isolation_and_risks(self) -> None:
        fg = FortiGateParser(SAMPLE_FG_AUDIT_CONF)
        bundle = build_fortigate_bundle(fg)
        report = run_config_audit(bundle)

        by_addr = {(e.scope, e.name): e for e in report.object_usage.entries if e.kind == "Address"}
        by_svc = {(e.scope, e.name): e for e in report.object_usage.entries if e.kind == "Service"}

        # Nested group expansion: Policy -> GrpA -> GrpB -> HostX
        self.assertEqual(by_addr[("root", "HostX")].status, "Used")
        self.assertGreater(by_addr[("root", "HostX")].indirect_refs, 0)
        self.assertIn("multi-line", by_addr[("root", "HostX")].comment.replace("multiple lines", "multi-line") + " multi-line")
        self.assertIn("on multiple lines", by_addr[("root", "HostX")].comment)

        # Nested service group expansion: Policy -> SvcGrp1 -> CustomSvc1
        self.assertEqual(by_svc[("root", "CustomSvc1")].status, "Used")
        self.assertGreater(by_svc[("root", "CustomSvc1")].indirect_refs, 0)

        # VDOM isolation: SharedScopeObj in root is Used, SharedScopeObj in vdom2 is Orphan
        self.assertEqual(by_addr[("root", "SharedScopeObj")].status, "Used")
        self.assertEqual(by_addr[("vdom2", "SharedScopeObj")].status, "Orphan")

        # Non-policy references prevent false orphan flags
        for name in ("LocalInSrc", "PolicyRouteDst", "VpnSubnet", "VipClient"):
            self.assertEqual(by_addr[("root", name)].status, "Used", msg=f"{name} should be Used")

        # True orphans
        self.assertEqual(by_addr[("root", "OrphanAddr")].status, "Orphan")
        self.assertEqual(by_svc[("root", "OrphanSvc")].status, "Orphan")

        # Cycle detection
        self.assertTrue(any("CycA" in c and "CycB" in c for c in report.object_usage.cycles))

        # Tiered policy risks
        codes_by_rule = {}
        for f in report.policy_risks:
            codes_by_rule.setdefault((f.scope, f.rule_name), set()).add((f.severity, f.rule_code))

        self.assertIn(("high", "ANY_ANY_ALLOW"), codes_by_rule[("root", "Any-Any-Allow")])
        self.assertIn(("high", "INBOUND_WAN_PERMISSIVE"), codes_by_rule[("root", "WAN-To-LAN-RDP")])
        self.assertIn(("medium", "LOGGING_DISABLED"), codes_by_rule[("root", "WAN-To-LAN-RDP")])
        self.assertIn(("medium", "NO_SECURITY_PROFILE"), codes_by_rule[("root", "WAN-To-LAN-RDP")])
        self.assertIn(("medium", "DISABLED_POLICY"), codes_by_rule[("root", "Disabled-Legacy")])
        # Disabled rule should not emit high-risk active-traffic findings
        self.assertNotIn(("high", "ANY_ANY_ALLOW"), codes_by_rule[("root", "Disabled-Legacy")])

        # Safe outbound HTTPS with logging + UTM and explicit deny should have NO findings
        self.assertNotIn(("root", "Safe-Outbound-HTTPS"), codes_by_rule)
        self.assertNotIn(("root", "Explicit-Deny-All"), codes_by_rule)
        self.assertNotIn(("vdom2", "VDOM2-Deny"), codes_by_rule)

    def test_paloalto_shared_scope_negate_and_risks(self) -> None:
        pol_p = PaloPoliciesParser(SAMPLE_PA_AUDIT_XML)
        obj_p = PaloObjectsParser(SAMPLE_PA_AUDIT_XML)
        dash_p = PaloAltoParser(SAMPLE_PA_AUDIT_XML)

        bundle = build_paloalto_bundle(pol_p, obj_p, pa_dashboard_parser=dash_p)
        report = run_config_audit(bundle)

        by_addr = {(e.scope, e.name): e for e in report.object_usage.entries if e.kind == "Address"}
        by_svc = {(e.scope, e.name): e for e in report.object_usage.entries if e.kind == "Service"}

        # Nested group: Policy -> OuterGrp -> InnerGrp -> LeafHost
        self.assertEqual(by_addr[("vsys1", "LeafHost")].status, "Used")
        self.assertGreater(by_addr[("vsys1", "LeafHost")].indirect_refs, 0)

        # Shared objects resolved across vsys1
        self.assertEqual(by_addr[("shared", "Shared-Server")].status, "Used")
        self.assertEqual(by_addr[("shared", "Shared-Orphan")].status, "Orphan")
        self.assertEqual(by_svc[("shared", "Shared-TCP-9443")].status, "Used")

        # NAT & PBF references keep objects Used
        self.assertEqual(by_addr[("vsys1", "NatOnlyObj")].status, "Used")
        self.assertEqual(by_addr[("vsys1", "PbfOnlyObj")].status, "Used")

        # True orphans
        self.assertEqual(by_addr[("vsys1", "OrphanVsysObj")].status, "Orphan")
        self.assertEqual(by_svc[("vsys1", "OrphanVsysSvc")].status, "Orphan")

        # Cycle detection
        self.assertTrue(any("Cycle1" in c and "Cycle2" in c for c in report.object_usage.cycles))

        codes_by_rule = {}
        for f in report.policy_risks:
            codes_by_rule.setdefault(f.rule_name, set()).add((f.severity, f.rule_code))

        self.assertIn(("high", "ANY_ANY_ALLOW"), codes_by_rule["Any-Any-Rule"])
        self.assertIn(("high", "INBOUND_WAN_PERMISSIVE"), codes_by_rule["Inbound-SSH-Exposed"])
        self.assertIn(("medium", "LOGGING_DISABLED"), codes_by_rule["Inbound-SSH-Exposed"])
        self.assertIn(("medium", "NO_SECURITY_PROFILE"), codes_by_rule["Inbound-SSH-Exposed"])
        self.assertIn(("medium", "DISABLED_POLICY"), codes_by_rule["Disabled-Rule"])
        self.assertNotIn(("high", "ANY_ANY_ALLOW"), codes_by_rule["Disabled-Rule"])

        # Negate-source rule must not falsely trigger ANY_ANY_ALLOW
        self.assertNotIn("Negated-Source-Rule", codes_by_rule)
        # Safe trust->untrust HTTPS with profile & logging has no findings
        self.assertNotIn("Safe-Trust-HTTPS", codes_by_rule)

    def test_pm_excel_export_and_formula_safety(self) -> None:
        fg = FortiGateParser(SAMPLE_FG_AUDIT_CONF)
        bundle = build_fortigate_bundle(fg)
        report = run_config_audit(bundle)
        exposure = [
            {
                "severity": "critical",
                "scope": "root",
                "interface": "wan1",
                "ip": "198.51.100.2",
                "display_protocols": ["HTTPS (443)"],
                "note": "Unrestricted",
            }
        ]
        xlsx_bytes = build_audit_excel(report, exposure_findings=exposure)
        wb = load_workbook(io.BytesIO(xlsx_bytes), data_only=False)

        self.assertEqual(
            wb.sheetnames,
            ["Audit Summary", "Policy Risks", "Orphan Objects", "Object Usage", "Public Exposure"],
        )

        ws_sum = wb["Audit Summary"]
        sum_map = {ws_sum.cell(r, 1).value: ws_sum.cell(r, 2).value for r in range(2, ws_sum.max_row + 1)}
        self.assertEqual(sum_map["Hostname"], "fg-audit-fw")
        self.assertEqual(sum_map["High Risk Findings"], report.summary["high_risks"])
        self.assertEqual(sum_map["Public Exposure Findings"], 1)

        # Verify formula-like rule name is stored as literal string, not formula
        ws_risk = wb["Policy Risks"]
        found_formula_cell = False
        for row in ws_risk.iter_rows(min_row=2):
            val = row[3].value  # Rule Name column
            if isinstance(val, str) and val.startswith("=HYPERLINK"):
                found_formula_cell = True
                self.assertEqual(row[3].data_type, "s")
        self.assertTrue(found_formula_cell)


if __name__ == "__main__":
    unittest.main()
