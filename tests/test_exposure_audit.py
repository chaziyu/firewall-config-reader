import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from parsers.fortigate import FortiGateParser
from parsers.palo_device import PaloDeviceParser
from parsers.palo_network import PaloNetworkParser
from utils.exposure_audit import find_fortigate_exposure, find_paloalto_exposure
from utils.user_settings import load_settings, save_settings


FG_EXPOSURE_SAMPLE = """#config-version=FGT60F-7.2.8-FW-build1639-240515:opmode=0:vdom=0:user=admin
config system global
    set admin-port 8080
    set admin-sport 8443
    set admin-ssh-port 2222
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set trusthost1 0.0.0.0 0.0.0.0
    next
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 8.8.8.8 255.255.255.252
        set allowaccess ping https ssh
        set role wan
        config secondaryip
            edit 1
                set ip 1.1.1.2 255.255.255.252
                set allowaccess http
            next
        end
    next
    edit "wan2"
        set vdom "root"
        set ip 192.168.0.2 255.255.255.0
        set allowaccess https
        set role wan
    next
    edit "internal"
        set vdom "root"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess https ssh http
        set role lan
    next
end
config firewall local-in-policy
    edit 1
        set intf "wan1"
        set srcaddr "MGMT_ALLOW"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SSH"
    next
end
config firewall vip
    edit "SSH_DNAT"
        set extip 8.8.8.9
        set extintf "wan1"
        set extport 22
        set mappedip "10.10.10.50"
        set mappedport 22
        set protocol tcp
    next
    edit "NAT_GW"
        set extip 8.8.8.10
        set extintf "wan2"
        set extport 443
        set mappedip "10.10.10.60"
        set mappedport 443
        set protocol tcp
    next
end
config firewall policy
    edit 1
        set name "Allow-SSH-VIP"
        set srcintf "wan1"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "SSH_DNAT"
        set action accept
        set service "SSH"
    next
end
"""


PA_EXPOSURE_SAMPLE = """<config version="11.1.0" detail-version="11.1.4-h1">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>PA-TEST</hostname>
          <ip-address>8.8.8.10</ip-address>
          <netmask>255.255.255.0</netmask>
          <service>
            <disable-http>yes</disable-http>
            <disable-https>no</disable-https>
            <disable-ssh>no</disable-ssh>
          </service>
        </system>
      </deviceconfig>
      <network>
        <profiles>
          <interface-management-profile>
            <entry name="PUBLIC-STRICT">
              <https>yes</https>
              <ssh>yes</ssh>
              <permitted-ip>
                <entry name="203.0.113.10/32"/>
              </permitted-ip>
            </entry>
          </interface-management-profile>
        </profiles>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <interface-management-profile>PUBLIC-STRICT</interface-management-profile>
                <ip>
                  <entry name="1.1.1.5/30"/>
                </ip>
              </layer3>
            </entry>
            <entry name="ethernet1/2">
              <link-state>down</link-state>
              <layer3>
                <interface-management-profile>PUBLIC-STRICT</interface-management-profile>
                <ip>
                  <entry name="8.8.4.4/30"/>
                </ip>
              </layer3>
            </entry>
          </ethernet>
        </interface>
      </network>
      <vsys>
        <entry name="vsys1"/>
      </vsys>
    </entry>
  </devices>
</config>
"""


class ExposureAuditTests(unittest.TestCase):
    def test_fortigate_exposure_checks_direct_secondary_nat_and_vip(self):
        fg = FortiGateParser(FG_EXPOSURE_SAMPLE)
        findings = find_fortigate_exposure(fg)

        by_iface_ip = {(f["interface"], f["ip"]): f for f in findings}
        # wan1 primary has local-in restriction and only HTTPS/SSH -> warn
        self.assertIn(("wan1", "8.8.8.8"), by_iface_ip)
        self.assertEqual(by_iface_ip[("wan1", "8.8.8.8")]["severity"], "warn")
        self.assertEqual(
            by_iface_ip[("wan1", "8.8.8.8")]["display_protocols"],
            ["HTTPS (8443)", "SSH (2222)"],
        )

        # wan1 secondary exposes HTTP -> critical
        self.assertIn(("wan1", "1.1.1.2"), by_iface_ip)
        self.assertEqual(by_iface_ip[("wan1", "1.1.1.2")]["severity"], "critical")

        # wan2 is behind NAT and infers 8.8.8.10 from NAT_GW VIP
        self.assertIn(("wan2", "192.168.0.2 255.255.255.0"), by_iface_ip)
        wan2 = by_iface_ip[("wan2", "192.168.0.2 255.255.255.0")]
        self.assertEqual(wan2["severity"], "warn")
        self.assertEqual(wan2["targets"], [{"ip": "8.8.8.10", "port": 8443, "protocol": "HTTPS"}])

        # internal LAN IP is private -> not flagged
        self.assertFalse(any(f["interface"] == "internal" for f in findings))

        # SSH_DNAT VIP on port 22 with srcaddr=all -> critical
        vip_finding = by_iface_ip[("VIP: SSH_DNAT (wan1)", "8.8.8.9")]
        self.assertEqual(vip_finding["severity"], "critical")

    def test_paloalto_exposure_checks_mgt_and_dataplane(self):
        dev = PaloDeviceParser(PA_EXPOSURE_SAMPLE)
        net = PaloNetworkParser(PA_EXPOSURE_SAMPLE)
        findings = find_paloalto_exposure(dev, net)

        by_iface = {f["interface"]: f for f in findings}
        # MGT has no permitted-ip -> critical
        self.assertIn("Management (MGT)", by_iface)
        self.assertEqual(by_iface["Management (MGT)"]["severity"], "critical")
        self.assertEqual(by_iface["Management (MGT)"]["protocols"], ["HTTPS", "SSH"])

        # ethernet1/1 has permitted-ip and no HTTP -> warn
        self.assertIn("ethernet1/1", by_iface)
        self.assertEqual(by_iface["ethernet1/1"]["severity"], "warn")

        # ethernet1/2 has link-state=down -> skipped
        self.assertNotIn("ethernet1/2", by_iface)

    def test_online_lifecycle_setting_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "settings.json"
            with patch("utils.user_settings.get_settings_path", return_value=settings_path):
                self.assertTrue(load_settings()["online_lifecycle_checks"])
                save_settings({"online_lifecycle_checks": False})
                self.assertFalse(load_settings()["online_lifecycle_checks"])


if __name__ == "__main__":
    unittest.main()
