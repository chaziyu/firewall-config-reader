import unittest

from parsers.fortigate import FortiGateParser
from parsers.palo_device import PaloDeviceParser
from parsers.palo_network import PaloNetworkParser
from parsers.paloalto import PaloAltoParser


SAMPLE_FG_MULTI_VDOM = """#config-version=FGT60F-7.2.8-FW-build1639-240515:opmode=0:vdom=1:user=admin
#serial_number=FGT60FTK21000001
config global
    config system global
        set hostname "FW-CORE"
        set admin-port 8080
        set admin-sport 8443
        set admin-ssh-port 2222
    end
    config system admin
        edit "admin"
            set accprofile "super_admin"
            set trusthost1 10.10.0.0 255.255.0.0
            set two-factor enable
        next
        edit "noc"
            set accprofile "prof_admin"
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
        edit "port2"
            set vdom "corp"
            set ip 192.168.10.1 255.255.255.0
            set allowaccess https
        next
    end
end
config vdom
edit root
    config system sdwan
        set status enable
        config members
            edit 1
                set interface "wan1"
            next
        end
    end
    config firewall local-in-policy
        edit 1
            set intf "wan1"
            set srcaddr "MGMT_NET"
            set dstaddr "all"
            set action accept
            set service "HTTPS" "SSH"
        next
    end
    config firewall vip
        edit "WEB_DMZ"
            set extip 8.8.8.9
            set extintf "wan1"
            set extport 22
            set mappedip "10.0.0.10"
            set mappedport 22
            set protocol tcp
        next
    end
    config firewall policy
        edit 10
            set name "Allow-SSH-VIP"
            set srcintf "wan1"
            set dstintf "dmz"
            set srcaddr "all"
            set dstaddr "WEB_DMZ"
            set action accept
            set service "SSH"
        next
    end
next
edit corp
    config firewall local-in-policy
        edit 2
            set intf "port2"
            set srcaddr "all"
            set dstaddr "all"
            set action deny
            set service "ALL"
            set status disable
        next
    end
next
end
"""


SAMPLE_PANOS_XML = """<config version="11.1.0" detail-version="11.1.4-h1">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>PA-EDGE-01</hostname>
          <ip-address>8.8.8.10</ip-address>
          <netmask>255.255.255.0</netmask>
          <permitted-ip>
            <entry name="203.0.113.0/24"/>
          </permitted-ip>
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
            <entry name="WAN-MGMT">
              <https>yes</https>
              <ssh>yes</ssh>
              <permitted-ip>
                <entry name="198.51.100.0/24"/>
              </permitted-ip>
            </entry>
          </interface-management-profile>
        </profiles>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3>
                <interface-management-profile>WAN-MGMT</interface-management-profile>
                <ip>
                  <entry name="1.1.1.5/30"/>
                </ip>
                <ipv6>
                  <entry name="2606:4700::5/64"/>
                </ipv6>
              </layer3>
            </entry>
            <entry name="ethernet1/2">
              <link-state>down</link-state>
              <layer3>
                <interface-management-profile>WAN-MGMT</interface-management-profile>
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


class ParserEnhancementTests(unittest.TestCase):
    def test_fortigate_metadata_and_vdom_endpoints(self):
        fg = FortiGateParser(SAMPLE_FG_MULTI_VDOM)
        meta = fg.get_source_metadata()
        self.assertEqual(meta["hardware_model"], "FGT60F")
        self.assertEqual(meta["firmware_version"], "7.2.8")
        self.assertEqual(meta["firmware_build"], "build1639")
        self.assertEqual(meta["serial_number"], "FGT60FTK21000001")

        ifaces = {row["name"]: row for row in fg.parse_interface_endpoints()}
        self.assertEqual(ifaces["wan1"]["ip"], "8.8.8.8 255.255.255.252")
        self.assertEqual(ifaces["wan1"]["allowaccess"], ["ping", "https", "ssh"])
        self.assertEqual(len(ifaces["wan1"]["secondary_ips"]), 1)
        self.assertEqual(ifaces["wan1"]["secondary_ips"][0]["ip"], "1.1.1.2 255.255.255.252")
        self.assertEqual(ifaces["wan1"]["secondary_ips"][0]["allowaccess"], ["http"])
        self.assertEqual(ifaces["port2"]["vdom"], "corp")

        local_in = fg.parse_local_in_policies()
        self.assertEqual(len(local_in), 2)
        self.assertEqual(local_in[0]["vdom"], "root")
        self.assertEqual(local_in[0]["srcaddr"], ["MGMT_NET"])
        self.assertEqual(local_in[1]["vdom"], "corp")
        self.assertEqual(local_in[1]["status"], "disable")

        vips = fg.parse_vip_details()
        self.assertEqual(len(vips), 1)
        self.assertEqual(vips[0]["extip"], "8.8.8.9")
        self.assertEqual(vips[0]["extport"], "22")
        self.assertEqual(vips[0]["mappedip"], ["10.0.0.10"])

        pols = fg.parse_policy_endpoints()
        self.assertEqual(len(pols), 1)
        self.assertEqual(pols[0]["dstaddr"], ["WEB_DMZ"])
        self.assertEqual(pols[0]["action"], "accept")

        self.assertIn(("root", "wan1"), fg.parse_sdwan_member_interfaces())

        admins = {row["Name"]: row for row in fg.parse_admins()}
        self.assertEqual(admins["admin"]["Trusted Hosts"], "10.10.0.0 255.255.0.0")
        self.assertEqual(admins["admin"]["2FA"], "Enable")
        self.assertEqual(admins["noc"]["Trusted Hosts"], "Any")

    def test_fortigate_interface_types_for_highlighting(self):
        cfg = """config system interface
    edit "lan-sw"
        set type hard-switch
        set member "port1" "port2"
    next
    edit "agg0"
        set type aggregate
        set member "port3" "port4"
    next
    edit "DATA_128"
        set interface "agg0"
        set vlanid 128
        set ip 10.32.28.254 255.255.255.0
    next
end
"""
        fg = FortiGateParser(cfg)
        rows = {r["Name"].strip().lstrip("\u2517 "): r for r in fg.parse_interfaces()}
        self.assertEqual(rows["lan-sw"]["Type"], "Hardware Switch")
        self.assertEqual(rows["agg0"]["Type"], "Aggregate")
        self.assertEqual(rows["DATA_128"]["Type"], "VLAN")

    def test_paloalto_version_mgmt_and_dataplane_profiles(self):
        pa = PaloAltoParser(SAMPLE_PANOS_XML)
        info = pa.get_system_info()
        self.assertEqual(info["software_version"], "11.1.4-h1")
        self.assertEqual(info["detail_version"], "11.1.4-h1")
        self.assertEqual(info["schema_version"], "11.1.0")
        self.assertTrue(info["version_is_exact"])

        dev = PaloDeviceParser(SAMPLE_PANOS_XML)
        self.assertEqual(dev.get_mgmt_permitted_ips(), ["203.0.113.0/24"])
        self.assertEqual(dev.get_mgmt_interface()["Permitted IPs"], "203.0.113.0/24")

        net = PaloNetworkParser(SAMPLE_PANOS_XML)
        profiles = net.get_intf_mgmt_profiles()
        self.assertEqual(profiles[0]["Permitted IPs"], "198.51.100.0/24")

        eth_rows = {r["Interface"]: r for r in net.get_ethernet_interfaces()}
        self.assertEqual(eth_rows["ethernet1/1"]["Mgmt Profile"], "WAN-MGMT")

        candidates = {c["interface"]: c for c in net.get_interface_exposure_candidates()}
        self.assertEqual(candidates["ethernet1/1"]["management_profile"], "WAN-MGMT")
        self.assertEqual(candidates["ethernet1/1"]["ipv4_addresses"], ["1.1.1.5/30"])
        self.assertEqual(candidates["ethernet1/1"]["ipv6_addresses"], ["2606:4700::5/64"])
        self.assertEqual(candidates["ethernet1/2"]["link_state"], "down")


if __name__ == "__main__":
    unittest.main()
