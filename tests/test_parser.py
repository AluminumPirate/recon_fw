"""Parser hardening: nmap XML is read by attribute (addrtype, portid, ...), never by position."""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from pathlib import Path

from recon_fw.modules.scan import ParsedHost, parse_nmap_hosts

FIXTURES = Path(__file__).parent / "fixtures"


def test_sn_sample_parses_ipv4_and_mac_in_either_order() -> None:
    # The sample lists ipv4-then-mac for host 1 and mac-then-ipv4 for host 2 on purpose.
    hosts = parse_nmap_hosts((FIXTURES / "nmap_sn_sample.xml").read_text())
    assert hosts == [
        ParsedHost(
            "192.168.56.101", "metasploitable", "08:00:27:AB:CD:EF", "Oracle VirtualBox virtual NIC"
        ),
        ParsedHost("192.168.56.1", None, "0A:00:27:00:00:12", "Unknown"),
    ]


def test_address_order_is_irrelevant_even_when_swapped_programmatically() -> None:
    root = ET.fromstring((FIXTURES / "nmap_sn_sample.xml").read_text())
    expected = parse_nmap_hosts(ET.tostring(root, encoding="unicode"))
    flipped = copy.deepcopy(root)
    for host in flipped.iter("host"):
        addrs = host.findall("address")
        first = list(host).index(addrs[0])
        for a in addrs:
            host.remove(a)
        for offset, a in enumerate(reversed(addrs)):
            host.insert(first + offset, a)
    assert parse_nmap_hosts(ET.tostring(flipped, encoding="unicode")) == expected


def test_mac_is_never_taken_as_an_ip_and_mac_only_host_is_not_a_host() -> None:
    xml = """<nmaprun>
      <host><status state="up"/><address addr="AA:BB:CC:00:00:01" addrtype="mac"/></host>
      <host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
      <host><status state="up"/><address addr="fe80::1" addrtype="ipv6"/>
        <address addr="10.0.0.3" addrtype="ipv4"/></host>
    </nmaprun>"""
    assert parse_nmap_hosts(xml) == [ParsedHost("10.0.0.3")]  # ipv4 preferred over ipv6


def test_hostname_chosen_by_type_attribute_not_position() -> None:
    xml = """<nmaprun><host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/>
      <hostnames><hostname name="typed.lab" type="user"/><hostname name="ptr.lab" type="PTR"/>
      </hostnames></host></nmaprun>"""
    assert parse_nmap_hosts(xml)[0].hostname == "ptr.lab"
