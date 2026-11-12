"""IP classes (valkyrie_ir.ipclass): the edge addresses of every range, IPv4 and IPv6, with expected values written
out as literals, so that the suite gives the same answers on Python 3.10, 3.12 and 3.13 or fails.

Fixtures: none. The addresses are the first and last addresses of the IANA special-purpose blocks (as the
registries list them, updated 2025-10-09), their neighbors, and the documentation ranges of RFC 5737, RFC 3849 and
RFC 9637.
"""

import ipaddress
import re
from pathlib import Path

import pytest

from valkyrie_ir import ipclass

SRC = Path(__file__).resolve().parents[1] / "src" / "valkyrie_ir" / "ipclass.py"

EDGES = [
    # this network, private, shared, loopback, link-local
    ("0.0.0.0", "reserved"), ("0.255.255.255", "reserved"), ("1.0.0.0", "public"),
    ("9.255.255.255", "public"), ("10.0.0.0", "private"), ("10.255.255.255", "private"), ("11.0.0.0", "public"),
    ("100.63.255.255", "public"), ("100.64.0.0", "shared_100_64"), ("100.127.255.255", "shared_100_64"),
    ("100.128.0.0", "public"),
    ("126.255.255.255", "public"), ("127.0.0.0", "loopback"), ("127.0.0.1", "loopback"),
    ("127.255.255.255", "loopback"), ("128.0.0.0", "public"),
    ("169.253.255.255", "public"), ("169.254.0.0", "link_local"), ("169.254.255.255", "link_local"),
    ("169.255.0.0", "public"),
    ("172.15.255.255", "public"), ("172.16.0.0", "private"), ("172.31.255.255", "private"), ("172.32.0.0", "public"),
    # 192.0.0.0/24 and its subranges
    ("191.255.255.255", "public"), ("192.0.0.0", "reserved"), ("192.0.0.7", "reserved"), ("192.0.0.8", "reserved"),
    ("192.0.0.9", "public"), ("192.0.0.10", "public"), ("192.0.0.11", "reserved"), ("192.0.0.169", "reserved"),
    ("192.0.0.170", "reserved"), ("192.0.0.171", "reserved"), ("192.0.0.172", "reserved"),
    ("192.0.0.255", "reserved"), ("192.0.1.0", "public"),
    # documentation and the other 192 blocks
    ("192.0.2.0", "documentation"), ("192.0.2.255", "documentation"), ("192.0.3.0", "public"),
    ("192.31.196.1", "public"), ("192.52.193.1", "public"),
    ("192.88.98.255", "public"), ("192.88.99.0", "reserved"), ("192.88.99.2", "reserved"),
    ("192.88.99.255", "reserved"), ("192.88.100.0", "public"),
    ("192.167.255.255", "public"), ("192.168.0.0", "private"), ("192.168.255.255", "private"),
    ("192.169.0.0", "public"), ("192.175.48.1", "public"),
    ("198.17.255.255", "public"), ("198.18.0.0", "reserved"), ("198.19.255.255", "reserved"),
    ("198.20.0.0", "public"),
    ("198.51.100.0", "documentation"), ("198.51.100.255", "documentation"),
    ("203.0.112.255", "public"), ("203.0.113.0", "documentation"), ("203.0.113.255", "documentation"),
    ("203.0.114.0", "public"),
    # multicast, reserved, broadcast
    ("223.255.255.255", "public"), ("224.0.0.0", "multicast"), ("239.255.255.255", "multicast"),
    ("240.0.0.0", "reserved"), ("255.255.255.254", "reserved"), ("255.255.255.255", "reserved"),
    ("8.8.8.8", "public"),
    # IPv6
    ("::", "reserved"), ("::1", "loopback"), ("::2", "reserved"), ("::1.2.3.4", "reserved"),
    ("::ffff:0:0", "ipv4_mapped"), ("::ffff:10.0.0.1", "ipv4_mapped"), ("::ffff:8.8.8.8", "ipv4_mapped"),
    ("::ffff:ffff:ffff", "ipv4_mapped"), ("::fffe:ffff:ffff", "reserved"), ("::1:0:0:0", "reserved"),
    ("64:ff9b::", "public"), ("64:ff9b::192.0.2.33", "public"), ("64:ff9b::ffff:ffff", "public"),
    ("64:ff9b::1:0:0", "reserved"), ("64:ff9b:1::", "private"), ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "private"),
    ("64:ff9b:2::", "reserved"),
    ("100::", "reserved"), ("100::ffff:ffff:ffff:ffff", "reserved"), ("100:0:0:1::", "reserved"),
    ("100:0:0:2::", "reserved"),
    ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("2000::", "public"), ("2001::", "public"), ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "public"),
    ("2001:0:ffff:ffff:ffff:ffff:ffff:ffff", "public"),
    ("2001:1::", "reserved"), ("2001:1::1", "public"), ("2001:1::2", "public"), ("2001:1::3", "public"),
    ("2001:1::4", "reserved"), ("2001:2::", "reserved"), ("2001:2:0:ffff::", "reserved"), ("2001:2:1::", "reserved"),
    ("2001:3::", "public"), ("2001:3:ffff::", "public"), ("2001:4:112::", "public"), ("2001:4:113::", "reserved"),
    ("2001:10::", "reserved"), ("2001:1f::", "reserved"), ("2001:20::", "public"), ("2001:2f::", "public"),
    ("2001:30::", "public"), ("2001:3f:ffff::", "public"), ("2001:40::", "reserved"),
    ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"), ("2001:200::", "public"),
    ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "public"), ("2001:db8::", "documentation"),
    ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "documentation"), ("2001:db9::", "public"),
    ("2002::", "public"), ("2002:c000:0204::1", "public"), ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "public"),
    ("2620:4f:8000::1", "public"),
    ("3ffe:ffff::", "public"), ("3fff::", "documentation"), ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "documentation"),
    ("3fff:1000::", "public"), ("4000::", "reserved"), ("5f00::", "reserved"), ("5f00:ffff::", "reserved"),
    ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"), ("fc00::", "private"), ("fd12:3456::1", "private"),
    ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "private"), ("fe00::", "reserved"),
    ("fe80::", "link_local"), ("fe80::1%eth0", "link_local"), ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "link_local"),
    ("fec0::", "reserved"), ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("ff00::", "multicast"), ("ff02::1", "multicast"), ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "multicast"),
]


@pytest.mark.parametrize("ip, cls", EDGES)
def test_the_class_of_each_edge_address(ip, cls):
    assert ipclass.classify(ip) == cls


def test_every_class_is_reached_and_each_has_a_source():
    assert {c for _, c in EDGES} == set(ipclass.CLASSES)
    for r in ipclass.RANGES:
        assert r.cls in ipclass.CLASSES and re.match(r"RFC \d+", r.source), r
        bits = 32 if r.version == 4 else 128
        assert r.network & ((1 << (bits - r.prefix)) - 1) == 0, r   # no host bits


def test_no_range_is_hidden_by_an_earlier_one():
    """RANGES is read first match wins, so a range inside an earlier one would never decide anything."""
    for i, a in enumerate(ipclass.RANGES):
        for b in ipclass.RANGES[i + 1:]:
            inside = b.version == a.version and b.prefix >= a.prefix and a.holds(b.version, b.network)
            assert not inside, (ipclass.range_text(a), ipclass.range_text(b))


def test_ranges_of_a_class_and_the_basis_of_a_class():
    assert [ipclass.range_text(r) for r in ipclass.ranges("shared_100_64")] == ["100.64.0.0/10"]
    assert [ipclass.range_text(r) for r in ipclass.ranges("ipv4_mapped")] == ["::ffff:0.0.0.0/96"]
    assert ipclass.basis("192.0.0.9").source == "RFC 7723"
    assert ipclass.basis("2001::1").name == "TEREDO"
    assert ipclass.basis("9.9.9.9").name == "Not special-purpose"
    with pytest.raises(ValueError):
        ipclass.ranges("microsoft")


def test_no_class_for_microsoft_owned_addresses():
    """The design names no dated source for Microsoft's ranges, so there is no such class."""
    assert not any("microsoft" in c for c in ipclass.CLASSES)
    assert ipclass.classify("40.76.4.15") == "public"


@pytest.mark.parametrize("ip, want", [
    ("::ffff:10.0.0.1", ("ipv4_mapped", "10.0.0.1", "private", None)),
    ("::ffff:8.8.8.8", ("ipv4_mapped", "8.8.8.8", "public", None)),
    ("::ffff:100.64.0.1", ("ipv4_mapped", "100.64.0.1", "shared_100_64", None)),
    ("2002:c000:0204::1", ("6to4", "192.0.2.4", "documentation", None)),
    ("2002:0a00:0001::", ("6to4", "10.0.0.1", "private", None)),
    # RFC 4380 section 4: server 65.54.227.120, client 192.0.2.45 stored inverted (3fff:fdd2), port 40000
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", ("teredo", "192.0.2.45", "documentation", "65.54.227.120")),
    ("64:ff9b::192.0.2.33", ("nat64", "192.0.2.33", "documentation", None)),
    ("64:ff9b::a00:1", ("nat64", "10.0.0.1", "private", None)),
    ("64:ff9b:1::c000:221", ("nat64_local", "192.0.2.33", "documentation", None)),
])
def test_the_ipv4_address_inside_a_transition_address(ip, want):
    t = ipclass.transition(ip)
    assert (t.mechanism, t.ipv4, t.ipv4_class, t.server) == want
    assert t.mechanism in ipclass.MECHANISMS and t.source.startswith("RFC")


@pytest.mark.parametrize("ip", ["192.0.2.1", "2001:db8::1", "::1", "::1.2.3.4", "64:ff9b::1:0:0",
                                "64:ff9b:1:2::c000:221", "fe80::1"])
def test_no_transition_for_other_addresses(ip):
    assert ipclass.transition(ip) is None


@pytest.mark.parametrize("ip, text", [
    ("::ffff:1.2.3.4", "::ffff:1.2.3.4"), ("::ffff:102:304", "::ffff:1.2.3.4"),
    ("0:0:0:0:0:ffff:0102:0304", "::ffff:1.2.3.4"), ("2001:DB8::1", "2001:db8::1"),
    ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"), ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"), ("::", "::"), ("::1", "::1"), ("1::", "1::"),
    ("fe80::1%eth0", "fe80::1"), ("::1.2.3.4", "::102:304"), ("192.0.2.1", "192.0.2.1"),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:0:4136:e378:8000:63bf:3fff:fdd2"),
])
def test_canonical_text_is_the_same_on_every_version(ip, text):
    """RFC 5952, with IPv4-mapped addresses in dotted form; str() of ipaddress differs here between versions."""
    assert ipclass.canonical(ip) == text


def test_canonical_network_text():
    assert ipclass.canonical_network(ipaddress.ip_network("::ffff:0:0/96")) == "::ffff:0.0.0.0/96"
    assert ipclass.canonical_network(ipaddress.ip_network("2001:DB8::/32")) == "2001:db8::/32"
    assert ipclass.canonical_network(ipaddress.ip_network("192.0.2.0/24")) == "192.0.2.0/24"


@pytest.mark.parametrize("bad", ["", " 192.0.2.1", "192.0.2.1 ", "192.0.2", "192.0.2.256", "010.0.0.1",
                                 "192.0.2.1/32", "2001:db8::/32", "example.com", "1.2.3.4%eth0", "::ffff:1.2.3",
                                 "2001:db8:::1"])
def test_text_that_is_not_an_address_raises_and_is_never_public(bad):
    with pytest.raises(ValueError) as e:
        ipclass.classify(bad)
    assert bad.strip() == "" or bad.strip() not in str(e.value)   # the value is not repeated in the message


@pytest.mark.parametrize("bad", [None, 3232235521, b"192.0.2.1", ipaddress.ip_address("192.0.2.1")])
def test_only_text_is_classified(bad):
    with pytest.raises(ValueError):
        ipclass.classify(bad)


def test_the_module_asks_ipaddress_no_property_of_an_address():
    """is_private, is_global and the other is_* properties changed between Python versions; str() of an address
    too. The module only parses with ipaddress."""
    code = SRC.read_text(encoding="utf-8")
    body = code.split('"""', 2)[2]   # past the module docstring, which names them
    assert not re.search(r"\.is_[a-z_]+", body)
    assert not re.search(r"\bstr\((addr|net|ip)", body)
    assert not re.search(r"\.(ipv4_mapped|sixtofour|teredo|compressed|exploded)\b", body)
