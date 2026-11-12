"""IP classes: what kind of address an IP address is, with the same answer on every supported Python version.

``classify(ip)`` gives one of CLASSES (design section 6.11):

- ``private``: RFC 1918 networks, IPv6 unique local addresses and the local-use IPv4/IPv6 translation prefix;
- ``loopback``, ``link_local``, ``multicast``, ``documentation``;
- ``shared_100_64``: 100.64.0.0/10, the shared address space of carrier-grade NAT (RFC 6598), its own class so that
  a case can declare it internal;
- ``reserved``: every other special-purpose or unallocated range (this network, benchmarking, the IETF protocol
  assignment blocks, 240.0.0.0/4, IPv6 space outside 2000::/3 that no row below names);
- ``ipv4_mapped``: ::ffff:0:0/96, an IPv4 address written as IPv6 (``transition`` gives the IPv4 address and its
  class);
- ``public``: anything else, including the special-purpose addresses that the IANA registries mark globally
  reachable (anycast service addresses, AS112, AMT, ORCHIDv2, the NAT64 well-known prefix).

The ranges are written out below (RANGES), each with its RFC, from the IANA IPv4 and IPv6 Special-Purpose Address
Registries (https://www.iana.org/assignments/iana-ipv4-special-registry/ and
https://www.iana.org/assignments/iana-ipv6-special-registry/), both as updated on 2025-10-09 (REGISTRY_UPDATED).
Nothing here asks the ``ipaddress`` module what an address is (its ``is_private``, ``is_global``, ``is_reserved`` and
similar properties changed between Python 3.10, 3.12 and 3.13, and between patch releases) and nothing uses its text
forms, which differ too (``str`` of an IPv4-mapped address is ``::ffff:1.2.3.4`` on some versions and
``::ffff:102:304`` on others): ``ipaddress`` only parses the text into a number, and ``canonical`` writes the text
form (RFC 5952) itself.

The first range that holds the address decides, and RANGES is ordered most specific first, so the exceptions inside
a block (192.0.0.9 and 192.0.0.10 inside 192.0.0.0/24, the anycast and ORCHIDv2 blocks inside 2001::/23,
64:ff9b:1::/48 beside 64:ff9b::/96) come before the block.

**Transition prefixes.** 6to4 (2002::/16), Teredo (2001::/32) and the NAT64 prefixes carry an IPv4 address inside
the IPv6 one. Their class is that of the IPv6 address (6to4 and Teredo: ``public``, as addresses seen on the
Internet; the NAT64 well-known prefix: ``public``; the local-use NAT64 prefix: ``private``). ``transition`` gives the
mechanism, the IPv4 address inside and that address's class, so an IPv4 address inside an IPv6 one is never lost.

There is no class for addresses owned by Microsoft: the design names no dated source for Microsoft's ranges.
Input is untrusted text from evidence: a value that is not an IP address raises ValueError, and is never classed.
"""

import ipaddress
from dataclasses import dataclass

CLASSES = ("private", "loopback", "link_local", "shared_100_64", "documentation", "multicast", "reserved",
           "ipv4_mapped", "public")
REGISTRY_UPDATED = "2025-10-09"
MECHANISMS = ("ipv4_mapped", "6to4", "teredo", "nat64", "nat64_local")


@dataclass(frozen=True)
class Range:
    version: int
    network: int        # the first address, as a number
    prefix: int         # prefix length
    cls: str
    name: str           # the registry's name for the block
    source: str         # the RFC that defines it

    def holds(self, version: int, value: int) -> bool:
        bits = 32 if self.version == 4 else 128
        return version == self.version and value >> (bits - self.prefix) == self.network >> (bits - self.prefix)


def _r(text: str, cls: str, name: str, source: str) -> Range:
    net, _, plen = text.partition("/")
    addr = ipaddress.ip_address(net)
    return Range(addr.version, int(addr), int(plen), cls, name, source)


# Most specific first: the first range that holds an address decides its class.
RANGES: tuple[Range, ...] = (
    # ----- IPv4 (IANA IPv4 Special-Purpose Address Registry) -----
    _r("0.0.0.0/32", "reserved", "This host on this network", "RFC 1122 section 3.2.1.3"),
    _r("0.0.0.0/8", "reserved", "This network", "RFC 791 section 3.2"),
    _r("10.0.0.0/8", "private", "Private-Use", "RFC 1918"),
    _r("100.64.0.0/10", "shared_100_64", "Shared Address Space", "RFC 6598"),
    _r("127.0.0.0/8", "loopback", "Loopback", "RFC 1122 section 3.2.1.3"),
    _r("169.254.0.0/16", "link_local", "Link Local", "RFC 3927"),
    _r("172.16.0.0/12", "private", "Private-Use", "RFC 1918"),
    _r("192.0.0.0/29", "reserved", "IPv4 Service Continuity Prefix", "RFC 7335"),
    _r("192.0.0.8/32", "reserved", "IPv4 dummy address", "RFC 7600"),
    _r("192.0.0.9/32", "public", "Port Control Protocol Anycast", "RFC 7723"),
    _r("192.0.0.10/32", "public", "Traversal Using Relays around NAT Anycast", "RFC 8155"),
    _r("192.0.0.170/32", "reserved", "NAT64/DNS64 Discovery", "RFC 8880, RFC 7050 section 2.2"),
    _r("192.0.0.171/32", "reserved", "NAT64/DNS64 Discovery", "RFC 8880, RFC 7050 section 2.2"),
    _r("192.0.0.0/24", "reserved", "IETF Protocol Assignments", "RFC 6890 section 2.1"),
    _r("192.0.2.0/24", "documentation", "Documentation (TEST-NET-1)", "RFC 5737"),
    _r("192.31.196.0/24", "public", "AS112-v4", "RFC 7535"),
    _r("192.52.193.0/24", "public", "AMT", "RFC 7450"),
    _r("192.88.99.2/32", "reserved", "6a44-relay anycast address", "RFC 6751"),
    _r("192.88.99.0/24", "reserved", "Deprecated (6to4 Relay Anycast)", "RFC 7526"),
    _r("192.168.0.0/16", "private", "Private-Use", "RFC 1918"),
    _r("192.175.48.0/24", "public", "Direct Delegation AS112 Service", "RFC 7534"),
    _r("198.18.0.0/15", "reserved", "Benchmarking", "RFC 2544"),
    _r("198.51.100.0/24", "documentation", "Documentation (TEST-NET-2)", "RFC 5737"),
    _r("203.0.113.0/24", "documentation", "Documentation (TEST-NET-3)", "RFC 5737"),
    _r("224.0.0.0/4", "multicast", "Multicast", "RFC 5771"),
    _r("255.255.255.255/32", "reserved", "Limited Broadcast", "RFC 8190, RFC 919 section 7"),
    _r("240.0.0.0/4", "reserved", "Reserved", "RFC 1112 section 4"),
    # ----- IPv6 (IANA IPv6 Special-Purpose Address Registry) -----
    _r("::1/128", "loopback", "Loopback Address", "RFC 4291"),
    _r("::/128", "reserved", "Unspecified Address", "RFC 4291"),
    _r("::ffff:0:0/96", "ipv4_mapped", "IPv4-mapped Address", "RFC 4291"),
    _r("::/96", "reserved", "IPv4-compatible Address (deprecated)", "RFC 4291 section 2.5.5.1"),
    _r("64:ff9b::/96", "public", "IPv4-IPv6 Translation (well-known prefix)", "RFC 6052"),
    _r("64:ff9b:1::/48", "private", "IPv4-IPv6 Translation (local use)", "RFC 8215"),
    _r("100::/64", "reserved", "Discard-Only Address Block", "RFC 6666"),
    _r("100:0:0:1::/64", "reserved", "Dummy IPv6 Prefix", "RFC 9780"),
    _r("2001:1::1/128", "public", "Port Control Protocol Anycast", "RFC 7723"),
    _r("2001:1::2/128", "public", "Traversal Using Relays around NAT Anycast", "RFC 8155"),
    _r("2001:1::3/128", "public", "DNS-SD Service Registration Protocol Anycast", "RFC 9665"),
    _r("2001:2::/48", "reserved", "Benchmarking", "RFC 5180"),
    _r("2001:3::/32", "public", "AMT", "RFC 7450"),
    _r("2001:4:112::/48", "public", "AS112-v6", "RFC 7535"),
    _r("2001:10::/28", "reserved", "Deprecated (previously ORCHID)", "RFC 4843"),
    _r("2001:20::/28", "public", "ORCHIDv2", "RFC 7343"),
    _r("2001:30::/28", "public", "Drone Remote ID Protocol Entity Tags (DETs) Prefix", "RFC 9374"),
    _r("2001::/32", "public", "TEREDO", "RFC 4380, RFC 8190"),
    _r("2001::/23", "reserved", "IETF Protocol Assignments", "RFC 2928"),
    _r("2001:db8::/32", "documentation", "Documentation", "RFC 3849"),
    _r("2002::/16", "public", "6to4", "RFC 3056"),
    _r("2620:4f:8000::/48", "public", "Direct Delegation AS112 Service", "RFC 7534"),
    _r("3fff::/20", "documentation", "Documentation", "RFC 9637"),
    _r("5f00::/16", "reserved", "Segment Routing (SRv6) SIDs", "RFC 9602"),
    _r("2000::/3", "public", "Global Unicast", "RFC 4291 section 2.4"),
    _r("fc00::/7", "private", "Unique-Local", "RFC 4193"),
    _r("fe80::/10", "link_local", "Link-Local Unicast", "RFC 4291"),
    _r("fec0::/10", "reserved", "Site-Local Unicast (deprecated)", "RFC 3879"),
    _r("ff00::/8", "multicast", "Multicast", "RFC 4291"),
    _r("::/0", "reserved", "Not allocated for unicast (Reserved by IETF)", "RFC 4291 section 2.4"),
)
_IPV4_FALLBACK = Range(4, 0, 0, "public", "Not special-purpose", "IANA IPv4 Special-Purpose Address Registry")


@dataclass(frozen=True)
class Transition:
    """An IPv4 address carried inside an IPv6 one. For Teredo, ``ipv4`` is the client's public address (stored
    inverted in the last 32 bits, RFC 4380 section 4) and ``server`` the Teredo server's address."""
    mechanism: str
    ipv4: str
    ipv4_class: str
    server: str | None = None
    source: str = ""


def _parse(ip) -> tuple[int, int]:
    """(version, value) of an IP address given as text. Raises ValueError for anything else."""
    if not isinstance(ip, str):
        raise ValueError("an IP address is given as text")
    if ip != ip.strip() or not ip:
        raise ValueError("not an IP address (empty, or white space around it)")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("not an IP address") from None
    return addr.version, int(addr)


def _range(version: int, value: int) -> Range:
    for r in RANGES:
        if r.holds(version, value):
            return r
    return _IPV4_FALLBACK   # IPv6 always matches ::/0


def classify(ip: str) -> str:
    """The class (CLASSES) of the IP address ``ip`` (text: dotted IPv4 or any IPv6 form, a zone index allowed)."""
    return _range(*_parse(ip)).cls


def basis(ip: str) -> Range:
    """The range that decides the class of ``ip``: its class, the registry's name for it and its RFC."""
    return _range(*_parse(ip))


def _v4(value: int) -> str:
    return ".".join(str((value >> s) & 0xFF) for s in (24, 16, 8, 0))


def _v6(value: int) -> str:
    """RFC 5952 text: lower case, no leading zeros, the longest run of two or more zero groups (the first of equal
    runs) written as '::'; an IPv4-mapped address with its last 32 bits in dotted form (RFC 5952 section 5)."""
    if value >> 32 == 0xFFFF:
        return "::ffff:" + _v4(value & 0xFFFFFFFF)
    groups = [(value >> (112 - 16 * i)) & 0xFFFF for i in range(8)]
    best_start, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_len and j - i >= 2:
                best_start, best_len = i, j - i
            i = j
        else:
            i += 1
    text = [format(g, "x") for g in groups]
    if best_start < 0:
        return ":".join(text)
    return ":".join(text[:best_start]) + "::" + ":".join(text[best_start + best_len:])


def canonical(ip: str) -> str:
    """The text form of ``ip`` that every Python version writes the same: dotted IPv4, RFC 5952 IPv6 (a zone
    index is dropped)."""
    version, value = _parse(ip)
    return _v4(value) if version == 4 else _v6(value)


def canonical_network(net) -> str:
    """``net`` (an ipaddress network) as canonical text: its first address (canonical) and prefix length."""
    first = int(net.network_address)
    return f"{_v4(first) if net.version == 4 else _v6(first)}/{net.prefixlen}"


def transition(ip: str) -> Transition | None:
    """The IPv4 address inside an IPv4-mapped, 6to4, Teredo or NAT64 address, with its mechanism and class; None
    for any other address."""
    version, value = _parse(ip)
    if version != 6:
        return None
    r = _range(version, value)
    low = value & 0xFFFFFFFF
    if r.cls == "ipv4_mapped":
        v4 = low
        out = ("ipv4_mapped", None)
    elif r.name == "6to4":
        v4 = (value >> 80) & 0xFFFFFFFF
        out = ("6to4", None)
    elif r.name == "TEREDO":
        v4 = low ^ 0xFFFFFFFF
        out = ("teredo", _v4((value >> 64) & 0xFFFFFFFF))
    elif r.source == "RFC 6052":
        v4 = low
        out = ("nat64", None)
    elif r.source == "RFC 8215":
        # The local-use prefix leaves the position of the IPv4 address to the network that uses it (RFC 8215
        # section 4); the /96 form of RFC 6052 section 2.2 is the one that can be read without knowing the network.
        if (value >> 32) & ((1 << 48) - 1) != 0:
            return None
        v4 = low
        out = ("nat64_local", None)
    else:
        return None
    return Transition(out[0], _v4(v4), _range(4, v4).cls, out[1], r.source)


def ranges(cls: str) -> tuple[Range, ...]:
    """The ranges of class ``cls`` in RANGES."""
    if cls not in CLASSES:
        raise ValueError(f"{cls!r} is not one of {CLASSES}")
    return tuple(r for r in RANGES if r.cls == cls)


def range_text(r: Range) -> str:
    """A range as canonical text (network/prefix)."""
    return f"{_v4(r.network) if r.version == 4 else _v6(r.network)}/{r.prefix}"
