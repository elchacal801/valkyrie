"""The IP intelligence pack (valkyrie_ir.ipintel): the analyst's CSV of networks, parsed whole or refused, stored in
ipintel_net with the record contract, verified, and looked up by longest prefix.

Fixtures: synthetic, written by the tests. The file layout is the one design section 6.11 gives
(network,asn,as_org,country[,label]); the networks are documentation ranges (RFC 5737, RFC 3849), the ASNs those
RFC 5398 reserves for documentation, and the organizations invented.
"""

import gzip
import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from valkyrie_ir import intake as driver, ipintel, registry, store
from valkyrie_ir.case import Case

GOOD = ("network,asn,as_org,country,label\r\n"
        "192.0.2.0/24,AS64496,Example Transit,NL,vpn exit\r\n"
        "198.51.100.0/25,64497,Example Hosting,us,\r\n"
        "\r\n"
        "2001:DB8:0:0::/48,AS64498,\"Example, Mobile\",DE,\r\n"
        "203.0.113.7,,,,analyst workstation\r\n")


@pytest.fixture
def pack(monkeypatch):
    """The pack as the source-type registry registers it."""
    if registry.source_type(ipintel.SOURCE) is None:
        monkeypatch.setattr(registry, "SOURCE_TYPES", registry.SOURCE_TYPES + registry.IPINTEL_SOURCE_TYPES)
        monkeypatch.setattr(registry, "PACKS", registry.PACKS + (registry.IPINTEL_PACK,))
    assert registry.problems() == []
    return ipintel


def _case(tmp_path) -> Case:
    return Case.init(tmp_path / "case")


def _file(case: Case, name: str, text, gz: bool = False) -> Path:
    p = case.evidence_dir / name
    data = text.encode("utf-8") if isinstance(text, str) else text
    p.write_bytes(gzip.compress(data) if gz else data)
    p.chmod(0o444)
    return p


def _opts(**kw) -> dict:
    o = {"source": "ip-intel", "max_uncompressed_bytes": 1 << 30, "expected_sha256": None,
         "collected_utc": None, "note": None, "filter": None, "received_from": None,
         "requested_start": None, "requested_end": None}
    o.update(kw)
    return o


def _intake(case: Case, files, **kw):
    con = store.connect(case, mode="intake", allowed_paths=[str(f) for f in files])
    try:
        store.ensure_tables(con, "ip-intel")
        res = driver.intake(case, con, list(files), _opts(**kw), lambda e, r, p: case.evidence.extend(e),
                            ipintel.READER)
        rows = con.execute("SELECT evidence_id, ordinal, record_id, row_sha256, line, network, asn, as_org, country, "
                           "label, CAST(raw AS VARCHAR) FROM ipintel_net ORDER BY evidence_id, ordinal").fetchall()
    finally:
        con.close()
    return res, rows


# ----- parsing --------------------------------------------------------------------------------------------------

def test_a_file_is_read_row_by_row_with_canonical_networks():
    p = ipintel.parse(("\ufeff" + GOOD).encode("utf-8"))
    assert p["header"] == ["network", "asn", "as_org", "country", "label"] and p["blank_lines"] == 1
    assert [(r["line"], r["columns"]) for r in p["rows"]] == [
        (2, {"network": "192.0.2.0/24", "asn": 64496, "as_org": "Example Transit", "country": "NL",
             "label": "vpn exit"}),
        (3, {"network": "198.51.100.0/25", "asn": 64497, "as_org": "Example Hosting", "country": "US",
             "label": None}),
        (5, {"network": "2001:db8::/48", "asn": 64498, "as_org": "Example, Mobile", "country": "DE",
             "label": None}),
        (6, {"network": "203.0.113.7/32", "asn": None, "as_org": None, "country": None,
             "label": "analyst workstation"})]
    four = ipintel.parse(b"network,asn,as_org,country\n::ffff:0:0/96,0,Example,ZZ\n")
    assert four["rows"][0]["columns"]["network"] == "::ffff:0.0.0.0/96" and four["header"][-1] == "country"


@pytest.mark.parametrize("text, msg", [
    ("", "line 1: the header is not"),
    ("Network,ASN,AS_Org,Country\n192.0.2.0/24,1,x,NL\n", "line 1: the header is not"),
    ("asn,network,as_org,country\n1,192.0.2.0/24,x,NL\n", "line 1: the header is not"),
    ("network,asn,as_org,country\n", "names no network after its header"),
    ("network,asn,as_org,country\n192.0.2.1/24,1,x,NL\n", "line 2: network is not a network in CIDR notation "
                                                          "(it has host bits set)"),
    ("network,asn,as_org,country\n192.0.2.0/33,1,x,NL\n", "line 2: network is not a network in CIDR notation "
                                                          "(it does not parse)"),
    ("network,asn,as_org,country\nexample.net,1,x,NL\n", "line 2: network is not a network"),
    ("network,asn,as_org,country\n fe80::/64,1,x,NL\n", "line 2: network is not a network"),
    ("network,asn,as_org,country\nfe80::%eth0/64,1,x,NL\n", "line 2: network is not a network"),
    ("network,asn,as_org,country\n,1,x,NL\n", "line 2: network is not a network"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x,NL\n10.0.0.0/8,2,y,NL\n192.0.2.0/24,3,z,NL\n",
     "line 4: the network of line 2 is listed again"),
    ("network,asn,as_org,country\n2001:db8::/32,1,x,NL\n2001:0DB8::/32,1,x,NL\n",
     "line 3: the network of line 2 is listed again"),
    ("network,asn,as_org,country\n192.0.2.0/24,4294967296,x,NL\n", "line 2: asn is above 4,294,967,295"),
    ("network,asn,as_org,country\n192.0.2.0/24,AS-1,x,NL\n", "line 2: asn is not an AS number"),
    ("network,asn,as_org,country\n192.0.2.0/24,064496,x,NL\n", "line 2: asn is not an AS number"),
    ("network,asn,as_org,country\n192.0.2.0/24,\uff16\uff14,x,NL\n", "line 2: asn is not an AS number"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x,NLD\n", "line 2: country is not a two-letter"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x,N1\n", "line 2: country is not a two-letter"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x\x1b[31m,NL\n", "line 2: as_org holds a control character"),
    ("network,asn,as_org,country,label\n192.0.2.0/24,1,x,NL,a\u2028b\n", "line 2: label holds a control character"),
    ("network,asn,as_org,country\n192.0.2.0/24,1, x,NL\n", "line 2: as_org has white space"),
    ("network,asn,as_org,country\n192.0.2.0/24,1," + "x" * 257 + ",NL\n", "line 2: as_org is longer than 256"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x\n", "line 2: 3 cell(s), the header names 4"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,x,NL,extra\n", "line 2: 5 cell(s), the header names 4"),
    ("network,asn,as_org,country\n192.0.2.0/24,,,\n", "line 2: the row states nothing about its network"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,\"two\nlines\",NL\n", "line 2: a value runs over more than one"),
    ("network,asn,as_org,country\n192.0.2.0/24,1,\"open,NL\n", "line 2: the line is not a CSV line"),
])
def test_a_line_that_does_not_fit_refuses_the_file_and_names_its_line_not_its_text(text, msg):
    with pytest.raises(ipintel.IpIntelError) as e:
        ipintel.parse(text.encode("utf-8"))
    assert msg in str(e.value)
    for secret in ("example.net", "Example", "x\x1b", "open", "lines", "AS-1", "NLD"):
        assert secret not in str(e.value)


def test_bytes_that_are_not_utf8_text_are_refused():
    with pytest.raises(ipintel.IpIntelError, match="line 3: the file is not valid UTF-8"):
        ipintel.parse(b"network,asn,as_org,country\n192.0.2.0/24,1,x,NL\n10.0.0.0/8,2,\xe9,NL\n")
    with pytest.raises(ipintel.IpIntelError, match="NUL bytes"):
        ipintel.parse("network,asn,as_org,country\n".encode("utf-16"))


# ----- intake through the driver --------------------------------------------------------------------------------

def test_intake_stores_every_row_with_the_record_contract(tmp_path, pack):
    case = _case(tmp_path)
    f = _file(case, "intel.csv", GOOD)
    res, rows = _intake(case, [f], note="from the analyst's notes")
    (e,) = res["added"]
    sha = hashlib.sha256(GOOD.encode("utf-8")).hexdigest()
    assert e["sha256"] == sha and e["role"] == "parsed" and e["source_type"] == "ip-intel"
    assert {k: e[k] for k in ("shape", "basis", "store_schema", "records_parsed", "records_rejected", "networks_ipv4",
                              "networks_ipv6", "rows_labeled", "blank_lines")} == {
        "shape": "ipintel.csv", "basis": "stated by analyst, not reproduced", "store_schema": 3,
        "records_parsed": 4, "records_rejected": 0, "networks_ipv4": 3, "networks_ipv6": 1, "rows_labeled": 2,
        "blank_lines": 1}
    assert e["line_stats"]["lines"] == 6 and e["note"] == "from the analyst's notes"
    assert [r[:2] + r[4:10] for r in rows] == [
        (1, 1, 2, "192.0.2.0/24", 64496, "Example Transit", "NL", "vpn exit"),
        (1, 2, 3, "198.51.100.0/25", 64497, "Example Hosting", "US", None),
        (1, 3, 5, "2001:db8::/48", 64498, "Example, Mobile", "DE", None),
        (1, 4, 6, "203.0.113.7/32", None, None, None, "analyst workstation")]
    for _eid, ordinal, rid, rsha, *_c, raw in rows:
        assert rid == hashlib.sha256(f"{sha}:{ordinal}".encode()).hexdigest()
        assert rsha == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert json.loads(rows[1][-1]) == {"network": "198.51.100.0/25", "asn": "64497", "as_org": "Example Hosting",
                                       "country": "us", "label": ""}   # the cells as written
    lines = ipintel.intake_lines(e)
    assert lines == ["4 network(s) (3 IPv4, 1 IPv6), 2 with a label; stated by analyst, not reproduced"]
    assert "stated by analyst, not reproduced" in ipintel.intake_warnings(e)[1][0]


def test_a_gzip_file_is_read_and_a_zip_is_refused(tmp_path, pack):
    case = _case(tmp_path)
    f = _file(case, "intel.csv.gz", GOOD, gz=True)
    res, rows = _intake(case, [f])
    assert res["added"][0]["records_parsed"] == 4 and len(rows) == 4 and "line_stats" not in res["added"][0]
    z = case.evidence_dir / "intel.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("intel.csv", GOOD)
    with pytest.raises(driver.IntakeError, match="a zip cannot be intaken as --source ip-intel"):
        _intake(case, [z])


def test_a_file_that_does_not_fit_stores_nothing(tmp_path, pack):
    case = _case(tmp_path)
    good = _file(case, "a.csv", GOOD)
    bad = _file(case, "b.csv", "network,asn,as_org,country\n192.0.2.0/24,1,Secret Org,NL\n192.0.2.1/24,2,x,NL\n")
    with pytest.raises(driver.IntakeError) as e:
        _intake(case, [bad])
    assert "line 3: network is not a network in CIDR notation" in str(e.value) and "not taken in" in str(e.value)
    assert "Secret Org" not in str(e.value)
    res, rows = _intake(case, [good])
    assert len(rows) == 4   # nothing of the refused file


@pytest.mark.parametrize("opt, flag", [({"requested_start": "2026-10-01T00:00:00Z"}, "--requested-start"),
                                       ({"ts_format": "%Y"}, "--ts-format"), ({"snapshot": "S1"}, "--snapshot"),
                                       ({"overrides": {"a": "b"}}, "--map"), ({"delimiter": ";"}, "--delimiter")])
def test_options_the_source_type_does_not_read_are_refused(tmp_path, pack, opt, flag):
    case = _case(tmp_path)
    f = _file(case, "intel.csv", GOOD)
    with pytest.raises(driver.IntakeError, match=f"{flag} does not apply to --source ip-intel"):
        _intake(case, [f], **opt)


def test_verify_store_checks_rows_against_raw_and_the_file(tmp_path, pack):
    case = _case(tmp_path)
    f = _file(case, "intel.csv", GOOD)
    res, _ = _intake(case, [f])
    e = res["added"][0]
    con = store.connect(case, mode="write-derived")
    try:
        assert ipintel.verify_store(con, case, e) == []
        con.execute("UPDATE ipintel_net SET asn = 1 WHERE ordinal = 2")
        assert ipintel.verify_store(con, case, e) == [
            "evidence 1: 1 ipintel_net row(s) fail the check of columns",
            "evidence 1: the ipintel_net rows are not the rows the file gives when read again"]
        con.execute("UPDATE ipintel_net SET asn = 64497 WHERE ordinal = 2")
        con.execute("UPDATE ipintel_net SET raw = '{\"network\":\"192.0.2.0/24\",\"asn\":\"1\",\"as_org\":\"x\","
                    "\"country\":\"NL\",\"label\":\"\"}' WHERE ordinal = 1")
        out = ipintel.verify_store(con, case, e)
        assert "evidence 1: 1 ipintel_net row(s) fail the check of row_sha256" in out
        assert "evidence 1: the ipintel_net rows are not the rows the file gives when read again" in out
        con.execute("DELETE FROM ipintel_net WHERE ordinal = 4")
        assert "evidence 1 has 3 ipintel_net rows, manifest says 4" in ipintel.verify_store(con, case, e)
    finally:
        con.close()


# ----- lookups --------------------------------------------------------------------------------------------------

def test_lookups_take_the_longest_prefix_from_every_file(tmp_path, pack):
    case = _case(tmp_path)
    a = _file(case, "a.csv", "network,asn,as_org,country\n192.0.2.0/24,64496,Wide,NL\n192.0.2.128/25,64497,Narrow,"
                             "NL\n2001:db8::/32,64498,Six,DE\n")
    b = _file(case, "b.csv", "network,asn,as_org,country,label\n192.0.2.128/25,64499,Other view,US,\n")
    _intake(case, [a, b])
    con = store.connect(case, mode="query")
    try:
        nets = ipintel.networks(con)
    finally:
        con.close()
    assert nets.present and nets.status == "4 network(s) of IP intelligence, stated by analyst, not reproduced"
    hit = nets.match("192.0.2.200")
    assert sorted((h["as_org"], h["evidence_id"], h["basis"]) for h in hit) == [
        ("Narrow", 1, "stated by analyst, not reproduced"), ("Other view", 2, "stated by analyst, not reproduced")]
    assert [h["as_org"] for h in nets.match("192.0.2.5")] == ["Wide"]
    assert [h["as_org"] for h in nets.match("2001:db8:1::1")] == ["Six"]
    mapped = nets.match("::ffff:192.0.2.5")
    assert [(h["as_org"], h["matched_as"]) for h in mapped] == [("Wide", "ipv4_mapped")]
    assert nets.match("198.51.100.1") == []
    with pytest.raises(ValueError):
        nets.match("not an address")


def test_a_case_without_ip_intelligence_says_so(tmp_path):
    case = _case(tmp_path)
    import duckdb
    con = duckdb.connect(":memory:")
    try:
        nets = ipintel.networks(con)
    finally:
        con.close()
    assert not nets.present and nets.status == "no IP intelligence in this case" == ipintel.NO_INTEL
    assert nets.match("192.0.2.1") == []
    assert case.root.exists()


# ----- the pack interface ---------------------------------------------------------------------------------------

def test_the_pack_interface(pack):
    assert ipintel.names() == ("ip-intel",) and ipintel.get("ip-intel").pack == "ipintel"
    assert ipintel.get("ip-intel").store_schema == 3 and ipintel.get("ip-intel").shapes == ("ipintel.csv",)
    assert ipintel.tables() == ("ipintel_net",) and all(t.startswith("ipintel_") for t in ipintel.tables())
    assert "evidence_id INTEGER NOT NULL" in ipintel.schema()
    assert ipintel.tables_written("ip-intel") == ("ipintel_net",) and ipintel.tables_written("x") == ()
    assert registry.pack_of("ip-intel").pack_id == "ipintel" and registry.store_schema("ip-intel") == 3
    assert registry.tables_written("ip-intel") == ("ipintel_net",)


def _nets(*rows):
    return ipintel.Networks({"evidence_id": 1, "ordinal": i, "record_id": str(i), "line": i + 1, "network": n,
                             "asn": a, "as_org": o, "country": None, "label": None}
                            for i, (n, a, o) in enumerate(rows, 1))


def test_a_transition_address_takes_the_longer_of_its_ipv6_and_ipv4_prefixes():
    """Rows ::/0 and 10.1.2.0/24: an IPv4-mapped address inside the /24 matches the /24 (as long as an IPv6 /120),
    never the IPv6 default route that holds every IPv6 address."""
    nets = _nets(("::/0", 64496, "Everything"), ("10.1.2.0/24", 64497, "Ten"))
    assert [(h["as_org"], h.get("matched_as")) for h in nets.match("::ffff:10.1.2.3")] == [("Ten", "ipv4_mapped")]
    assert [h["as_org"] for h in nets.match("::ffff:10.9.9.9")] == ["Everything"]   # no IPv4 row holds it
    assert [h["as_org"] for h in nets.match("2001:db8::1")] == ["Everything"]
    # a longer IPv6 prefix wins over the IPv4 one
    nets = _nets(("::ffff:10.1.2.0/124", 64496, "Six"), ("10.1.2.0/24", 64497, "Ten"))
    assert [h["as_org"] for h in nets.match("::ffff:10.1.2.3")] == ["Six"]
    # a tie: both statements, the IPv6 network first
    nets = _nets(("::ffff:10.1.2.0/120", 64496, "Six"), ("10.1.2.0/24", 64497, "Ten"))
    assert [h["as_org"] for h in nets.match("::ffff:10.1.2.3")] == ["Six", "Ten"]


@pytest.mark.parametrize("ip, mechanism", [("2002:a01:203::1", "6to4"), ("64:ff9b::a01:203", "nat64"),
                                           ("2001:0:4136:e378:8000:63bf:f5fe:fdfc", "teredo")])
def test_other_transition_addresses_are_looked_up_as_their_ipv4_address_too(ip, mechanism):
    nets = _nets(("::/0", 64496, "Everything"), ("2000::/3", 64498, "Global"), ("10.1.2.0/24", 64497, "Ten"))
    assert [(h["as_org"], h.get("matched_as")) for h in nets.match(ip)] == [("Ten", mechanism)]
    # the offset of 6to4 is 16 bits: an IPv4 /8 there (as /24) loses to the IPv6 /32 below
    if mechanism == "6to4":
        nets = _nets(("2002:a01::/32", 64496, "Six"), ("10.0.0.0/8", 64497, "Ten"))
        assert [h["as_org"] for h in nets.match(ip)] == ["Six"]
