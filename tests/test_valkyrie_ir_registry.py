"""The core source-type registry (valkyrie_ir.registry) and what is derived from it: the SendGrid source types of
valkyrie_ir.sendgrid.sources and catalog.SOURCE_PACKS. The drift test fails when a module declares DETECTIONS or
PLAYBOOKS without being some pack's catalog module, when a source type's pack is missing, or when a table prefix is
used by two packs.

Fixtures: synthetic. The registries checked for problems are built here from invented pack and source type names; the
modules scanned for declarations are the package's own source files and small files written here.
"""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from valkyrie_ir import catalog, ipintel, registry, store
from valkyrie_ir.registry import Pack, SourceType
from valkyrie_ir.sendgrid import sources

SRC = Path(__file__).resolve().parents[1] / "src"


def _declaring(root: Path) -> dict[str, list[str]]:
    """The modules under ``root`` (a folder that holds packages) that assign DETECTIONS or PLAYBOOKS at module level,
    found by reading the source, not by importing it: {module name: names assigned}."""
    out: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        names = []
        for node in tree.body:
            targets = node.targets if isinstance(node, ast.Assign) else \
                [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
            for t in targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name) and n.id in ("DETECTIONS", "PLAYBOOKS") and n.id not in names:
                        names.append(n.id)
        if names:
            parts = list(path.relative_to(root).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            out[".".join(parts)] = names
    return out


def _st(name: str, pack: str | None) -> SourceType:
    return SourceType(name, None, False, False, False, False, "synthetic", pack=pack)


# ----- the drift test -----------------------------------------------------------------------------------------------

def test_the_registry_has_no_problem():
    assert registry.problems() == []


def test_every_module_that_declares_detections_or_playbooks_is_a_packs_catalog_module():
    declaring = _declaring(SRC)
    assert set(declaring) <= set(registry.catalog_modules()), declaring
    for name in registry.catalog_modules():   # and every catalog module named is a module of the package
        assert (SRC / Path(*name.split("."))).with_suffix(".py").is_file() or \
            (SRC / Path(*name.split(".")) / "__init__.py").is_file(), name


def test_the_scan_finds_a_declaration_at_module_level_only(tmp_path):
    pkg = tmp_path / "somepack"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("PLAYBOOKS = ()\n")
    (pkg / "catalog.py").write_text("from x import y\nDETECTIONS: tuple = ()\n")
    (pkg / "other.py").write_text("def f():\n    DETECTIONS = ()\n    return DETECTIONS\nA, PLAYBOOKS = 1, ()\n")
    (pkg / "plain.py").write_text("X = 'DETECTIONS'\n")
    assert _declaring(tmp_path) == {"somepack": ["PLAYBOOKS"], "somepack.catalog": ["DETECTIONS"],
                                    "somepack.other": ["PLAYBOOKS"]}


def test_a_source_type_whose_pack_is_missing_or_does_not_list_it_is_a_problem():
    packs = (Pack("one", "one_", "m.one", ("one-a",)),)
    assert registry.problems(packs, (_st("one-a", "one"),)) == []
    assert registry.problems(packs, (_st("one-a", "one"), _st("two-a", "two"))) == [
        "source type 'two-a' names pack 'two', which is not declared"]
    assert registry.problems(packs, (_st("one-a", "one"), _st("one-b", "one"))) == [
        "source type 'one-b' is not listed by its pack 'one'"]
    assert registry.problems(packs, (_st("one-a", None),)) == [
        "source type 'one-a' names pack None, which is not declared",
        "pack 'one' lists source type 'one-a', which is not declared with it"]
    assert registry.problems(packs, ()) == ["pack 'one' lists source type 'one-a', which is not declared with it"]
    assert registry.problems(packs, (_st("one-a", "one"), _st("one-a", "one"))) == [
        "source type 'one-a' is declared more than once"]


def test_a_table_prefix_used_by_two_packs_is_a_problem():
    a, b = Pack("a", "x_", "m.a", ()), Pack("b", "x_", "m.b", ())
    assert registry.problems((a, b), ()) == ["packs 'a' and 'b' use one table prefix ('x_', 'x_')"]
    c = Pack("c", "x_y_", "m.c", ())   # a prefix that starts another one: a table name would fit both
    assert registry.problems((a, c), ()) == ["packs 'a' and 'c' use one table prefix ('x_', 'x_y_')"]
    assert registry.problems((a, Pack("a", "z_", "m.z", ())), ()) == ["pack 'a' is declared more than once"]
    assert registry.problems((Pack("e", "", "m.e", ()),), ()) == ["pack 'e' has no table prefix"]
    assert registry.problems((a, Pack("d", "xy_", "m.d", ())), ()) == []


def test_every_table_a_pack_creates_starts_with_its_prefix():
    for p in registry.PACKS:
        tables = registry.pack_module(p).tables()
        assert tables and all(t.startswith(p.prefix) for t in tables), (p.pack_id, tables)
    assert all(t.startswith("sg_") for t in store.TABLES)       # the SendGrid tables the store creates itself
    assert store.all_tables() == store.TABLES + registry.tables()


# ----- what is derived from it ---------------------------------------------------------------------------------------

def test_catalog_source_packs_is_the_catalog_module_of_every_pack_that_has_one(monkeypatch):
    assert catalog.SOURCE_PACKS == registry.catalog_modules() == ("valkyrie_ir.m365.catalog",)
    monkeypatch.setattr(registry, "PACKS", (Pack("p1", "p1_", "m.p1", (), "m.p1.catalog"),
                                            Pack("p2", "p2_", "m.p2", ()),
                                            Pack("p3", "p3_", "m.p3", (), "m.p3.catalog")))
    assert registry.catalog_modules() == ("m.p1.catalog", "m.p3.catalog")


def test_the_sendgrid_source_types_are_the_registrys():
    assert sources.SourceType is registry.SourceType
    assert sources.SOURCE_TYPES == registry.declared("sendgrid") == registry.SENDGRID_SOURCE_TYPES
    assert [s.name for s in sources.SOURCE_TYPES] == list(registry.PACKS[0].source_types)
    assert {(s.pack, s.store_schema, s.shapes) for s in sources.SOURCE_TYPES} == {("sendgrid", 2, ())}
    assert registry.source_names() == sources.names() + ("ip-intel", "m365-ual", "entra-signins", "entra-audit",
                                                         "exo-message-trace", "m365-snapshot")
    from valkyrie_ir.m365 import pack as m365
    assert registry.tables() == sources.tables() + ("ipintel_net",) + m365.TABLES
    assert registry.schema() == sources.schema() + "\n" + ipintel.SCHEMA + "\n" + m365.SCHEMA
    for name in sources.names():
        assert registry.source_type(name) is sources.get(name)
        assert registry.tables_written(name) == sources.tables_written(name)
        assert registry.store_schema(name) == 2
    assert registry.source_type("no-such-type") is None and registry.tables_written("no-such-type") == ()
    assert registry.store_schema("no-such-type") is None and registry.store_schema(None) is None


def test_the_core_reads_a_source_type_a_pack_registers_at_run_time(monkeypatch):
    st = sources.SourceType("sendgrid-later", None, False, False, False, False, "synthetic")
    monkeypatch.setattr(sources, "SOURCE_TYPES", sources.SOURCE_TYPES + (st,))
    monkeypatch.setattr(sources, "_BY_NAME", {**sources._BY_NAME, st.name: st})
    assert registry.source_names()[-7] == "sendgrid-later" and registry.source_type("sendgrid-later") is st


@pytest.mark.parametrize("module", ["valkyrie_ir.registry", "valkyrie_ir.catalog", "valkyrie_ir.references"])
def test_the_registry_and_the_catalog_load_no_pack_and_no_duckdb(module):
    code = (f"import sys, {module}\n"
            "bad = sorted(m for m in sys.modules if m == 'duckdb' or m.startswith('valkyrie_ir.sendgrid'))\n"
            "print(bad)\nsys.exit(1 if bad else 0)\n")
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=SRC)
    assert p.returncode == 0, p.stdout + p.stderr
