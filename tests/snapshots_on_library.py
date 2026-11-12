"""The SendGrid configuration pack's snapshot state run on valkyrie_ir.snapshots: a fixture that replaces the generic
functions of valkyrie_ir.sendgrid.config.state with the library's, so that the pack's own state tests run against
both implementations (design section 6.8). The pack's code is not changed; the replacements exist only while a test
that uses the fixture runs.

Replaced (each through the module attribute that every caller in the pack reads, so none keeps the pack's own):
``state.states`` (whose objects the library's ``merge`` then merges; the pack's ``merge`` has no other caller),
``state._diff_fields``, ``state._set_changes``, ``state._mixed`` and the
grouping half of ``state.snapshots`` (library ``group``; the pack's per-kind completeness loop runs as written in
the pack, on the library's groups). Not replaced: the pack's completeness rules (``completeness``, ``_paging`` and
the cursor, offset and limit rules), its per-request merging (``current``) and its per-kind differences
(``_kind_differences``), which are SendGrid's own and stay in the pack.
"""

import collections

import pytest

from valkyrie_ir import snapshots as lib
from valkyrie_ir.sendgrid.config import catalog, state
from valkyrie_ir.sendgrid.config.intake import PARENT, SNAPSHOT_SPAN_S
from valkyrie_ir.sendgrid.config.store import TIME_COLUMNS

CALLS: collections.Counter = collections.Counter()


def kind_of(kind: str) -> lib.SnapshotKind:
    """A SendGrid kind as the library declares it: its objects keyed by object_key, its time columns, the fields the
    pack never compares, and the lean template versions."""
    return lib.SnapshotKind(kind, (), ("object_key",), TIME_COLUMNS, None, (), ignored_fields=state.IGNORED_FIELDS,
                            lean=kind == "template_version")


def _states(objs):
    CALLS["states"] += 1
    return lib.states(objs, kind_of)


def _diff_fields(a, b):
    CALLS["diff_fields"] += 1
    return lib.diff_fields(a, b, kind_of(a["kind"]))


def _set_changes(base, a, b, s1, s2):
    CALLS["set_changes"] += 1
    return lib.set_changes(base, a, b, lambda key, x, y: state._changed(base, key, x, y, s1, s2))


def _mixed(rs):
    CALLS["mixed"] += 1
    return lib.mixed(rs, SNAPSHOT_SPAN_S)


def _snapshots(resp, st=None, show=None):
    """state.snapshots with the library's grouping; the per-kind part as the pack writes it."""
    CALLS["snapshots"] += 1
    out = lib.group(resp, SNAPSHOT_SPAN_S, collect={"regions": "region"})
    for s in out:   # in the pack's key order: 'region' after 'date_last', then 'kinds'
        s["region"] = "/".join(sorted(s["regions"])) or "not recorded"
    every = [k for k in dict.fromkeys(e.kind for e in catalog.ENDPOINTS) if k not in state.NOT_LISTED]
    for s in out:
        s["kinds"] = {}
        kinds = {r["kind"] for r in s["responses"]}
        core = catalog.CORE if s["view"] == PARENT else catalog.SUBUSER_CORE
        listed = every if s["view"] == PARENT else [k for k in every if k not in state.PARENT_ONLY]
        objs = st.get((s["snapshot"], s["view"]), {}) if st is not None else None
        for k in sorted(kinds | set(listed)):
            c = s["kinds"][k] = state.completeness(k, [r for r in s["responses"] if r["kind"] == k], s, show)
            c["core"] = k in core
            if objs is not None:
                c["objects"] = len(objs.get(k, {})) if c["responses"] - c["failed"] > 0 else None
    return out


REPLACED = {"states": _states, "_diff_fields": _diff_fields, "_set_changes": _set_changes,
            "_mixed": _mixed, "snapshots": _snapshots}


@pytest.fixture(autouse=True)
def on_library(monkeypatch):
    """The pack's state on the library for the test that runs."""
    for name, fn in REPLACED.items():
        assert callable(getattr(state, name)), name
        monkeypatch.setattr(state, name, fn)
    yield
