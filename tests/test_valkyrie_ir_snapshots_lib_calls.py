"""The replacements of tests/snapshots_on_library.py are the functions the configuration pack calls: tests of the
pack run under the fixture call every replaced function at least once, so a pack change that stopped calling one
(and so stopped testing the library through it) fails here. Fixtures: those of tests/test_valkyrie_ir_config.py."""

from tests import snapshots_on_library as lib_fixture
from tests.snapshots_on_library import on_library  # noqa: F401
from tests import test_valkyrie_ir_config as config_tests

# imported through the module, so that pytest does not collect them here a second time
TESTS = (config_tests.test_two_snapshots_differences_and_leads, config_tests.test_repeated_pages_identical_and_differing,
         config_tests.test_a_list_change_shows_the_old_list)


def test_every_replaced_function_is_called_under_the_fixture(tmp_path):
    lib_fixture.CALLS.clear()
    for i, t in enumerate(TESTS):
        d = tmp_path / str(i)
        d.mkdir()
        t(d)
    assert set(lib_fixture.REPLACED) == {"states", "_diff_fields", "_set_changes", "_mixed", "snapshots"}
    names = {"states": "states", "_diff_fields": "diff_fields", "_set_changes": "set_changes", "_mixed": "mixed",
             "snapshots": "snapshots"}
    assert {k: lib_fixture.CALLS[v] > 0 for k, v in names.items()} == {k: True for k in names}, dict(lib_fixture.CALLS)
