"""Former names: what valkyrie-ir wrote in British spelling before the change to American spelling, and the current
name of each.

The builds that wrote the former names (up to commit 3750814) report version 0.2.0.dev1, as the builds after them do,
so the version a case, its audit log or a report records does not tell which names its files hold; the code looks for
the names themselves. Enrichment exports, answer files, import copies and case stores made by those builds are read
with these maps, so they keep working: ``enrich.py`` reads a former column name as the current one and a former
sector as the current sector, and ``llm.py`` reads a model answer that uses a former column name.
"""

# Answer columns: of the enrichment questions (domains.csv) and answer files (domains*.csv), of the copy an import
# keeps (import-<time>/domains.csv) and of the en_domain table in the case store.
COLUMNS = {"organisation": "organization"}

# Values of the fixed sector vocabulary (knowledge.SECTORS, vocabulary.json), lower case.
SECTORS = {"religious organisation": "religious organization"}


def former_columns(wanted, present) -> dict[str, str]:
    """{current name: former name} for each column in ``wanted`` that ``present`` (a header or a table's columns)
    holds only under its former name."""
    have = set(present or ())
    return {new: old for old, new in COLUMNS.items() if new in wanted and new not in have and old in have}
