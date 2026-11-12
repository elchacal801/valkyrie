"""Offline reference data: tables that classify recipient domains and mail hosting, and vendored reference records.

The tables (data.py, platforms.py, lang.py) are dated and hand-compiled, not an authority. They were compiled on
2026-10-09 from general knowledge of the providers and naming conventions involved; they are incomplete and can be
wrong. Results derived from them are labeled heuristic in reports. The hosting-platform suffixes (platforms.py) were
compiled on 2026-10-10. Corrections belong in this package with a new compiled date.

The reference records (reference/<pack_id>/<edition_id>.json) are not hand-compiled. They are unchanged copies of
history records of the ir-reference-packs project: metadata of vendor documentation (per article its URL, title and
hashes, per section an ID, a title and a content hash) without the article text. reference/SOURCES.json records the
SHA-256 and origin of each file, and valkyrie_ir.references reads them.

The Microsoft 365 knowledge files (m365/<name>.json) are not hand-compiled from general knowledge either: each entry
names the page it rests on and the date the page was read. valkyrie_ir.knowledge.dated reads and checks them.
"""

from valkyrie_ir.knowledge.data import (  # noqa: F401
    COMMON_WORDS, COMPILED, CONSUMER_DOMAINS, COUNTRY_BY_CCTLD, GENERIC_USE_CCTLDS, IDN_CCTLD_ASCII, IDN_CCTLDS,
    INTENTS, MX_PROVIDERS, SECTORS, SUFFIX_TYPES, registrable_domain,
)
from valkyrie_ir.knowledge.platforms import PLATFORM_SUFFIXES  # noqa: F401


def common_words() -> frozenset:
    """COMMON_WORDS plus the words the language guesser knows (lower case)."""
    from valkyrie_ir.knowledge import lang
    return COMMON_WORDS | lang.ALL_WORDS
