"""Offline reference data used to classify recipient domains and mail hosting.

Everything here is a dated, hand-compiled table, not an authority. The tables were compiled on 2026-10-09 from
general knowledge of the providers and naming conventions involved; they are incomplete and can be wrong. Results
derived from them are labelled heuristic in reports. The hosting-platform suffixes (platforms.py) were compiled on
2026-10-10. Corrections belong in this package with a new compiled date.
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
