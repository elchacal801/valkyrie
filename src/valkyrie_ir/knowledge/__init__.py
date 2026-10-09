"""Offline reference data used to classify recipient domains and mail hosting.

Everything here is a dated, hand-compiled table, not an authority. The tables were compiled on 2026-10-09 from
general knowledge of the providers and naming conventions involved; they are incomplete and can be wrong. Results
derived from them are labelled heuristic in reports. Corrections belong in this package with a new compiled date.
"""

from valkyrie_ir.knowledge.data import (  # noqa: F401
    COMPILED, CONSUMER_DOMAINS, COUNTRY_BY_CCTLD, GENERIC_USE_CCTLDS, INTENTS, MX_PROVIDERS, SECTORS,
    SUFFIX_TYPES,
)
