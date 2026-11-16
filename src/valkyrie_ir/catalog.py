"""Detections and playbooks as declared data, with the vendor-documentation references each claim rests on.

A source pack declares module-level ``DETECTIONS`` and ``PLAYBOOKS`` tuples in its catalog module, which the core
source-type registry names (``valkyrie_ir.registry``, ``Pack.catalog_module``); SOURCE_PACKS is the catalog module of
every pack that has one, in pack order. ``registry()`` collects them, and ``Registry.walk()`` yields every
reference with its owner (a detection, or a playbook step) for ``valkyrie_ir.references.check``. The m365 pack's
catalog module (``valkyrie_ir.m365.catalog``) declares playbook P0; no pack declares a detection.

These types hold the text and the references. They run nothing: there is no detection logic here.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Iterator

from valkyrie_ir import registry as _source_registry

# Importable module names of the source packs' catalog modules, which declare DETECTIONS and PLAYBOOKS: derived from
# the source-type registry.
SOURCE_PACKS: tuple[str, ...] = _source_registry.catalog_modules()


def _text(value, what: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be a non-empty string, got {value!r}")


def _tuple_of(value, kind, what: str) -> None:
    if not isinstance(value, tuple) or not all(isinstance(v, kind) for v in value):
        raise ValueError(f"{what} must be a tuple of {kind.__name__}, got {value!r}")


@dataclass(frozen=True)
class Reference:
    """A reference to one unit or section of a vendored reference record (grammar: valkyrie_ir.references).

    ``supports`` names, in VALKYRIE's own words, the claim the reference backs. ``ref`` is checked by
    ``valkyrie_ir.references.check``, which reports a malformed one with its owner."""
    ref: str
    supports: str

    def __post_init__(self):
        if not isinstance(self.ref, str):
            raise ValueError(f"a reference must be a string, got {self.ref!r}")
        _text(self.supports, f"the 'supports' note of reference {self.ref!r}")


@dataclass(frozen=True)
class Detection:
    """A detection: its ID, title, ATT&CK technique IDs and the references its claims rest on."""
    id: str
    title: str
    attack: tuple[str, ...] = ()
    references: tuple[Reference, ...] = ()

    def __post_init__(self):
        _text(self.id, "a detection ID")
        _text(self.title, f"the title of detection {self.id!r}")
        _tuple_of(self.attack, str, f"'attack' of detection {self.id!r}")
        _tuple_of(self.references, Reference, f"'references' of detection {self.id!r}")


@dataclass(frozen=True)
class PlaybookStep:
    """One step of a playbook: its ID, its text and the references the text rests on."""
    id: str
    text: str
    references: tuple[Reference, ...] = ()

    def __post_init__(self):
        _text(self.id, "a playbook step ID")
        _text(self.text, f"the text of playbook step {self.id!r}")
        _tuple_of(self.references, Reference, f"'references' of playbook step {self.id!r}")


@dataclass(frozen=True)
class Playbook:
    """A playbook: its ID, title and steps."""
    id: str
    title: str
    steps: tuple[PlaybookStep, ...] = ()

    def __post_init__(self):
        _text(self.id, "a playbook ID")
        _text(self.title, f"the title of playbook {self.id!r}")
        _tuple_of(self.steps, PlaybookStep, f"'steps' of playbook {self.id!r}")
        _unique([s.id for s in self.steps], f"step ID in playbook {self.id!r}")


@dataclass(frozen=True)
class Owner:
    """What a reference belongs to: a detection, or a step of a playbook."""
    kind: str                 # "detection" or "playbook-step"
    id: str                   # the detection ID or the playbook ID
    step: str | None = None   # the step ID, for a playbook step

    @property
    def label(self) -> str:
        return f"detection {self.id}" if self.step is None else f"playbook {self.id}/{self.step}"

    def as_json(self) -> dict:
        return {"kind": self.kind, "id": self.id, "step": self.step}


def _unique(ids: list[str], what: str) -> None:
    seen = set()
    for i in ids:
        if i in seen:
            raise ValueError(f"duplicate {what}: {i!r}")
        seen.add(i)


@dataclass(frozen=True)
class Registry:
    """The detections and playbooks of every source pack."""
    detections: tuple[Detection, ...] = ()
    playbooks: tuple[Playbook, ...] = ()

    def __post_init__(self):
        _tuple_of(self.detections, Detection, "the registry's detections")
        _tuple_of(self.playbooks, Playbook, "the registry's playbooks")
        _unique([d.id for d in self.detections], "detection ID")
        _unique([p.id for p in self.playbooks], "playbook ID")

    def walk(self) -> Iterator[tuple[Owner, Reference]]:
        """Every reference with its owner: detections first, then playbook steps, in declared order."""
        for d in self.detections:
            for r in d.references:
                yield Owner("detection", d.id), r
        for p in self.playbooks:
            for s in p.steps:
                for r in s.references:
                    yield Owner("playbook-step", p.id, s.id), r


def registry() -> Registry:
    """The registry built from the DETECTIONS and PLAYBOOKS of each module in SOURCE_PACKS. A module that cannot be
    imported, or whose DETECTIONS or PLAYBOOKS is not a tuple of the right type, raises."""
    detections: list[Detection] = []
    playbooks: list[Playbook] = []
    for name in SOURCE_PACKS:
        module = importlib.import_module(name)
        for attr, kind, into in (("DETECTIONS", Detection, detections), ("PLAYBOOKS", Playbook, playbooks)):
            declared = getattr(module, attr, ())
            _tuple_of(declared, kind, f"{name}.{attr}")
            into.extend(declared)
    return Registry(tuple(detections), tuple(playbooks))
