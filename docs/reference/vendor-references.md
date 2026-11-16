# Vendor-documentation references

A detection or a playbook step declared in `valkyrie-ir` carries references: each one cites the section of vendor
documentation that a claim about a log field or an audit activity comes from, as a dated edition of a pack from
[ir-reference-packs](https://github.com/elchacal801/ir-reference-packs). `valkyrie-ir references check` verifies
that every reference resolves and lists each one whose section changed or is gone in a later edition.

The registry holds playbook P0 (intake and coverage) of the Microsoft 365 pack, declared in
`valkyrie_ir/m365/catalog.py`, with 26 references; no detection is declared. `valkyrie-ir m365 report` contains the
vendor-documentation block of P0's references.

A reference is context. It is never a finding and never evidence.

## Reference grammar

```
<pack_id>:<target>@<edition_id>
```

| Part | Form |
|---|---|
| `pack_id` | Lower-case letters and digits in groups joined by single hyphens: `[a-z0-9]+(-[a-z0-9]+)*` |
| `target` | A unit ID (one article), or a unit ID, one dot and a section slug. Each is `[a-z0-9_-]+` |
| `edition_id` | A calendar date, `YYYY-MM-DD` |

A target without a dot names a whole unit; a target with one dot names one section of it.

```
ms-learn-ir:ms-ir-token-theft.investigation-triggers@2026-11-10     one section
ms-learn-ir:entra-concept-noninteractive-sign-ins@2026-11-10        a whole unit
```

Parsing is strict. White space, an upper-case letter, a second dot in the target, a date that is not on the calendar
and a reference longer than 512 characters are refused, each with its reason.

## Where references live

`src/valkyrie_ir/catalog.py` defines the types:

| Type | Fields |
|---|---|
| `Reference` | `ref` (the reference string) and `supports` (a short note, in VALKYRIE's own words, naming the claim the reference backs; required) |
| `Detection` | `id`, `title`, `attack` (ATT&CK technique IDs) and `references` |
| `PlaybookStep` | `id`, `text` and `references` |
| `Playbook` | `id`, `title` and `steps` |

A source pack declares module-level `DETECTIONS` and `PLAYBOOKS` tuples in its catalog module, which the pack's entry
in the source-type registry (`valkyrie_ir.registry`) names. `catalog.SOURCE_PACKS` is the catalog module of every
pack that has one, in pack order, and `catalog.registry()` collects them. No pack has a catalog module, so
`SOURCE_PACKS` is empty.

## Vendored records

```
src/valkyrie_ir/knowledge/reference/
  SOURCES.json
  <pack_id>/<edition_id>.json
```

Each record is an unchanged copy of a history record of ir-reference-packs. It holds, per unit, the URL, the title
and a hash of the introduction and, per section, an ID, a title and a SHA-256 content hash. It holds no article
text. Several editions of one pack can sit side by side.

`SOURCES.json` lists every record with its SHA-256, the source repository, tag, commit and path, and the date it was
fetched. The vendored records are:

| Record | Source |
|---|---|
| `ms-learn-ir/2026-11-10.json` | `history/ms-learn-ir/2026-11-10.json` at tag v0.1.0 |
| `ms-purview-exchange/2026-11-10.json` | `history/ms-purview-exchange/2026-11-10.json` at tag v0.1.0 |

The loader re-hashes every listed file and refuses one whose SHA-256 differs from `SOURCES.json`. It refuses a record
whose `schema_version` is not 1, whose pack or edition does not match its path, or that fails schema validation, and
a JSON file in the directory that `SOURCES.json` does not list. It opens no network connection. The records are part
of the installed package.

## The check

```bash
valkyrie-ir references check [--against FILE]... [--json] [--exit-code]
```

The command needs no case and no network. It:

1. verifies the vendored records as described above;
2. resolves every registered reference to a vendored pack, edition, and unit or section. A failure names the owner
   (`detection <id>` or `playbook <id>/<step id>`) and the reason: `malformed`, `unknown-pack`, `unknown-edition`,
   `unknown-unit` or `unknown-section`;
3. compares every resolved reference with each later vendored edition of its pack and with each `--against` record.

`--against FILE` names a later history record of a pack, downloaded by the maintainer and not vendored. The file
passes the same schema validation as a vendored record. Its pack must have a vendored edition or a registered
reference, and its edition must be later than the edition of every resolved reference to that pack. A file that
fails any of these is an error.

The comparison reports, without failing:

| Line starts with | Meaning |
|---|---|
| `changed:` | For a section reference, the section's hash differs. For a whole-unit reference, the introduction hash, a section hash or the set of section IDs differs; the line says which |
| `gone:` | The section, or the unit, is not in the later edition. For a section, the line says whether its unit still exists |
| `information:` | The hashes are the same, and the unit's URL or title, or a referenced section's title, differs |

A `changed:` or `gone:` line for a unit that still exists ends with its current title and URL.

Over the registry of this build the command verifies the vendored records and resolves P0's references:

```
vendored reference records: 2 verified against SOURCES.json
  ms-learn-ir 2026-11-10: 135 units, 1522 sections
  ms-purview-exchange 2026-11-10: 156 units, 1266 sections
26 registered reference(s): 0 error(s), 0 changed, 0 gone, 0 with a changed URL or title only
```

With an empty registry the last line reads `no references are registered: no detection or playbook declares one, so
nothing was resolved or compared`.

`--json` prints the result as one JSON object with the keys `schema_version`, `status` (`ok`, `drift` or `error`),
`registered_references`, `vendored`, `against`, `errors`, `drift` and `information`.

| Exit code | Meaning |
|---|---|
| 0 | Every reference resolves. Changed or gone sections may be listed |
| 1 | With `--exit-code` only: a referenced unit or section changed or is gone, and nothing is in error |
| 2 | Usage error |
| 3 | A reference is malformed or does not resolve, a vendored record fails its hash or schema, or an `--against` file is invalid |

`valkyrie-ir references list` prints every registered reference with its owner and its `supports` note, separated by
tabs.

The test suite runs the same check on the registry (`tests/test_valkyrie_ir_references.py`, and
`tests/test_valkyrie_ir_m365_report.py` through the command), and fails when a reference does not resolve or when a
vendored edition is neither the newest of its pack nor named by a reference.

## Vendoring a new edition

1. Download the history record `history/<pack_id>/<edition_id>.json` from a tagged release of ir-reference-packs.
2. Run `valkyrie-ir references check --against FILE` and read the `changed:` and `gone:` lines.
3. Copy the file, unchanged, to `src/valkyrie_ir/knowledge/reference/<pack_id>/<edition_id>.json`.
4. Add its entry to `SOURCES.json`: `path`, `sha256`, `source_repository`, `source_tag`, `source_commit`,
   `source_path` and `fetched`.
5. Run `valkyrie-ir references check`.

## Moving a reference forward

For each reference listed as `changed:` or `gone:`, read the vendor section in the newer edition and confirm that it
still supports the claim in the `supports` note. Then change the reference's edition to the newer one, or point it
at the section that now holds the claim, or change the detection or playbook step when the vendor's description
changed. When no reference names an older edition any more, delete its file and its `SOURCES.json` entry.

## Rendering in reports

`valkyrie_ir.references.render_markdown` turns a list of references into a block headed "Vendor documentation
(context, not evidence)". Each line gives the reference string, the unit title, the section title for a section
reference, the unit URL and "as of" the edition date. Titles and URLs are written as code spans, with control
characters, backticks and pipes replaced, as the SendGrid report writes strings from evidence.
`valkyrie_ir.references.render_json` returns the same entries, with the `supports` notes, in an object whose `kind`
is `vendor-documentation`. A reference that does not resolve raises an error; none is dropped.

No report calls these functions.
