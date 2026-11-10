# design-v3.md (recovered)

Original size: 81,933 characters (printed at 2026-10-11T23:01:31Z). State: fragments only: the first ~400 characters (preview), lines 108 to 122, and seven grep-matched lines (35, 112 to 118, 804, 805, 834, 870); together under 4% of the file.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

## Passage 1: VERBATIM, start of the document (agent preview)

Source: resultPreview of agent `revise:design-v2` (task w7v8s2m93), the agent that returned design v3. It is the JSON-escaped start of the structured result, cut at about 400 characters.

~~~~
{"design_md":"# VALKYRIE v0.3.0 and v0.3.1 design: Entra ID and Microsoft 365 (design v3, split release)\n\n**Date:** 2026-10-11. **Revision:** design v3 (revision 5). **Status:** proposed; maintainer decisions MD-1 to MD-4\nbinding; open questions in §16.2. **Code base:** `/home/user/v020-int` at `7fa73f5`. **Supersedes** design v2 ([V2])\nand revision 3 ([D3], `scratchpad/v030/out/design.md`) wh…
~~~~

## Passage 2: VERBATIM, grep-matched lines

Source: main-agent Bash `grep -n 'C9\|Q-29\|reader check\|format_version\|store_schema' design-v3.md` at 2026-10-12T00:50:01Z (tool_use ending `UT9yZ2Q2`). Each line is prefixed with its line number.

~~~~
35:| v0.2.0 | Reader check that refuses newer cases (§1.4 C9, Q-29) | — |
112:**C9 newer cases opened by older versions [R3-1], Q-29.** v0.2.0 gains, before 2026-11-06, a check in every command
114:above its version, an unknown `source_type` or role, or an entry with `store_schema` above 2. v0.3.0 sets `min_reader:
115:0.3.0` when it adds a Microsoft 365 entry, a `recognized` entry or a declaration, and writes `store_schema: 3` on every
118:**Tests.** v0.2.0: cases with `min_reader`, an `m365-ual` entry and `store_schema: 3` make `verify`, `sendgrid
804:| G0 | v0.2.0 reader check (Q-29) | 1.5 | Maintainer, by 11-06 | — | v0.2.0 test passes |
805:| N0 | Preparation: full text; knowledge schemas (2); contract (1); shape specifications and `shapecheck.py` (3); runbook (1); excerpts (1); truth schema; plan | 10 | Maintainer, 10-13 to 11-06 | — | Q-20 to Q-22, Q-29 answered |
834:Core items, coverage rules, identity, tenancy, the child-table contract, the reader check and the gates are never cut;
870:- **Q-29** (new) The v0.2.0 reader check of §1.4 before 2026-11-06 (1.5 days)? [Yes]
~~~~

## Passage 3: VERBATIM, lines 108 to 122 (§1.4, compatibility item C9 and its tests)

Source: main-agent Bash `sed -n 108,122p design-v3.md` at 2026-10-12T00:50:04Z (tool_use ending `YDibdj9Z`).

~~~~
`source_basis`, `recognition_basis`, `signin_kind`, `annotations`, role `recognized`, top-level `min_reader`; a case
without an audit checkpoint is a legacy case (C3, §2.6); SendGrid commands keep recording every evidence file as input
(C5); a v0.3.0 `recognized` entry is re-parsed by v0.3.1 only on `intake --reparse` (C8).

**C9 newer cases opened by older versions [R3-1], Q-29.** v0.2.0 gains, before 2026-11-06, a check in every command
that opens a case: it exits 3 ("this case needs valkyrie-ir <version> or later") when `case.json` has a `min_reader`
above its version, an unknown `source_type` or role, or an entry with `store_schema` above 2. v0.3.0 sets `min_reader:
0.3.0` when it adds a Microsoft 365 entry, a `recognized` entry or a declaration, and writes `store_schema: 3` on every
entry it adds; a SendGrid-only case stays readable by v0.2.0. The `v0.1.0` tag cannot be protected.

**Tests.** v0.2.0: cases with `min_reader`, an `m365-ual` entry and `store_schema: 3` make `verify`, `sendgrid
report`, `intake`, `case repair`, `evidence annotate` and `show` exit 3. v0.3.0: the [V2] compatibility job (a SendGrid
case through the new `verify`, report, shareable report and restricted export, byte-identical but for stamp, head and
version) plus v0.2.0 run against a v0.3.0 Microsoft 365 case, expecting the refusal. v0.3.1: a v0.3.0 Microsoft 365 case
through `verify`, `coverage` and `timeline`, compared with an allowlisted diff (added fields, rows from re-parsed
~~~~

## Everything else

[not recovered] The rest of the document was never printed: §0, the rest of §1, §2 to §15 (apart from the lines above), §16.2 open questions, sources and Review responses.

## Related text (not document text)

### R1. The maintainer decisions MD-1, MD-3 and MD-4 given to the design agent

Design v3 says (passage 1) that it applies the binding decisions MD-1 to MD-4. Their source text is the `THE MAINTAINER'S DECISIONS (binding)` block of the `v030-m0` workflow script; see workflows.md, section 2. MD-2 is cut there under the privacy gate.

### R2. Main-agent description at 2026-10-11T23:01:57Z (DESCRIPTION, not document text)

The parts about design v3; the parts about the lab, the staged excerpts and the trial are left out.

~~~~
**Design v3 is done.** It splits the work two ways:
- **v0.3.0:** intake, coverage, `timeline` and `pivot`.
- **v0.3.1:** detections, playbooks and the snapshot pack.

The roadmap edits are drafted. I'll apply them once v0.2.0 has landed, so they don't get mixed into that review.

The design dates its schedule (around March to July 2027) from engineer-day estimates for human developers. I'm not adopting those dates. I'll re-plan from our actual pace and from your capture window, which now starts today.

**One addition to v0.2.0 before it ships.** The design asks for a version check so that older `valkyrie-ir` versions refuse a case written by a newer one, rather than misreading it. I'll add it to v0.2.0 along with the review fixes.
~~~~

### R3. Main-agent restatement of §1.4 C9 as a v0.2.0 task

The `readercheck` item of the `v020-finish` workflow (2026-10-12T00:50:46Z), verbatim in workflows.md (last section).

### R4. Design v2 (the draft design v3 revises): agent previews (task w7v8s2m93)

`draft:design-v2`:

~~~~
{"design_md":"# VALKYRIE v0.3.0 and v0.3.1 design: Entra ID and Microsoft 365 (design v2, split release)\n\n**Date:** 2026-10-11. **Revision:** design v2 (revision 4 of the v0.3.0 design). **Status:** proposed; the maintainer's\ndecisions MD-1 to MD-4 (below) are binding and applied; the open questions are in §16.2. **Code base:**\n`/home/user/v020-int` at `7fa73f5` (2026-10-11, integrated v0.2.0)…
~~~~

`review:design-fit` (its first finding led to C9):

~~~~
1. **v0.2.0 has no forward-compatibility guard, so v0.2.0 `verify` passes a v0.3.0 case whose Microsoft 365 rows are wrong.** v0.2.0 ships 2026-11-06, so this can still be fixed.
   - **Where:** §1.4. C1 to C8 cover only an older case opened by a newer version.
   - **Why:** In `_verify_store` (`cli.py:1092–1115`), an entry with an unknown `source_type` gets `pack_for` → None and `is_activity_entr…
~~~~

`review:design-correctness`:

~~~~
1. **RT8 `Actor` lists mix the acting user with the client app. Treating the whole list as one principal either merges admins together or makes them all ambiguous.**
   - **Where:** §2.10, the link-evidence row "the entries of one RT8 `Actor` list" (`same_record`, merges). The identifier table types "RT8 `Actor`/`Target` entries with GUIDs" as `object_id`.
   - **Why:** I probed the Invictus `audi…
~~~~
