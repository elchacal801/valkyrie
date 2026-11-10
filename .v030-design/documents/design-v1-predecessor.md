# design.md: the first v0.3.0 design, revision 3 (predecessor of design-v3.md, not itself on the lost list) (recovered)

Original size: 129,738 bytes. State: partial: the heading outline, §0 Summary (lines 24 to 49) and §11 Build order (lines 1015 to 1104) survive verbatim.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

This is NOT design v3. It is the design returned by the first workflow (ws1voxprn), which design v2 and v3 build on and supersede.

## Passage 1: VERBATIM, heading outline and Q-lines

Source: main-agent Bash at 2026-10-11T18:29:55Z (tool_use ending `1Yx931og`).

~~~~
1:# VALKYRIE v0.3.0 design: Entra ID and Microsoft 365
24:## 0. Summary
50:## 1. Package and module layout
52:### 1.1 The seam v0.2.0 has [L1], [L12]
96:### 1.2 Target layout
124:### 1.3 Registry and pack interface v2
141:### 1.4 Compatibility with v0.2.0 cases
165:### 1.5 Command line
190:## 2. Core
192:### 2.1 Coverage
264:### 2.2 Field states and roles
290:### 2.3 Time model
321:### 2.4 Snapshots
370:### 2.5 Tables
395:### 2.6 Audit-log tail append
411:### 2.7 DuckDB hardening
448:### 2.8 IP classes and IP intelligence
461:### 2.9 Actors
478:### 2.10 Knowledge files
490:### 2.11 Joins and source independence
504:### 2.12 Intake bookkeeping at scale [R1-9], [R1-15]
523:## 3. Findings ledger
583:## 4. Detections
680:## 5. Playbooks
713:## 6. Parsers
842:## 7. Synthetic tenant generator
889:## 8. Claude Code plugin and published evaluation
932:## 9. Privacy and security
989:## 10. Withdrawal of `analyze_cloud_logs`
1015:## 11. Build order
1017:### 11.1 Sizes and the sequential plan [R1-1]
1046:### 11.2 Alternatives for Q-1
1056:### 11.3 Packaging and CI [R1-13]
1065:### 11.4 New tests
1072:### 11.5 Questions for the maintainer (proposed answer in brackets)
1105:## Appendix A. Sources (fetched 2026-10-11; S21, S37, S38 unused)
1157:## Appendix B. Local checks
1217:## Appendix C. Unverified or not re-fetched, and how each closes
1247:## Review responses
45:  2026-11-09 reaches the pre-release about 2027-07-16, with no contingency. **Q-1** offers two engineers (about
1026:| M0 Preparation | 2026-10-12 to 11-06 | 6 | ADR and regenerated full text; schemas of knowledge files and `GROUND_TRUTH.json`; expected-findings files for the seven M4a scenarios; runbook draft; public excerpts with provenance and `NOTICE` lines [TP] | Answers to Q-1 to Q-19 |
1030:| **Checkpoint** | 01-29 | — | Re-plan from measured pace; with Q-1 option (c), the intake-and-coverage pre-release | Maintainer decision |
1046:### 11.2 Alternatives for Q-1
1074:- **Q-1** Schedule: (a) one maintainer, about 2027-07-16; (b) two engineers, about 2027-04-16; (c) split release,
1091:  Protection in wave 2; the coverage-code rename of Q-2; the date of Q-1 [yes]
1256:| R1-1 schedule | §11.1 sequential plan, M4b, M0 resized, lab days scheduled; Q-1 options §11.2 |
~~~~

## Passage 2: VERBATIM, §0 Summary and §11 Build order

Source: main-agent Bash `sed -n 24,49p design.md; sed -n 1015,1104p design.md` at 2026-10-11T18:29:58Z (tool_use ending `ynpcSq9E`). Cut under the privacy gate: the trial-tenant phrase in the summary, the lab sentence of milestone M1 and part of Q-12.

~~~~
## 0. Summary

- **Evidence anchor.** Entra ID Free or a Business plan, collected after the 7-day sign-in retention and after
  remediation, with the Unified Audit Log (UAL) as the main source [CD]. Free keeps sign-ins seven days and upgrading
  recovers nothing [S17]; SMB plans start with auditing off [S10]; Graph sign-in download needs P1 or P2 [S3]; portal
  download works on every edition [S1]. Every required detection states its result on UAL-only evidence.
- **Playbooks (10):** P0 intake and coverage; the compromised-identity spine S running P1 to P5 as branches; P6
  persistence with actor mode; P7 exposure; P8 post-containment; P10 message-seeded triage [CD].
- **Detections:** 12 required (D01, D02-lite, D03, D04, D06, D07, D08, D10 audit half, D12, D14, D15, D19) and 11
  "should" (D05, D09, D10 sign-in half, D26-lite, D27, D41 to D46) [CD]. They produce leads, never verdicts, and say
  "not evaluable" with the reason, never zero. Rows of declared actors stay in every detection, weighted down and
  counted; nothing is filtered out silently.
- **Core:** coverage codes over a structured collection scope with per-user retention and an observability matrix;
  field states and roles; time model; per-source tables with collision-free names; every UAL copy stored and
  de-duplicated in a view; audit-log tail append with a checkpoint; DuckDB hardening per command and per evidence
  file; intake bookkeeping that scales to thousands of files; findings ledger with human-only approval and a `stale`
  state; the eight must-have items of [CD].
- **SendGrid:** its reports, shareable reports and restricted files are unchanged in v0.3.0 (§1.4 C5).
- **Test data:** a standard-library synthetic tenant generator (24 scenarios in two milestones), public excerpts and
  [removed: privacy gate; present in log] [TP].
- **Calendar:** about 176 engineer-days (6 before 2026-11-06, 170 after). One maintainer working them in sequence from
  2026-11-09 reaches the pre-release about 2027-07-16, with no contingency. **Q-1** offers two engineers (about
  2027-04-16) or a split release (an intake-and-coverage pre-release about 2027-01-29, the rest in v0.3.1).

---

## 11. Build order

### 11.1 Sizes and the sequential plan [R1-1]

Sizes are engineer-days, re-estimated after the reviews. Dates assume **one maintainer working the milestones in
sequence**, five days a week, United States federal holidays off, no vacation and no contingency (the window from
2026-11-09 to 2027-02-26 holds 80 weekdays, 74 working days [L9]). M0 runs before v0.2.0 ships, beside its release
work.

| Milestone | Dates | Days | Deliverables | Exit |
|---|---|---|---|---|
| M0 Preparation | 2026-10-12 to 11-06 | 6 | ADR and regenerated full text; schemas of knowledge files and `GROUND_TRUTH.json`; expected-findings files for the seven M4a scenarios; runbook draft; public excerpts with provenance and `NOTICE` lines [TP] | Answers to Q-1 to Q-19 |
| M1 Core seam, hardening, packaging, lab | 11-09 to 12-08 | 14 + 6 lab | Registry, pack v2, intake driver, per-file connections and mode table, Python CSV writer for restricted outputs, lazy core and M365 tables, collision test, audit tail and checkpoint, bookkeeping (§2.12) with the 2,000-file timing, `store_schema` per entry, repair extensions, package data and wheel test, CI 3.13, compatibility job. [removed: privacy gate; present in log] | v0.2.0 cases verify and report unchanged; bookkeeping target met |
| M2 Core semantics | 12-09 to 12-30 | 15 | Coverage with structured scopes, qualifiers, per-user retention, observability matrix, scope universe; field states; time model incl. DST and NULL counting; IP classes and `ip-intel`; actors and labels; joins; knowledge loader | Coverage correct on every defect bundle |
| M3a Activity parsers | 12-31 to 2027-01-29 | 20 | `textio` and `jsonread`; UAL, sign-in, audit, message-trace and MES-log shapes; recognition; stored copies and canonical view; caps; MES log attribution; `m365 inspect`; 1,000,000-row UAL timing | Every wave-1 activity shape parses or is `not_parsed` with a reason |
| **Checkpoint** | 01-29 | — | Re-plan from measured pace; with Q-1 option (c), the intake-and-coverage pre-release | Maintainer decision |
| M4a Generator, first scenarios | 02-01 to 02-17 | 12 | Schema mode; `smb-late`; S00, S01, S05, S09, S10, S21, S23 [TP]; review defect injectors | Committed bundles |
| M5 Captures to templates | 02-18 to 03-01 | 8 | Sanitized captures, templates, drift test, Appendix C capture items | Each shape cleared or provisional |
| M3b Snapshot pack | 03-02 to 03-17 | 12 | About 35 kinds in Graph, Exchange Online, Security & Compliance and MES forms; completeness; posture at incident time; event-sourced inventory | Every required kind parses or is `not_parsed` |
| M6 Ledger | 03-18 to 03-30 | 9 | §3, with `stale`, repair and the approval lock sequence | All seeded fabrications rejected |
| M4b Remaining scenarios | 03-31 to 04-16 | 13 | S02, S03, S04, S06, S07, S08, S11 to S20, S22 with expected-findings files | Every scenario renders under `smb-late` and one E5 profile |
| M7 Detections | 04-19 to 05-18 | 22 | Engine, `rules.json`, ATT&CK table, 12 required with fixtures | Pass under `smb-late` and one E5 profile |
| M8 Playbooks and report | 05-19 to 06-11 | 17 | P0, S with P1 to P5, P6, P7, P8, P10; `m365 report` | S21 gives "initial access undetermined"; its day-6 twin names the branch [TP] |
| M9 Privacy, D19, plugin, withdrawal | 06-14 to 07-02 | 14 | §8.1, §9, §10 including the `test_server.py` rewrite | No identity in shareable outputs |
| M10 Evaluation and release | 07-06 to 07-15 | 8 | §8.2, `docs/m365-triage.md`, `docs/reference/m365-evidence-sources.md`, roadmap, CHANGELOG | Release gate; pre-release about 2027-07-16 |

Required scope: 176 engineer-days (6 + 170); the "should" tier adds 20 to 25. With 15% contingency the pre-release
moves to about 2027-08-20. **Cut order** at the checkpoint [CD]: should items from the bottom of the ranked list, P7
Copilot and search, D10 sign-in half, Graph message-trace JSON, wave-2 shapes. Core items and required detections are
not cut; the date moves instead, because a silent false negative is the most serious class of bug (CLAUDE.md).

### 11.2 Alternatives for Q-1

- **(a) One maintainer, full scope:** the table above; pre-release about 2027-07-16.
- **(b) Two engineers from 2026-11-09:** engineer A takes M1, M2, M3a, M3b, M7, M8 and M10 (108 days, about
  2027-04-15); engineer B takes the lab, M4a, M6, M4b, M5 (after M3a) and M9 (62 days). Pre-release about 2027-04-16.
- **(c) Split release, one maintainer:** v0.3.0 is the intake-and-coverage release: M1, M2 and the UAL, Entra portal
  and MES-log parts of M3a, with `coverage`, `m365 inspect`, P0 and a coverage-only `m365 report` (about 55 days,
  pre-release about 2027-01-29). It gives analysts the deadlines and coverage statements, which do not depend on
  detections, and tests the core on real cases first. v0.3.1 carries the rest (about 115 days, about mid-July 2027).

### 11.3 Packaging and CI [R1-13]

- `pyproject.toml` gains `[tool.setuptools.package-data]` for `knowledge/**/*.json`, `m365/detections/rules.json`,
  `m365/playbooks/playbooks.json` and `m365/queries/*.sql`; a test builds the wheel and checks that every data file is
  in it (the test suite imports from `src`, so it would not notice otherwise).
- PyYAML joins the test requirements (`requirements.txt`, which CI installs, and the `dev` extra).
- The CI matrix and the classifiers add Python 3.13, and the newest Python release that DuckDB publishes wheels for.
- The compatibility job of §1.4.

### 11.4 New tests

`test_valkyrie_ir_core_compat`, `_audit_tail`, `_duckdb_hardening`, `_names` (object-name collisions), `_bookkeeping`
(2,000-file timing), `_packaging` (wheel contents), `_coverage_codes`, `_field_states`, `_timemodel`, `_ipclass` (every
Python), `_ledger`, `_m365_parsers`, `_m365_snapshots`, `_coverage`, `_detections`, `_playbooks`, `_report`,
`_privacy`, `_synth`, `_truth`, `_llmtext`, `test_plugin.py`, changed `test_server.py`.

### 11.5 Questions for the maintainer (proposed answer in brackets)

- **Q-1** Schedule: (a) one maintainer, about 2027-07-16; (b) two engineers, about 2027-04-16; (c) split release,
  intake and coverage about 2027-01-29 and the rest in v0.3.1 (§11.2)? [(c), because coverage and deadlines are the
  part an analyst needs first and they do not wait on detections]
- **Q-2** Coverage codes: `not_recording` with a cause (replacing `not_enabled_before_incident`), plus
  `not_collected`, `not_observable`, `gap_unexplained`, `retention_not_established`, and the qualifier
  `vendor_incomplete`? [yes]
- **Q-3** Seven added field states, including `absent_or_empty` and `ambiguous`? [yes]
- **Q-4** IDs: `D02` version 1 for D02-lite (impossible travel as version 2 at v0.4), D41 to D46 as in [TP], D40
  retired [as proposed]
- **Q-5** YAML compiled to committed JSON, PyYAML test and development only [yes] **Q-6** MMDB input [not in v0.3.0]
- **Q-7** Plugin without MCP server [yes; decide with the v0.5 headless agent] **Q-8** SSH-signed approvals [not now]
- **Q-9** Output classes of §9 for every command [as proposed]
- **Q-10** SendGrid outputs unchanged in v0.3.0: `ip_class` stays, no core coverage or D19 over SendGrid kinds;
  revisit at v0.4 with an allowlisted-diff compatibility test [yes]
- **Q-11** MES template operation names (GPL-2.0 source) in an Apache-2.0 knowledge file [names only, with `NOTICE`]
- **Q-12** [TP §11]: Invictus excerpt license, capture license, design partner, [removed: privacy gate; present in log] [as [TP]]
- **Q-13** Roadmap: line 114 Log Analytics to v0.4; "Ten are required … three more" to twelve and eleven; Identity
  Protection in wave 2; the coverage-code rename of Q-2; the date of Q-1 [yes]
- **Q-14** Python 3.10 reached end of life on 2026-10-01 [S42]; `requires-python` is 3.10+ [L1]; keep it through
  v0.3.0 and add 3.13 to CI [yes, revisit at v0.4]
- **Q-15** Re-pin ATT&CK before release if a newer version appears [yes, with CHANGELOG]
- **Q-16** 100.64.0.0/10 as its own class, declarable internal per case [yes]
- **Q-17** Absence claims never rest on `Search-UnifiedAuditLog` or MES exports made without `-HighCompleteness`;
  such files give "none found; the search path may omit records" [yes]
- **Q-18** The plugin reads only shareable outputs unless the analyst runs `case profile --allow-full-reports`, which
  sends personal data to the model provider [yes]
- **Q-19** Store every UAL copy (the store grows by the duplicate count: 9,611 rows for 5,373 unique `Id` in the
  Invictus file [L6]) [yes]

---
~~~~

## Everything else

[not recovered] §1 to §10, Appendices A to C and the Review responses were never printed.

## Agent previews (task ws1voxprn)

`design:draft`:

~~~~
{"design_md":"# VALKYRIE v0.3.0 design: Entra ID and Microsoft 365\n\n**Date:** 2026-10-11. **Status:** proposed; implementation starts after the maintainer answers §11.4. **Code base:**\n`/home/user/v020-int` at `7fa73f5` (2026-10-11, integrated v0.2.0). **Inputs:** the October scope\n(`cloud-identity-ir-scope.md`, 2026-10-04, [PS]); the revised coverage decision ([CD]), the test-data plan rev. 2…
~~~~

`design:review-fit`:

~~~~
Adversarial review of the v0.3.0 design, lens: fit with the existing code and feasibility. I checked the design against `/home/user/v020-int` at `7fa73f5` and the full design text (`v030-design-full.md`, SHA-256 189f7f35…d493d24c). The probes and benchmarks are in `<scratchpad>/v030/reviewfit/`: `probe1.py`, `probe2.py` and `prob…
~~~~

`design:review-correctness`:

~~~~
1. **The design treats exports whose collection filter was never recorded as complete for every user, which hides activity outside the filter.**
   - **Where:** §2.1 Rules 1 and 2 (full design, lines 278–292); the `not_collected` row ("MES `-UserIds`").
   - **Why it fails:**
     - Without a recorded window, a file covers "the span between its first and last record". Only a *recorded* filter narr…
~~~~

`design:revise` (revision 3, the file above):

~~~~
{"design_md":"# VALKYRIE v0.3.0 design: Entra ID and Microsoft 365\n\n**Date:** 2026-10-11, revision 3 (after the fit-and-feasibility review [R1] and the correctness review [R2]).\n**Status:** proposed; implementation starts after the maintainer answers §11.5. **Code base:** `/home/user/v020-int`\nat `7fa73f5` (2026-10-11, integrated v0.2.0). **Inputs:** the October scope (`cloud-identity-ir-scope…
~~~~
