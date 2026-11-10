# test-data-plan.md (recovered)

Original size: 122,654 bytes (revision 2; printed at 2026-10-11T18:29:46Z). State: partial: the heading outline and lines 1 to 60 survive verbatim (about 9 KB, roughly 7%); sections 2.2 to 12 are not recovered beyond their headings.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

## Passage 1 of 2: VERBATIM, heading outline and lines 1 to 60

Source: main-agent Bash `grep -n '^#' test-data-plan.md | head -50; sed -n 1,60p test-data-plan.md` at 2026-10-11T18:30:04Z (tool_use ending `1xpv5ZTy`). Cut under the privacy gate: the trial-tenant lines of the change list and of answers 1, 5 and 6, and the subsection headings of section 6 (the real-capture route).

~~~~
1:# VALKYRIE v0.3.0 test-data plan: Entra ID and Microsoft 365 (revision 2)
19:## 1. Answers
44:## 2. What the test data must cover
46:### 2.1 Playbooks
63:### 2.2 Detections
97:### 2.3 Core and source items that need test data
121:## 3. Evidence profiles: the anchor bundle and its variants
135:## 4. Public datasets
137:### 4.1 Commit as fixtures (small excerpts, with provenance and capture date)
160:### 4.2 Logic oracles only (never parser fixtures)
167:### 4.3 Shape references only (read, do not commit)
177:### 4.4 Not usable
184:### 4.5 What no public file has
189:## 5. Synthetic tenant generator
191:### 5.1 Location, constraints, command line
206:### 5.2 Architecture
221:### 5.3 World model
236:### 5.4 Identifiers and joins, with their basis
257:### 5.5 Logging behaviors the generator must reproduce (practitioner review T2)
274:### 5.6 Session and token rules
289:### 5.7 Baseline
306:### 5.8 Renderers by wave
324:### 5.9 Defect injectors and the result each must produce
358:### 5.10 Ground truth and labeling
380:### 5.11 Validation
387:### 5.12 What only a real capture settles
402:### 5.13 Scenario library
433:## 6. Real-capture route
[headings 6.1 to 6.8 of section 6 [removed: privacy gate; present in log]]
564:## 7. Fixture obligations per detection
586:## 8. Evaluation and the release gate
598:## 9. Build order
628:## 10. Corrections in this revision
654:## 11. Unverified items and maintainer decisions
679:## 12. Sources
# VALKYRIE v0.3.0 test-data plan: Entra ID and Microsoft 365 (revision 2)

Prepared 2026-10-11. Inputs:
- the first test-data plan of 2026-10-11 and its citation check;
- the practitioner review of 2026-10-11;
- the revised coverage recommendations;
- the October 2026 research in `scratchpad/v030/prior/`.

Every factual claim has an entry in section 12 (URL and verbatim quote). "Local analysis" means a count run in this session on files already downloaded under `scratchpad/v030/dl/`, with the scripts in `scratchpad/v030/tdg2scripts/`. "Unverified" marks what could not be confirmed from a primary source.

What changed from the first plan:
- The default test bundle is the common case: an Entra ID Free tenant, exported late, after remediation, with no service-principal sign-ins and no IP intelligence. The full E5 bundle is a variant.
- Wave 1 is the Unified Audit Log (UAL) and portal shapes. Raw Graph pages, `PT1H.json` and the MES sign-in output move to wave 2. Log Analytics moves to v0.4.
- The scenario list follows the revised coverage: a compromised-identity spine runs P1–P5 as branches, P9 folds into P6, P10 is "must", D02-lite is new, D40 folds into D04, and D41 moves to "should".
- The generator reproduces the documented logging behaviors that cause false positives, and labels every cross-shape join by its basis.
- [removed: privacy gate; present in log]
- Section 10 lists the citation corrections.

## 1. Answers

1. **Yes, the test data can be built now, without a tenant.** There are three layers.
   - **Real public captures**, committed as small excerpts with their provenance and capture dates (section 4). They come from Splunk attack_data (Apache-2.0), OTRF GoldenSAMLADFSMailAccess (MIT), the Azure-Sentinel training lab (MIT), Splunk BOTS v3 (CC0), the CISA ScubaGear sample (CC0), and an Invictus IR o365_dataset excerpt (CC BY 4.0; maintainer decision).
   - **A standard-library synthetic tenant generator** (`examples/m365/`). It models one tenant, plays baseline activity, attacks and benign lookalikes, renders the export shapes, injects coverage defects and writes machine-readable ground truth. Where a licensed real record exists, a renderer mutates that record as a template; otherwise it renders from the documented schema and says so per file.
   - **Derived variants** of the public captures, each labeled "derived from <dataset path@commit> by <transform>".

   [removed: privacy gate; present in log]
2. **What synthetic data can and cannot prove.** It tests parsing logic, joins, coverage codes, field states, the time model, claim guards and detection logic, as pass/fail truth tests. It cannot show that real exports look the way the documentation says, and it cannot measure false positives. Three rules follow:
   - No parser for a current shape ships until its renderer has been compared with a real sample of that shape from after July 2025. A legacy shape (a retired API or an old export) ships only as "legacy" with the date of its fixture.
   - Results on synthetic data are never published as precision or recall.
   - The false-positive gate is a measured lead rate per 1,000 user-days on real data (section 8), not a count of lookalikes passed.
3. **Coverage.**
   - **Playbooks.** The roadmap lists nine (P0–P8). The revised recommendations give **10**: P0 intake; P1–P5 run as branches of one compromised-identity scoping spine; P6 (which absorbs the proposed P9 as an actor-centric mode); P7; P8; and P10, message-seeded phishing and payment-fraud triage, as "must". Three more are reserved for v0.4 or later.
   - **Detections.** The roadmap says "Ten are required for the release and three more are planned". The revised recommendations make **12 "must"** (D01, D02-lite, D03, D04 with the password-used-without-MFA stage, D06, D07, D08, the audit half of D10, D12, D14, D15, D19) and **10 "should"** (D41 for own-tenant apps, D05, D09, D26-lite, D27, D42–D46), plus the sign-in half of D10 as "should".
   - **Fixtures.** Each "must" detection gets a synthetic positive, a benign lookalike, a not-evaluable variant, a defined result on a UAL-only export, a real-shape positive where one can be obtained, and a measured lead rate (sections 7 and 8).
4. **The common case anchors the tests.** The default bundle (`smb-late`, section 3) has:
   - Entra ID Free;
   - a Purview CSV filtered to two users, plus one tenant-wide `Search-UnifiedAuditLog` export;
   - a portal sign-in CSV of at most 7 days, ending after remediation;
   - snapshots taken after remediation;
   - no service-principal sign-ins and no IP-intelligence file.
5. [removed: privacy gate; present in log]
6. **Order.** Schema lists, ground-truth schema and runbook now; [removed: privacy gate; present in log]; the generator in parallel; sanitizing and shape checks by 2026-12-22; then the remaining scenarios and the release gate (section 9).

## 2. What the test data must cover

### 2.1 Playbooks

| ID | Playbook | Tier | Scenarios |
|---|---|---|---|
| P0 | Intake and coverage: edition, audit status, collection timing, collector profiles, actor kinds, declared and inferred remediators | must (extended) | S00, S01, S02, S04, S14, S20, S21, S23 |
| Spine | Compromised-identity scoping: takes an identity and a time hint, or an IOC; runs the "who else" sweep and every initial-access classifier; "initial access undetermined (sign-ins expired)" is a first-class result | must (new) | S21, S22, and the branch scenarios below |
| P1 | AiTM to BEC branch: interrupts as context only, UAL-only path, idle sessions | must (branch) | S05, S06 |
| P2 | Help-desk, vishing and SSPR branch, with Teams first contact | must (branch) | S07 |
| P3 | OAuth token-flow branch: device code, authorization code, device registration, PRT | must (branch) | S08, S03 |
| P4 | Consent, app and workload-identity branch | must (branch) | S09 |
| P5 | Spray and MFA-abuse branch: password used without MFA, low-and-slow, fatigue | must (branch) | S10, S18 |
| P6 | Persistence sweep with event-sourced inventory and an actor-centric mode (absorbs P9) | must (extended) | S11, S16, S23 |
| P7 | Data-exposure scoping: license-aware MailItemsAccessed, owner keying, eDiscovery, search, Copilot | must (extended) | S12, S02 |
| P8 | Post-containment: correct token grace, failures after revocation, deactivated and restored apps | must (extended) | S13, S23 |
| P10 | Message-seeded phishing and payment-fraud triage | must (new) | S17 |
~~~~

## Passage 2 of 2: lines 61 to the end

[not recovered] The body of §2.2 (detections) onward was never printed. The plan's 25 scenarios (`scenarios.json`, 44,706 bytes) were never printed either.

One later main-agent read, at 2026-10-11T21:04:13Z, grepped this file for domain lines for the lab setup. It is left out under the privacy gate.

## Agent previews (task ws1voxprn)

First version, agent `synthesize:test-data`:

~~~~
{"plan_md":"# VALKYRIE v0.3.0 test-data plan: Entra ID and Microsoft 365\n\nPrepared 2026-10-11. Sources:\n- the research of 2026-10-11 on public datasets, Entra and Microsoft 365 export schemas, and the generator and lab;\n- the coverage recommendations;\n- the October 2026 research in `scratchpad/v030/prior/`.\n\nEvery factual claim is backed by an entry in the citations list. \"Unverified\" mar…
~~~~

Revision 2, agent `revise:test-data` (matches the start of passage 1):

~~~~
{"plan_md":"# VALKYRIE v0.3.0 test-data plan: Entra ID and Microsoft 365 (revision 2)\n\nPrepared 2026-10-11. Inputs:\n- the first test-data plan of 2026-10-11 and its citation check;\n- the practitioner review of 2026-10-11;\n- the revised coverage recommendations;\n- the October 2026 research in `scratchpad/v030/prior/`.\n\nEvery factual claim has an entry in section 12 (URL and verbatim quote).…
~~~~

Research input, agent `research:generator-and-lab`:

~~~~
{"report_md":"# Test data for VALKYRIE v0.3.0 (Entra ID and Microsoft 365): build it now, capture it later\n\nResearch date: 2026-10-11. Web and Microsoft Learn pages were read on that date. Repository facts come from shallow clones made that day; the commit date is given for each. Anything marked **unverified** could not be confirmed from a primary source in this session.\n\n## 1. Short answer\n\…
~~~~

Research input, agent `research:public-datasets`:

~~~~
{"report_md":"I found public Entra ID and Microsoft 365 log data that VALKYRIE can commit as fixtures for six v0.3.0 needs: password spray, consent, role changes, method changes, mailbox rules and file access. For the hardest chains no public data exists: device-code to PRT, a service-principal credential added and then used, AiTM replay with `sessionId`, spray results that show the password was k…
~~~~
