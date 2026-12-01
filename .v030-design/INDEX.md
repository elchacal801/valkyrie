# v0.3.0 planning: what survives in the session log

This folder holds what could be recovered of the v0.3.0 planning work in one Claude Code session.
v0.3.0 is the Entra ID and Microsoft 365 release, planned as v0.3.0 (intake and coverage) and v0.3.1 (detections and
playbooks). The source is the session's event log: 381 pages, 2026-10-10T19:19Z to 2026-10-12T07:43Z. Of each workflow
agent's work, the log keeps only a preview of about 400 characters. Nothing here was re-verified.

## Privacy rule applied

- **Kept:** generic facts about Microsoft licensing, retention and trials, as bare claims, plus vendor and product
  names and public documentation URLs.
- **Withheld:** everything about the user's own lab and test tenants. This covers trial subscriptions, tenant and
  domain names, lab users, dates and costs, the attached file, the lab setup plan, the capture runbook, and all staged
  fixture content. Withheld passages are marked `[removed: privacy gate; present in log]`: the text is in the log but
  not reproduced here.
- **Replaced:** names of real people are replaced with `[removed]`.
- **Not recovered:** `[not recovered]` means the log does not hold the text.

## Time range

- **Start:** the v0.3.0 work starts at **2026-10-11T11:56:02Z**, with the user's "what's next?". The assistant's
  reply at 11:56:29Z is the first message about v0.3.0. The user's instruction to start came at 12:31:53Z, and the
  first v0.3.0 workflow launched at 12:36:32Z.
- **End:** the last v0.3.0 planning event is at **2026-10-12T00:51:00Z**, a status message. The last read of design v3
  was at 00:50:04Z, and the `v020-finish` workflow that carries the design-v3 reader check launched at 00:50:46Z.
  Exchanges about the lab continue to 2026-10-12T03:54Z and are withheld.
- **Nothing before the log:** the work lies inside the downloaded range, so no further paging was needed. Before
  11:56Z, v0.3.0 appears only twice:
  - one line in the assistant's roadmap overview of 2026-10-10T20:12:04Z ("v0.3.0, about January 2027: Entra ID and
    Microsoft 365 …");
  - the user's roadmap request, quoted in the context summary of 2026-10-11T09:52Z.

  No v0.3.0 planning happens before 11:56Z.
- **Predecessor research:** the October 2026 scope and research digests (`docs/scope/cloud-identity-ir-scope.md`,
  `docs/research/2026-10/*.digest.md`) predate the range. The scope document is in git at `cee26dc^`; the research
  digests are not in this repository's history. The first workflow was built on them.

## Files

| File | What it is |
|---|---|
| `INDEX.md` | This file |
| `workflows.md` | The two v0.3.0 Workflow runs, `v030-research-design` (12:36:32Z) and `v030-m0` (18:56:08Z). For each: the script verbatim with privacy cuts, the launch result, the lifecycle events, each agent's result preview and what was delivered. Also the v0.3.0 item of the v0.2.0 `v020-finish` workflow |
| `decisions.md` | The user's decisions and instructions about v0.3.0, quoted exactly, with the recommendations and questions they answered |
| `claims-to-reverify.md` | 67 rows (66 claims) that the research and design rely on, each with its source location and whether the log shows a URL |
| `documents/coverage-answer.md` | Best surviving text of `coverage-answer.md` |
| `documents/critic.md` | Best surviving text of `critic.md` |
| `documents/test-data-plan.md` | Best surviving text of `test-data-plan.md` (revision 2) |
| `documents/design-v3.md` | Best surviving text of `design-v3.md` |
| `documents/decisions.md` | Best surviving text of the lost `decisions.md` (the design-v3 decisions file) |
| `documents/roadmap-changes.md` | What the log says about `roadmap-changes.md` |
| `documents/coverage-matrix.md` | What the log says about `coverage-matrix.md`, with the verbatim recommendation list |
| `documents/fixtures-staging.md` | Count and sources of the staged excerpts (no content) |
| `documents/design-v1-predecessor.md` | Surviving parts of `design.md`, the first design (revision 3), which design v3 supersedes. It is not on the lost list, but it is the only design whose summary and build order survive |

## State of each lost document

| Document | Original size | State | Evidence |
|---|---|---|---|
| `coverage-answer.md` | 4,316 bytes | **Verbatim, complete** (four bullets withheld under the privacy gate) | `cat` at 2026-10-11T18:29:51Z. The printed text is exactly 4,316 bytes, the size listed at 18:29:46Z |
| `critic.md` | 16,183 bytes | **Partial.** Lines 1 to 120 are verbatim (11,609 bytes, about 72%): the verdict and §1 to §7. Missing: the Sources list after C1 (C2 to C18) | `cat critic.md \| head -120` at 18:29:51Z. The `critic` agent's preview matches its start |
| `test-data-plan.md` | 122,654 bytes | **Partial.** Verbatim: the heading outline (§1 to §12) and lines 1 to 60 (the change list, §1 Answers and the §2.1 playbook table), about 7%. Missing: the body of §2.2 to §12 and the 25 scenarios. The §6 headings are withheld | `grep -n '^#'; sed -n 1,60p` at 18:30:04Z, plus four agent previews |
| `design-v3.md` | 81,933 characters | **Fragments, under 4%.** Verbatim: the opening of about 400 characters (agent preview), lines 108 to 122 (§1.4 C9, the reader check, and its tests) and the grep lines 35, 112 to 118, 804, 805, 834 and 870. The rest is not recovered | Preview of agent `revise:design-v2`; `grep` at 2026-10-12T00:50:01Z; `sed -n 108,122p` at 00:50:04Z; a restatement of C9 in the `v020-finish` script |
| `roadmap-changes.md` | 19,331 characters | **Gone.** No line was ever printed | Only its size (23:01:31Z), the schema description of what it should hold, and decision Q-13. The repository's `docs/roadmap.md` has no v0.3.1 section, so it was never applied |
| `decisions.md` | 11,527 characters | **Fragments.** 23 grep-matched lines verbatim; 3 withheld under the privacy gate | `grep` at 2026-10-11T23:01:35Z, plus the main agent's note at 23:01:48Z |
| `coverage-matrix.md` | 10,783 bytes | **Gone.** The matrix was never printed | The 60-line recommendation summary from the same agent result survives verbatim (18:29:46Z) and is included as related text |
| `v030/fixtures-staging/` (81 excerpts) | 957,323 bytes of data | **Gone, and withheld by rule.** Only the count and six source names are given | Staging report printed at 23:01:31Z |

Neither workflow's return value was delivered into the conversation. The main agent read both from `tasks/<id>.output`
with Bash, and only what those commands printed survives. No original file was found on disk: the scratchpad's
`v030/` and `_keep/` folders and the workflow journals are gone.

## Workflows

There are two v0.3.0 Workflow runs, both completed, with none of their agents failing:

1. **`v030-research-design`** (task ws1voxprn, 24 agents, 12:36:32Z to 18:29:33Z). It ran in four stages:
   - research: six coverage angles and four test-data topics (public datasets, Entra schemas, Microsoft 365 schemas,
     generator and lab);
   - synthesis of the coverage decision and the test-data plan;
   - four citation checks and a practitioner review, followed by revision;
   - the design draft, two design reviews and a revision, then the completeness critic.
2. **`v030-m0`** (task w7v8s2m93, 11 agents, 18:56:09Z to 23:01:21Z). It produced:
   - design v2 for the split release, with two reviews, revised into design v3, `roadmap-changes.md` and `decisions.md`;
   - a capture runbook (withheld);
   - the public fixture excerpts, with an independent check and a fix round.

Two lab-plan workflows (21:12:40Z and 00:35:59Z) are left out under the privacy gate.

## User decisions found

1. **Start v0.3.0 (12:31:53Z).** "Yes start, I don’t have test data now but can we build it? Also make sure we have
   coverage if not we can expand from 10 playbooks, so do research on this."
2. **Release shape (18:30:48Z).** "Split release (Recommended)".
3. **Scope additions from the critic (18:30:48Z).** "I’ll let you choose, use your best judgment". The assistant then
   chose:
   - **v0.3.0:** the Defender for Office 365, alert, quarantine and hygiene record types; Hawk and DFIR-O365RC
     recognition; `timeline` and `pivot` with a JSONL export.
   - **v0.3.1:** Exchange RBAC for Applications, the CASMailbox and SMTP AUTH snapshots, and the IOC sweep.
4. **Invictus dataset (18:30:48Z).** "Yes, with attribution (Recommended)".
5. **Schedule (20:58:28Z).** The user asked how far ahead of schedule the work was. This was a question, not a decision.

One more answer from the same question set, and five further user messages, concern the lab and are withheld. See
`decisions.md`.

## Privacy scan (case-insensitive grep over every file here)

Scanned for:
- `@`, phone-number patterns, IPv4 addresses and domain names;
- the owner's own domain, tenant, mailbox and account names, and the names of the services used for the lab;
- hackathon, "real case", "active case", "field report";
- "tenant A", artifact links, and the names in user messages.

No personal data remains. These hits were reviewed and left in place:
- **`path@commit`** (`documents/test-data-plan.md` line 70): a placeholder in verbatim text, not an address.
- **"real cases" (four hits):** generic wording in verbatim text, not about any incident.
  - `workflows.md` lines 125 and 323
  - `documents/coverage-answer.md` line 12
  - `documents/design-v1-predecessor.md` line 132
- **`100.64.0.0`** (`documents/design-v1-predecessor.md` line 173): the shared address space 100.64.0.0/10 named in design question Q-16, not a host.
- **Domains:** only public documentation hosts (learn.microsoft.com, www.microsoft.com, github.com).
