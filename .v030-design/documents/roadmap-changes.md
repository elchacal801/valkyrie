# roadmap-changes.md (recovered)

Original size: 19,331 characters. State: not recovered.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

[not recovered] No part of this file was printed in the log. The workflow's final result, which held it as `roadmap_changes_md`, was never delivered into the conversation, and no main-agent command read the file. The repository's `docs/roadmap.md` has no v0.3.1 section today, so the edits were never applied.

## What the log says about it (not document text)

1. The `v030-m0` script's `DESIGN2` schema asks for it as (verbatim):

~~~~
roadmap_changes_md: { type: 'string', description: 'exact proposed edits to docs/roadmap.md: release table rows, the v0.3.0 section, a new v0.3.1 section, the detection and playbook counts, Log Analytics to v0.4, host milestones affected; written in the roadmap\'s present-tense style' }
~~~~

2. decisions.md line 28 (verbatim): `| Q-13 Roadmap edits | Accepted; the roadmap changes give the exact edits and the dependent documents; dates follow Q-20 and Q-24 |`

3. The first design's Q-13 (design.md, revision 3; verbatim): `**Q-13** Roadmap: line 114 Log Analytics to v0.4; "Ten are required … three more" to twelve and eleven; Identity Protection in wave 2; the coverage-code rename of Q-2; the date of Q-1 [yes]`

4. Main agent, 2026-10-11T23:01:57Z (verbatim): "The roadmap edits are drafted. I'll apply them once v0.2.0 has landed, so they don't get mixed into that review."
