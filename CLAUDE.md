# VALKYRIE — Claude Code Project Guide

## Project status

VALKYRIE is **pre-release and being re-scoped** from a general host-forensics agent (built for the SANS Find Evil! 2026
hackathon, never submitted) into an **offline, evidence-preserving cloud & identity-plane incident response** toolkit
for the SIFT ecosystem. Phase 0 (hygiene) is complete. SendGrid triage (`valkyrie-ir`, 0.2.0.dev1) is the first
working source; it was moved to the front on 2026-10-09 for an active case. Planned: the full SendGrid pack (v0.2.0
at week 5, 2026-11-06), then Entra ID and Microsoft 365 (v0.3.0 MVP, about January 2027), then Okta, Log Analytics/Sentinel exports and AWS CloudTrail (v0.4), then
Azure Activity and Graph activity logs (v0.5), then v1.0 (stable schemas, SIFT packaging); Google Workspace, GCP and
other SaaS follow in 1.x.

- `docs/scope/cloud-identity-ir-scope.md` is the scope and roadmap. It supersedes the audit's §7–9 where they differ.
- `docs/audit/2026-10-project-audit.md` holds the original strategy review and the defect list as of `23c8b61`, before
  Phase 0. For the current state, read `CHANGELOG.md` (*Unreleased* lists what has been fixed since the audit) and the
  regression tests (see `tests/` below), and check the code: treat an audit item as open unless they show it fixed.
  Audit file:line references point at `23c8b61`.
- The host-forensics MCP wrappers and the `/investigate` skill are **legacy**: security and correctness fixes only. Do
  not add host-forensics features.
- `docs/archive/hackathon-2026/` is historical. Never cite it as evidence that something works.

## Repository layout

| Path | Purpose |
|---|---|
| `src/valkyrie_ir/` | The new `valkyrie-ir` CLI: case layout and write guard (`case.py`), audit chain (`audit.py`), DuckDB store (`store.py`), SendGrid intake, analysis, targeting, report, restricted recipient export and enrichment (`sendgrid/`), dated reference tables (`knowledge/`). User guide: `docs/sendgrid-triage.md` |
| `mcp-server/server.py` | MCP server (stdio). Tool schemas plus dispatch to `mcp-server/tools/*.py` |
| `mcp-server/parsers/common.py` | `safe_subprocess` (shell=False, stdin isolated, hash-chained audit log plus raw-output persistence), response envelope |
| `mcp-server/audit_verify.py` | Checks the hash chain of a case's `logs/tool-execution.jsonl` (`--head`, `--expect-head`) |
| `mcp-server/denylist.py` | Binary denylist (backstop only) and `check_write_path` (evidence write guard) |
| `mcp-server/tools/cloud.py` | Entra ID / Azure / M365 log analyzer, the seed of the new direction |
| `.claude/hooks/` | `pre_tool_use.py` (evidence write guard, defense in depth); `post_tool_use.py` (hash-chained tool-call log) |
| `.claude/skills/investigate` | Symlink to `skills/ir-analysis/`, the legacy investigation skill |
| `.claude/skills/sendgrid-enrich` | Symlink to `skills/sendgrid-enrich/`: fills a `valkyrie-ir` enrichment export (no `allowed-tools`) |
| `eval/` | Accuracy harness skeleton |
| `tests/` | pytest suite. Regression tests for the audit and review findings live mainly in `test_regressions.py`, `test_installer.py`, the hook tests (`test_hook_pre_tool_use.py`, `test_hook_post_tool_use.py`), `test_registry.py` and `test_timeline.py` |

## Development rules

- **Run the tests** before committing: `python -m pytest tests/ -v` (from the repo root, with `requirements.txt` installed).
- **Never report a tool failure as an empty result.** A missing binary, a non-zero exit, unparseable output or a
  truncated view must surface as an error or an explicit flag. Silent false negatives are the worst class of bug in DFIR.
- **Filter before you truncate.** Apply any search or filter to the full output, then cap what is returned.
- **No claims without verification.** Docs, prompts and READMEs must describe what the code actually does. Keep
  marketing language, rubric references and unverifiable statistics out of prompts and docs.
- **Fixtures must be real or schema-accurate.** Test fixtures should come from real tool output, or follow the
  tool's documented output schema, and say which. Never hand-write sample outputs and present them as captures.
- **Evidence is read-only.** Code must never write under an evidence path. Use `denylist.check_write_path` on every
  output location, including final file paths, not just directories.
- **Skill `allowed-tools` grants approvals.** Every listed tool runs without a prompt for the whole turn that invokes
  the skill. Never add `Bash`, `Write` or other unscoped tools there (see SECURITY.md).

## Using the legacy agent

Launch Claude Code from the install directory after exporting `VALKYRIE_CASE_DIR` and `VALKYRIE_EVIDENCE_PATH` (see
README). The `mcp__valkyrie__*` tools return structured JSON with an `execution_id`; cite these in findings. The case
layout is `/cases/<CASE-ID>/{evidence/ (read-only), analysis/, report/, logs/}`. Write derived artifacts to `analysis/`.
