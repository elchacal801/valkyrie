<p align="center">
  <img src="docs/images/valkyrie-banner-v2.jpeg" alt="VALKYRIE" width="100%"/>
</p>

<h1 align="center">VALKYRIE</h1>

<p align="center">
  <strong>Offline, evidence-preserving cloud &amp; identity-plane incident response for the SIFT ecosystem.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-pre--release-orange?style=flat-square" alt="Status: pre-release"/>
  <a href="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml"><img src="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/license-MIT-yellow?style=flat-square" alt="MIT License"/>
</p>

> [!WARNING]
> **Pre-release, being re-scoped.** VALKYRIE began as an autonomous host-forensics agent built for the
> SANS Find Evil! 2026 hackathon. It was not submitted. An October 2026 audit
> ([`docs/audit/2026-10-project-audit.md`](docs/audit/2026-10-project-audit.md)) found that the hackathon
> code did not work as documented. The project is now being rebuilt around **cloud and identity-plane
> incident response**. The host-forensics agent in this repository is **legacy**: it receives security
> fixes only. Do not rely on it for casework.

## SendGrid triage (first working source)

`valkyrie-ir` (pre-release, 0.2.0.dev1) analyses SendGrid Email Activity CSV exports and Stats API JSON offline. It
hashes every export before reading it, keeps each row's provenance and reports coverage first: for example, an
export at the 1,000,000-event cap and which end of the requested window it lost. It then summarises the timeline,
the originating IPs, the content and the outcomes, and who was targeted: recipient domain types, organisations,
countries, mail hosting, campaigns, subject languages and trends. Its shareable outputs never list the recipient
column (recipients appear as counts and domains; see `docs/sendgrid-triage.md`, Privacy); a separate, opt-in command
writes the full recipient list to an owner-only folder. Optional enrichment (company descriptions, sectors, subject
translations, intent) comes from Claude Code, a model API (Claude, OpenAI, Gemini) or a local model, and is labelled
model-generated and unverified. Every case has a hash-chained audit log and a `verify` command.

```bash
pip install -e .
valkyrie-ir case init ~/cases/SG-001 && cp export.csv ~/cases/SG-001/evidence/ && chmod -R a-w ~/cases/SG-001/evidence
valkyrie-ir intake ~/cases/SG-001 ~/cases/SG-001/evidence/export.csv --source sendgrid-activity-csv \
  --requested-start 2026-10-07T00:00:00Z --requested-end 2026-10-08T00:00:00Z --filter "exact export filter"
valkyrie-ir sendgrid report ~/cases/SG-001 && valkyrie-ir verify ~/cases/SG-001
```

The full workflow, including pulling SendGrid's daily statistics for reconciliation, is in
[`docs/sendgrid-triage.md`](docs/sendgrid-triage.md).

## Why the change of direction

The general-purpose autonomous SIFT agent is now a well-served category:

- **Mulder** and **TRUDI**, the top two Find Evil! entries, are installed by default in SIFT's 2026.08
  pre-release (`teamdfir/sift-saltstack` v2026.08.18-rc4). The latest stable SIFT release, v2026.04.21,
  does not include them.
- **Valhuntir** is taught in FOR508.

Cloud and identity incidents are not served the same way. None of those tools analyzes Entra ID,
Microsoft 365, Azure, AWS or SaaS identity logs, and those logs are where business email compromise,
token theft, OAuth consent abuse and MFA attacks leave their evidence.

VALKYRIE's goal is to be the open, offline, evidence-preserving answer to *"the incident is in the
tenant, not on the disk."* It is designed to compose with the host-forensics agents, Timesketch and
OpenRelik, not to compete with them.

Entra ID and Microsoft 365 come first, then Okta, Log Analytics/Sentinel exports and AWS CloudTrail, then
Azure Activity and Microsoft Graph activity logs. The scope, design and roadmap are in
[`docs/scope/cloud-identity-ir-scope.md`](docs/scope/cloud-identity-ir-scope.md), which supersedes the
audit's sections 7–9 where they differ. SendGrid support was moved to the front on 2026-10-09 for an active
case (see above); the rest is planned.

## What is in the repository today

| Path | What it is | Status |
|---|---|---|
| `src/valkyrie_ir/` | The `valkyrie-ir` command-line toolkit: case layout, evidence write guard, hash-chained audit log, DuckDB store with row provenance, and the SendGrid triage pipeline (intake, coverage, analysis, report, verify) | Pre-release; first source of the new direction |
| `mcp-server/` | Python MCP server exposing 12 typed tools: 11 host-forensics wrappers (Sleuth Kit, Volatility 3 via its JSON renderer, plaso, MFTECmd, RECmd, YARA, strings/FLOSS) and `analyze_cloud_logs` (heuristics over Entra ID sign-in/audit, Azure Activity and M365 Unified Audit Log exports) | Host wrappers: legacy, security fixes only. Cloud analyzer: seed of the new direction. |
| `skills/ir-analysis/` | The legacy `/investigate` Claude Code skill (prompt protocols for a 6-phase investigation), discoverable via `.claude/skills/investigate` | Legacy; known contract mismatches (audit §3) |
| `.claude/hooks/` | `pre_tool_use.py`: best-effort evidence write guard. `post_tool_use.py`: hash-chained log of the Claude Code tool calls that ran, successful or failed. | Defense in depth, not a security boundary |
| `eval/` | Accuracy-harness skeleton (precision/recall over asserted claims) | Known weaknesses (audit §4); to be rebuilt |
| `tests/` | Unit and regression tests | No integration tests against real tools or images yet |
| `docs/audit/` | The October 2026 audit and strategy review: a snapshot of the repository at `23c8b61`, before Phase 0 | Baseline. [CHANGELOG.md](CHANGELOG.md) lists what has been fixed since |
| `docs/scope/`, `docs/research/` | The cloud & identity-plane scope and roadmap, and the dated research notes behind it | Proposed; supersedes audit §7–§9 where they differ |
| `docs/archive/hackathon-2026/` | Hackathon-era documents and sample outputs | Historical; see its README |

## Evidence protection: what actually holds

In order of strength:

1. **Read-only evidence at the OS level.** Use a read-only mount (`mount -o ro,loop,noexec`, `ewfmount`), or
   files owned by another user. Nothing else on this list survives a determined or confused agent that has a shell.
2. **Claude Code permission rules.** The installer writes deny rules such as `Edit(//cases/**/evidence/**)` and
   `Edit(//mnt/evidence/**)`. Edit deny rules cover Claude Code's built-in file-editing tools (Write, Edit,
   NotebookEdit) and the shell file commands and redirections Claude Code recognizes. They do not cover MCP
   tools, or programs started from Bash that open files themselves (a Python one-liner, for example). If your
   evidence is anywhere else, add a deny rule for that directory yourself, such as `"Edit(//srv/evidence/**)"`
   under `permissions.deny` in `~/.claude/settings.json` (the installer rewrites `.claude/settings.local.json`
   on every run).
3. **The MCP server** refuses writes into the directory registered via `VALKYRIE_EVIDENCE_PATH` when Claude Code
   starts, using symlink-safe containment checks. This is what stops VALKYRIE's own file-writing tools; Claude
   Code's Edit rules do not apply to them.
4. **The PreToolUse hook** catches common destructive shell patterns. It is a safety net, not a boundary.
5. **Integrity verification.** Hash evidence before and after the investigation.

See [SECURITY.md](SECURITY.md) for the threat model and how to report vulnerabilities.

## Trying the legacy host-forensics agent

Requirements: a SIFT Workstation (Ubuntu 22.04/24.04), Python 3.10+, Claude Code, and Volatility 3 on `PATH` as `vol`.

```bash
git clone https://github.com/elchacal801/valkyrie.git && cd valkyrie
./install.sh                     # installs to /opt/valkyrie; writes project-scoped .mcp.json + settings

# In the shell you launch Claude Code from:
export VALKYRIE_CASE_DIR=/cases/CASE-001
export VALKYRIE_EVIDENCE_PATH=/cases/CASE-001/evidence
cd /opt/valkyrie && claude
/investigate --case-id CASE-001 --evidence-path /cases/CASE-001/evidence/
```

The skill takes the case directory from `VALKYRIE_CASE_DIR` and refuses a `--case-id` that disagrees with it.
It pre-approves only VALKYRIE's MCP tools, Claude Code's read-only file tools (Read, Glob, Grep) and subagent
dispatch. Shell commands and file writes go through Claude Code's normal permission prompts; the installer
pre-approves a short list of file-inspection commands (such as `sha256sum`, `ls`, `grep` and `jq`) and `mkdir`.

**Upgrading.** Update your checkout (`git pull`) and re-run `./install.sh` from it. The install directory is a
git clone, which the installer updates with `git pull --ff-only` from its origin (the checkout it was cloned
from, or GitHub). An install that is not a git checkout (older installers copied files) makes the installer stop
and leave it untouched. An older install that is a git checkout (a clone from GitHub, or a copy that kept `.git`)
is updated from its own origin; to install from your local checkout instead, move it aside too. To move an
install aside: `sudo mv /opt/valkyrie /opt/valkyrie.old`, re-run the installer, then move any case data from the
old `cases/` directory. A `logs/tool-execution.jsonl` written before the MCP log was
hash-chained fails verification at its first line, so start a new case directory after upgrading.

With `VALKYRIE_CASE_DIR` set when Claude Code starts:

- every MCP tool execution is logged to `logs/tool-execution.jsonl` with an `execution_id`, its exit code and
  the SHA-256 of its output. A run that times out, or whose binary is missing or not executable, is logged
  with `exit_code: null` and an `error`. A call refused before anything runs (a denylisted binary or
  argument, or invalid input such as a missing file) leaves no entry;
- the output that was hashed is kept under `logs/raw/<execution_id>.out`, so the hash can be re-checked.
  That is a tool's raw stdout (at most 50 MB: longer output is cut there and its log entry is marked
  `truncated`), or, for `analyze_cloud_logs`, its complete result before citations are added and the
  response is capped;
- `extract_file`, `generate_timeline` and `extract_mft` write their real output to a file, and the log
  records that file's path and SHA-256. `extract_file` streams the extracted file to its output path, never
  overwrites an existing file, and keeps no copy under `logs/raw/`. The CSVs that `generate_timeline` and
  `extract_mft` read their rows from get their own log entry, whose `execution_id` the tool response cites,
  plus a copy under `logs/raw/` if they are 50 MB or smaller. The plaso store's hash is logged, but the
  store is never copied. A later run replaces the CSV in the output directory, so check a cited CSV against
  that copy or the logged hash, not the current file;
- `get_registry_key` and `check_persistence` read RECmd's JSON output, which is kept as
  `logs/raw/<execution_id>.recmd.json`. Their log entries hash RECmd's console output, not that JSON;
  `get_registry_key` reports the JSON's SHA-256 (`recmd_json_sha256`) in its response only.
  `dump_process_memory` likewise reports each dumped file's SHA-256 in its response only, not in the log;
- Claude Code tool calls that ran, successful or failed (the `PostToolUse` and `PostToolUseFailure` hook
  events), are logged to `logs/claude-tool-calls.jsonl` as a hash chain, as are calls denied in auto mode
  (`PermissionDenied`). Any other call rejected before it runs (by a deny rule, the PreToolUse hook or a
  manual denial) leaves no entry. Without `VALKYRIE_CASE_DIR`, the hook logs to the case directory
  containing Claude Code's working directory, or else to `~/.valkyrie/audit`.

Both logs are hash chains. From the install directory, `python3 mcp-server/audit_verify.py <file>` checks
`tool-execution.jsonl` and `python3 .claude/hooks/post_tool_use.py --verify <file>` checks
`claude-tool-calls.jsonl`. Each detects an entry that was edited, deleted or inserted mid-file. Neither can
detect entries cut from the end, or hashes recomputed after a change (the chains have no key). To catch
those, record the head printed by `audit_verify.py --head <file>` or `post_tool_use.py --head <file>`
somewhere the agent cannot write. Later, `audit_verify.py <file> --expect-head COUNT HASH` or
`post_tool_use.py --verify <file> --expect-head COUNT HASH` fails unless the first COUNT entries are still
intact. The files under `logs/raw/` are not in a chain: check a `.out` file by hashing it and comparing
the result with its log entry's `output_sha256`.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests/ -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md). The most valuable contributions right now are test data with known
ground truth and real exported log samples (sanitized) from Entra ID and Microsoft 365, the first planned sources.

## Roadmap (summary)

Phase 0 (hygiene: security fixes, honest documentation, project governance) is complete. Everything below is
planned, and the dates are targets from the [scope document](docs/scope/cloud-identity-ir-scope.md) (§12), which
has the details, exit criteria and risks.

| Release | Planned | Focus |
|---|---|---|
| v0.2.0.dev1 | 2026-10-09 | SendGrid triage CLI: intake with provenance, coverage, Stats reconciliation, report, verify |
| v0.2.0 | Week 5 (2026-11-06) | The full SendGrid pack (Email Logs, Event Webhook, configuration snapshots) on the deterministic CLI core |
| v0.3.0 (MVP) | ~January 2027 (moved back about four weeks for SendGrid) | Entra ID and Microsoft 365 on a provenance-preserving case store: a finding ledger that checks every citation, the first detections and playbooks, a Claude Code plugin, published evaluation |
| v0.4 | ~2027-03 | Okta, Log Analytics/Sentinel exports, AWS CloudTrail |
| v0.5 | ~2027-04 | Azure Activity and Microsoft Graph activity logs |
| v1.0 | ~2027-06 | Stable schemas, signed releases, SIFT packaging; legacy host wrappers removed |
| 1.x | Demand-driven | Google Workspace, GCP and other SaaS sources |

## Acknowledgements

The legacy skill's analytical framing comes from
[Blevene/structured-analysis-skill](https://github.com/Blevene/structured-analysis-skill), and parts of
`skills/ir-analysis/SKILL.md` and `skills/ir-analysis/protocols/orchestrator.md` are derived from it and modified.
Those parts are used under the Apache License 2.0 ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt)); each file
says so in a header comment.

## License

MIT. See [LICENSE](LICENSE). Parts of the legacy skill are Apache-2.0 (see Acknowledgements).

## Author

Diego Parra / [CrimsonVector Security](https://crimsonvector.com/)
