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

## Why the change of direction

The general-purpose autonomous SIFT agent is now a well-served category:

- **Mulder** and **TRUDI**, the top two Find Evil! entries, ship by default in the SIFT Workstation.
- **Valhuntir** is taught in FOR508.

Cloud and identity incidents are not served the same way. None of those tools analyzes Entra ID,
Microsoft 365, Azure, AWS or SaaS identity logs, and those logs are where business email compromise,
token theft, OAuth consent abuse and MFA attacks leave their evidence.

VALKYRIE's goal is to be the open, offline, evidence-preserving answer to *"the incident is in the
tenant, not on the disk."* It is designed to compose with the host-forensics agents, Timesketch and
OpenRelik, not to compete with them.

The proposed architecture and roadmap are in the audit (sections 6–9). The detailed scope is being
researched now.

## What is in the repository today

| Path | What it is | Status |
|---|---|---|
| `mcp-server/` | Python MCP server exposing 12 typed tools: 11 host-forensics wrappers (Sleuth Kit, Volatility 3 via its JSON renderer, plaso, MFTECmd, RECmd, YARA, strings/FLOSS) and `analyze_cloud_logs` (heuristics over Entra ID sign-in/audit, Azure Activity and M365 Unified Audit Log exports) | Host wrappers: legacy, security fixes only. Cloud analyzer: seed of the new direction. |
| `skills/ir-analysis/` | The legacy `/investigate` Claude Code skill (prompt protocols for a 6-phase investigation), discoverable via `.claude/skills/investigate` | Legacy; known contract mismatches (audit §3) |
| `.claude/hooks/` | `pre_tool_use.py`: best-effort evidence write guard. `post_tool_use.py`: hash-chained log of every Claude Code tool call. | Defense in depth, not a security boundary |
| `eval/` | Accuracy-harness skeleton (precision/recall over asserted claims) | Known weaknesses (audit §4); to be rebuilt |
| `tests/` | Unit and regression tests | No integration tests against real tools or images yet |
| `docs/audit/` | The October 2026 audit and strategy review | Current |
| `docs/archive/hackathon-2026/` | Hackathon-era documents and sample outputs | Historical; see its README |

## Evidence protection: what actually holds

In order of strength:

1. **Read-only evidence at the OS level.** Use a read-only mount (`mount -o ro,loop,noexec`, `ewfmount`), or
   files owned by another user. Nothing else on this list survives a determined or confused agent that has a shell.
2. **Claude Code permission rules.** `Edit(//cases/**/evidence/**)` in `deny` covers every file-writing tool.
   The installer writes this rule.
3. **The MCP server** refuses writes into the directory registered via `VALKYRIE_EVIDENCE_PATH`, using
   symlink-safe containment checks.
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
/investigate --evidence-path /cases/CASE-001/evidence/
```

With `VALKYRIE_CASE_DIR` set:

- every MCP tool execution is logged to `logs/tool-execution.jsonl` with the SHA-256 of its raw output;
- that raw output is kept under `logs/raw/<execution_id>.out`, so each hash can be re-checked;
- every Claude Code tool call is logged to `logs/claude-tool-calls.jsonl`. Verify that chain with
  `python3 .claude/hooks/post_tool_use.py --verify <file>`.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests/ -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md). The most valuable contributions right now are test data with known
ground truth and real exported log samples (sanitized) from Entra ID, M365 and Azure.

## Roadmap (summary)

| Phase | Focus |
|---|---|
| 0 | Hygiene: security fixes, honest documentation, project governance (in progress) |
| 1 | Cloud core: log ingestion into a per-case database with source-row provenance, query tools, a server-side finding ledger that rejects uncited findings, and a hash-chained audit log |
| 2 | Agent layer: a Claude Code plugin with skills and subagents, a headless CLI on the Claude Agent SDK, and reports rendered from the ledger |
| 3 | Proof: a public benchmark with known ground truth, multi-run results, failures included |
| 4 | Breadth and ecosystem: more cloud and SaaS sources, Timesketch/OpenRelik adapters, SIFT packaging |

Details: audit §7–§9.

## Acknowledgements

The legacy skill's analytical framing was inspired by
[Blevene/structured-analysis-skill](https://github.com/Blevene/structured-analysis-skill) (Apache 2.0).

## License

MIT. See [LICENSE](LICENSE).

## Author

Diego Parra / [CrimsonVector Security](https://crimsonvector.com/)
