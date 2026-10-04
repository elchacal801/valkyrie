# Security Policy

## Supported versions

VALKYRIE is pre-release. Only the default branch receives fixes. The hackathon snapshot
(`v0.1.0-hackathon`) is unsupported and has known security defects, documented in
`docs/audit/2026-10-project-audit.md`.

## Reporting a vulnerability

Please report vulnerabilities **privately**:

1. Preferred: use GitHub's **"Report a vulnerability"** button on the repository's *Security* tab
   (private vulnerability reporting).
2. Alternatively, email **crimsonvector@protonmail.com** with "VALKYRIE security" in the subject.

Do not open public issues for vulnerabilities. Do not include real case data or evidence in reports;
a minimal synthetic reproduction is ideal.

This is a small, volunteer-maintained project. We aim to acknowledge reports within 7 days and to agree
a disclosure timeline with you. We credit reporters unless you prefer otherwise.

## Threat model (what we consider a vulnerability)

VALKYRIE runs an AI agent over **attacker-controlled data**. Disk images, memory, logs, file names,
email subjects, OAuth app names and user agents can all be crafted by the adversary under investigation.
In scope:

- **Evidence spoliation:** any path by which VALKYRIE code (MCP server, hooks, installer) writes to,
  modifies or deletes evidence.
- **Code or command execution** from tool inputs or evidence content: shell or code injection, unsafe
  deserialization, path traversal in output locations.
- **Audit-trail integrity:** forging, dropping or silently corrupting entries in `logs/tool-execution.jsonl`,
  `logs/raw/` or `logs/claude-tool-calls.jsonl`.
- **Prompt injection that escalates.** Evidence content that causes the agent to take actions beyond analysis,
  such as writing outside the case directory, exfiltrating data or disabling logging, *through VALKYRIE's
  tools or configuration*.
- **Data exposure:** VALKYRIE sending case data anywhere other than the model provider the operator configured.

Out of scope: vulnerabilities in Claude Code, the model, or third-party forensic tools themselves (report those
upstream), and attacks that require the operator to deliberately disable the protections below.

## Security boundaries vs. defense in depth

Be clear about what each layer can and cannot do:

| Layer | Kind | Notes |
|---|---|---|
| Read-only evidence (OS mount options, file ownership) | **Boundary** | The only control that holds against an agent with a shell. Always use it. |
| Claude Code permission rules (`Edit(//cases/**/evidence/**)` deny) | Boundary for Claude's file tools | Does not constrain processes started from Bash. Use the Claude Code Bash sandbox if Bash is enabled. |
| MCP server write guard (`denylist.check_write_path`) | Boundary for VALKYRIE's own tools | Requires `VALKYRIE_EVIDENCE_PATH` to be set when Claude Code starts. |
| PreToolUse hook (`.claude/hooks/pre_tool_use.py`) | Defense in depth | Parses common shell patterns. It cannot anticipate every command form, so never rely on it alone. |
| PostToolUse hook and MCP audit logs | Detection | Hash-chained / hashed records that make tampering detectable, not impossible. |

## Operator guidance

- Work on a **copy** of evidence, mounted read-only, and record its hash before and after analysis.
- Export `VALKYRIE_CASE_DIR` and `VALKYRIE_EVIDENCE_PATH` before launching Claude Code, so auditing and the
  MCP write guard are active.
- Remember that case data (tool output) is sent to the model provider. Check that this is permitted for your
  engagement, and minimize or redact where required.
