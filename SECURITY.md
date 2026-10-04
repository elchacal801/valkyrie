# Security Policy

## Supported versions

VALKYRIE is pre-release. Only the default branch receives fixes. The hackathon snapshot
(`v0.1.0-hackathon`) is unsupported and has known security defects, documented in
`docs/audit/2026-10-project-audit.md`.

## Reporting a vulnerability

Please report vulnerabilities **privately**, by email to **crimsonvector@protonmail.com** with
"VALKYRIE security" in the subject.

GitHub private vulnerability reporting (the "Report a vulnerability" button on the *Security* tab) is not
enabled for this repository yet. This section will name it as a channel once it has been enabled and
confirmed to work; until then, use email.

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
  tools or configuration* (including the permissions the installer writes and the tools the skill
  pre-approves).
- **Data exposure:** VALKYRIE sending case data anywhere other than the model provider the operator configured.

Out of scope: vulnerabilities in Claude Code, the model, or third-party forensic tools themselves (report those
upstream), and attacks that require the operator to deliberately disable the protections below.

## Security boundaries vs. defense in depth

Be clear about what each layer can and cannot do:

| Layer | Kind | Notes |
|---|---|---|
| Read-only evidence (OS mount options, file ownership) | **Boundary** | The only control that holds against an agent with a shell. Always use it. |
| Claude Code permission rules (`Edit(//cases/**/evidence/**)` deny) | Boundary for Claude's file tools | Covers Claude Code's built-in file-editing tools and the shell file commands and redirections it recognizes. Does not constrain MCP tools or processes started from Bash. Covers only the paths it names: add a rule for evidence outside `/cases` or `/mnt/evidence`. Use the Claude Code Bash sandbox if Bash is enabled. |
| MCP server write guard (`denylist.check_write_path`) | Boundary for VALKYRIE's own tools | Requires `VALKYRIE_EVIDENCE_PATH` to be set when Claude Code starts. |
| PreToolUse hook (`.claude/hooks/pre_tool_use.py`) | Defense in depth | Parses common shell patterns. It cannot anticipate every command form, so never rely on it alone. |
| Audit logs: `logs/tool-execution.jsonl` (MCP server) and `logs/claude-tool-calls.jsonl` (`post_tool_use.py` hook) | Detection | Both are hash chains (`prev_hash`, `entry_hash`), checked with `mcp-server/audit_verify.py` and `post_tool_use.py --verify`. They make tampering detectable, not impossible: the chains have no key, so entries removed from the end, or a log rewritten with recomputed hashes, are detectable only against a head recorded outside the agent's reach (`--head`, then `--expect-head`). Files under `logs/raw/` are not chained; a `.out` file is checked against the `output_sha256` of its log entry, and RECmd's JSON (`.recmd.json`) has no hash in the log at all. The MCP log records runs that completed, timed out or could not start (missing binary), but not calls refused before running (denylist, invalid input). The hook logs tool calls that ran (succeeded or failed) and auto-mode denials; other calls rejected before they run (deny rules, the PreToolUse hook, manual denials) leave no entry. |

### Skill pre-approvals

A Claude Code skill's `allowed-tools` frontmatter **grants approvals**: the listed tools run without a
permission prompt for the whole turn that invokes the skill, and an autonomous `/investigate` run is a single
turn. Deny and ask rules still take precedence. The `/investigate` skill lists only VALKYRIE's MCP tools,
Read, Glob, Grep and the subagent tools. It does not list Bash or Write, so shell commands and file writes go
through your normal permission settings. Treat any change that adds a tool to `allowed-tools` as a
security-relevant change: a bare `Bash` entry would pre-approve every shell command, including interpreter
one-liners that no deny rule or hook matches.

## Operator guidance

- Work on a **copy** of evidence, mounted read-only, and record its hash before and after analysis.
- Export `VALKYRIE_CASE_DIR` and `VALKYRIE_EVIDENCE_PATH` before launching Claude Code, so auditing and the
  MCP write guard are active. If the evidence is outside `/cases` and `/mnt/evidence`, also add an
  `Edit(//<evidence path>/**)` deny rule for it (see the README).
- At the end of a session, record the head of both audit logs (`python3 mcp-server/audit_verify.py --head <log>`,
  `python3 .claude/hooks/post_tool_use.py --head <log>`) somewhere the agent cannot write, so later truncation
  or rewriting can be detected.
- Remember that case data (tool output) is sent to the model provider. Check that this is permitted for your
  engagement, and minimize or redact where required.
