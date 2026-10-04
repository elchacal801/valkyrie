# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project will follow
[Semantic Versioning](https://semver.org/) from its first release.

## [Unreleased]

Phase 0 (hygiene) of the re-scope described in `docs/audit/2026-10-project-audit.md`.

### Security
- Replaced the PostToolUse hook. The old shell hook spliced tool input into a `python3 -c` string, which allowed
  code execution from crafted tool input and silently dropped entries containing quotes. It also hashed a
  non-existent field (`tool_output`). The new `post_tool_use.py`:
  - handles all data as JSON;
  - hashes `tool_response`;
  - hash-chains entries;
  - provides `--verify`.
- Replaced the PreToolUse hook. The old hook inspected only Bash, used an unsupported output format, missed common
  destructive forms, and blocked read-only commands containing `2>/dev/null`. The new `pre_tool_use.py`:
  - covers Write/Edit/MultiEdit/NotebookEdit;
  - parses commands with quoting awareness;
  - uses the documented `permissionDecision` contract;
  - never auto-allows.
- `extract_file` rejected neither path separators nor `..` in `output_name`, so it could write into the evidence
  directory. It now accepts plain file names only and checks the final path.
- `check_write_path` now uses `realpath`, defeating symlink escapes, and compares by path components, so
  `evidence2/` no longer matches `evidence/`.
- `generate_timeline` and `extract_mft` now refuse output directories inside evidence.
- Volatility arguments that write files are now blocked including abbreviations (`--dum` for `--dump`).
- `safe_subprocess` no longer lets tools inherit the MCP server's stdin (the JSON-RPC pipe).
- The installer no longer pre-approves `python3 -c`, `vol` or `find -name`, and no longer overwrites
  `~/.claude/settings.local.json`. It adds `Edit(//cases/**/evidence/**)` deny rules.

### Fixed
- **Installer:**
  - registers the MCP server in `.mcp.json`, which Claude Code reads (settings files cannot declare MCP servers);
  - writes hooks in the documented schema;
  - makes the `/investigate` skill discoverable via `.claude/skills/investigate`.
- **Silent false negatives in the legacy tools:**
  - `list_files` now honors `path`;
  - YARA errors are reported as errors instead of "0 matches";
  - `check_persistence` fails instead of reporting "no persistence" when no key could be read, and marks unreadable
    keys `found: null`;
  - MFT and timeline filters run before truncation;
  - date filters that match nothing return nothing;
  - string categories are computed over all strings, not just the first 500.
- **Memory analysis:**
  - uses Volatility 3's JSON renderer instead of regex-scraping text tables, which silently dropped malfind output
    and pstree child processes;
  - uses the current `windows.malware.*` plugin paths;
  - no longer falls back to `vol.py`, which is Volatility 2 on some SIFT VMs.
- **Timeline generation:**
  - runs log2timeline unattended over all partitions and volumes;
  - applies date ranges as a psort filter (previously `--slice`, a ±5-minute window);
  - accepts pip-style (`log2timeline`) and deb-style (`log2timeline.py`) binary names;
  - uses realistic, configurable timeouts.
- `get_registry_key` no longer invokes RegRipper with a non-existent `-p all` plugin; it uses RECmd and returns errors
  as errors.
- Every audit-log hash is now computed over the raw output bytes, which are kept under `logs/raw/<execution_id>.out`
  so hashes can be re-verified.

### Changed
- README, CLAUDE.md, tool descriptions and skill prompts rewritten to describe what the code actually does.
  Removed hackathon rubric references, output quotas, expected-answer hints, and the claims the audit found
  unsupported (e.g. "5 architectural layers", "ISF symbol auto-resolution", "0 hallucinated artifacts").
- `--loop --truth` no longer scores between iterations: ground truth is scored by the operator after the loop, so
  the agent never sees it.
- Hackathon documents and sample outputs moved to `docs/archive/hackathon-2026/`. The sample audit log, which was
  not produced by this code, is now labelled `RECONSTRUCTED-NOT-A-CAPTURE`.

### Removed
- The fake ISF symbol "auto-resolution": an environment variable Volatility 3 never reads.
- Text parsers for Volatility output and their hand-written fixtures (one was Volatility 2 output labelled as
  Volatility 3).

### Added
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates, Dependabot configuration.
- `tests/test_regressions.py`, pinning each defect from the audit.
- `docs/audit/2026-10-project-audit.md`: a full project audit and strategy review.

### Deprecated
- The host-forensics MCP wrappers and the `/investigate` skill. They receive security and correctness fixes only
  while the project re-scopes to cloud & identity-plane incident response.

## [0.1.0-hackathon] - 2026-06-01

Snapshot of the code built for the SANS Find Evil! 2026 hackathon (not submitted). Git tag `v0.1.0-hackathon`.
See the audit for known issues.
