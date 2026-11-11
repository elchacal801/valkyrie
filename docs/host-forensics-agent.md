# Host-forensics agent

The host-forensics agent lets Claude Code investigate disk images, memory images and offline Windows artifacts on a
SIFT Workstation. It is separate from `valkyrie-ir` and is not installed by `pip install`.

**Support status:** the host-forensics components receive security and correctness fixes only. They gain no new
features. The cloud log analyzer `analyze_cloud_logs` is deprecated: Entra ID and Microsoft 365 intake and coverage are
planned for `valkyrie-ir` v0.3.0, and the detections that replace `analyze_cloud_logs` for v0.3.1, when it leaves the
MCP server (see the [roadmap](roadmap.md)). A host-forensics pack for `valkyrie-ir` (disk-image registration, and
import of forensic tool output and Mulder case files) is also planned, with its first release in v0.3.x: see the
[host-forensics track](roadmap.md#host-forensics-track). The MCP tool wrappers are removed at v1.0.

## Components

| Path | What it is |
|---|---|
| `mcp-server/server.py` | An MCP server (stdio) with 12 typed tools. It refuses every tool call until a case folder and the evidence paths are set, runs each tool with `shell=False`, refuses writes into the evidence, and logs every run to a hash chain. |
| `skills/ir-analysis/` | The `/investigate` Claude Code skill: protocols for a six-phase investigation that cites tool outputs. Claude Code finds it through the link `.claude/skills/investigate`. |
| `.claude/hooks/pre_tool_use.py` | A Claude Code hook that denies, or asks you about, tool calls and common shell commands that would write to evidence. |
| `.claude/hooks/post_tool_use.py` | A Claude Code hook that logs every tool call that ran to a hash chain. |
| `mcp-server/audit_verify.py` | Checks the MCP server's log chain. |
| `install.sh` | Installs all of the above on a SIFT Workstation and writes the Claude Code configuration. |
| `eval/` | A skeleton accuracy harness: precision and recall of asserted claims against a truth file (`make eval`). |

### MCP tools

| Tool | What it does |
|---|---|
| `get_partition_layout` | Partition table of a disk image (`mmls`) |
| `list_files` | Files and directories in a disk image (`fls`) |
| `extract_file` | Extract a file from a disk image by inode (`icat`) |
| `generate_timeline` | Super timeline with plaso (`log2timeline` and `psort`) from an image, a folder or one artifact, exported to CSV |
| `extract_mft` | Parse an extracted `$MFT` with MFTECmd, with analyzeMFT as a fallback |
| `analyze_memory` | Run a Volatility 3 plugin on a Windows memory image |
| `dump_process_memory` | Dump a process's memory regions with Volatility 3 |
| `get_registry_key` | Read one key from an offline registry hive with RECmd |
| `check_persistence` | Check common Windows persistence locations in one offline hive with RECmd |
| `scan_yara` | Scan a file or folder with YARA rules |
| `extract_strings` | Strings from a file with FLOSS, or `strings` when FLOSS is missing, grouped into categories such as URLs and IPs |
| `analyze_cloud_logs` | Heuristics over Entra ID sign-in and audit logs, Azure Activity logs and the Microsoft 365 Unified Audit Log (deprecated) |

## Requirements

- A SIFT Workstation (Ubuntu) with Python 3.10 or later and the `python3-venv` package.
- git.
- Claude Code (the installer warns if the `claude` command is missing).
- The Sleuth Kit (`mmls`, `fls`, `icat`) and `strings`.
- Volatility 3, release 2.26.2 or later, on the `PATH` as `vol`, `vol3` or `volatility3`. For Windows memory images
  it needs the Windows symbol pack (see [Volatility 3 symbol tables](#volatility-3-symbol-tables)).
- Optional, for the tools that use them: plaso, YARA, FLOSS, MFTECmd or analyzeMFT, RECmd, and `ewfverify`. On a
  SIFT Workstation, MFTECmd and RECmd run as `dotnet /opt/zimmermantools/MFTECmd.dll` and
  `dotnet /opt/zimmermantools/RECmd/RECmd.dll`.

The installer checks that these commands are on the `PATH` and stops if a required one is missing. It does not
check Volatility's release or its symbol tables.

### Volatility 3 symbol tables

The MCP server runs Volatility 3 with `--offline`, so Volatility never downloads a symbol table. Install the Windows
symbol pack (`windows.zip`, listed under "Symbol Tables" in the Volatility 3 README) in the `symbols` folder of the
Volatility 3 installation (`volatility3/symbols`, inside the installed `volatility3` package; writing there may need
administrator rights). Volatility 3 2.28.0 and later also search `$XDG_CACHE_HOME/volatility3/symbols` (by default
`~/.cache/volatility3/symbols`); 2.26.2 and 2.27.0 do not.

Without the symbol table for an image's kernel, `analyze_memory` and `dump_process_memory` fail with an error whose
`error_kind` is `symbols_unavailable`. Other failures carry an `error_kind` too: `memory_layer_unavailable` (not a
memory image Volatility can read), `unknown_plugin` (the installed Volatility lacks the plugin), `rejected_arguments`
or `volatility_failed`. A run that succeeds still returns any warnings and errors Volatility logged, as
`volatility_messages`; when they include errors, a warning says that the results may be incomplete. `timeliner`
names the sub-plugins that failed, such as `windows.netstat` without the symbol table of the image's `tcpip.sys`
driver.

## Install

```bash
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
./install.sh
```

The installer:

1. checks the requirements above;
2. installs to `/opt/valkyrie` (set `VALKYRIE_INSTALL_DIR` to change it) as a git clone of the checkout it runs
   from, with committed files only;
3. creates a virtual environment in `.venv` there with the packages in `requirements.txt`, including the MCP SDK;
4. creates `/opt/valkyrie/cases`, and a `/cases` link to it if `/cases` does not exist;
5. writes Claude Code configuration inside the install folder only: `.mcp.json` (the MCP server) and
   `.claude/settings.local.json` (the hooks and permission rules). Nothing in `~/.claude` changes. An existing
   `settings.local.json` is backed up first;
6. runs the test suite and reports the result.

**Updating.** Update your checkout (`git pull`), then run `./install.sh` from it again. The installer updates the
install folder with `git pull --ff-only` from the checkout it was cloned from. If the install folder exists but is
not a git clone, the installer stops without changing it: move it aside (`sudo mv /opt/valkyrie /opt/valkyrie.old`),
run the installer, then move any case data across from the old `cases/` folder.

## Run an investigation

1. Put the evidence in `/cases/<CASE-ID>/evidence/` and make it read-only: mount images read-only, for example
   `sudo mount -o ro,loop,noexec /path/image.raw /cases/CASE-001/evidence/mnt`, or make the files read-only and
   owned by another user.
2. In the shell you start Claude Code from, export the case paths:

   ```bash
   export VALKYRIE_CASE_DIR=/cases/CASE-001
   export VALKYRIE_EVIDENCE_PATH=/cases/CASE-001/evidence
   ```

   Both are required. Until both name absolute paths that exist, every MCP tool refuses to run, with an error that
   names the variable; the server reads them only when Claude Code starts it. `VALKYRIE_EVIDENCE_PATH` can name
   several paths separated by `:` (for example `/cases/CASE-001/evidence:/mnt/evidence`), and the server also
   protects `/cases/CASE-001/evidence`. The case folder and its `logs/` folder must lie outside the evidence.

3. Start Claude Code from the install folder, approve the project MCP server when asked, and run the skill:

   ```bash
   cd /opt/valkyrie && claude
   ```

   ```text
   /investigate --evidence-path /cases/CASE-001/evidence/
   ```

The skill takes the case folder from `VALKYRIE_CASE_DIR` and stops if a `--case-id` you give disagrees with it.
Its modes, such as `--guided`, `--lean` or a single technique like `timeline` or `memory`, are listed in
`skills/ir-analysis/SKILL.md`.

The skill pre-approves only VALKYRIE's MCP tools, Claude Code's read-only file tools (Read, Glob, Grep) and subagent
dispatch. Shell commands and file writes go through Claude Code's normal permission prompts. The installer
pre-approves a short list of file-inspection commands (such as `sha256sum`, `ls`, `grep` and `jq`) and `mkdir`.

Optional settings, read from the same environment:

| Variable | Effect |
|---|---|
| `VALKYRIE_MFTECMD` | MFTECmd to run instead of SIFT's `/opt/zimmermantools/MFTECmd.dll`: an `MFTECmd.dll` (run with `dotnet`) or an executable |
| `VALKYRIE_RECMD` | RECmd to run instead of SIFT's `/opt/zimmermantools/RECmd/RECmd.dll`: a `RECmd.dll` (run with `dotnet`) or an executable |
| `VALKYRIE_VOL_TIMEOUT`, `VALKYRIE_PLASO_TIMEOUT`, `VALKYRIE_PSORT_TIMEOUT`, `VALKYRIE_MFT_TIMEOUT`, `VALKYRIE_RECMD_TIMEOUT` | Time limits in seconds for Volatility 3 (default 1800), `log2timeline` (21600), `psort` (7200), MFT parsing (1800) and RECmd (300) |

To use the MCP server from another folder, register it for your user:

```bash
claude mcp add --scope user valkyrie -- /opt/valkyrie/.venv/bin/python3 /opt/valkyrie/mcp-server/server.py
```

## What gets logged

- Every MCP tool run is logged to `logs/tool-execution.jsonl` in the case folder with an `execution_id`, its exit
  code and the SHA-256 of its output. The server opens that log before any tool runs, and refuses every tool call
  while it cannot (for example when `logs` is a file). A run that times out, or whose binary is missing or not
  executable, is logged with `exit_code: null` and an `error`. A call refused before anything runs (missing or
  unusable case and evidence settings, a denylisted binary or argument, or invalid input such as a missing file)
  leaves no entry.
- The output that was hashed is kept as `logs/raw/<execution_id>.out`, so the hash can be re-checked. That is a
  tool's raw stdout, up to 50 MB (longer output is cut there and its log entry is marked `truncated`), or, for
  `analyze_cloud_logs`, its complete result before citations are added and the response is capped.
- `extract_file`, `generate_timeline` and `extract_mft` write their real output to a file, and the log records that
  file's path and SHA-256. `extract_file` streams the file to its output path, never overwrites an existing file,
  and keeps no copy under `logs/raw/`. The CSVs that `generate_timeline` and `extract_mft` read their rows from get
  their own log entry, whose `execution_id` the tool response cites, plus a copy under `logs/raw/` when they are
  50 MB or smaller. The plaso store's hash is logged, but the store is not copied. A later run replaces the CSV in
  the output folder, so check a cited CSV against its copy or its logged hash, not the current file.
- `get_registry_key` and `check_persistence` read RECmd's JSON output, which is kept as
  `logs/raw/<execution_id>.recmd.json`. Their log entries hash RECmd's console output, not that JSON;
  `get_registry_key` reports the JSON's SHA-256 (`recmd_json_sha256`) in its response only. `dump_process_memory`
  likewise reports each dumped file's SHA-256 in its response only.
- Claude Code tool calls that ran, successful or failed, are logged to `logs/claude-tool-calls.jsonl`, as are calls
  denied in auto mode. Other calls rejected before they run (by a deny rule, the PreToolUse hook or a manual denial)
  leave no entry. Without `VALKYRIE_CASE_DIR`, this hook logs to the case folder that contains Claude Code's working
  folder, or else to `~/.valkyrie/audit`.

### Check the logs

Both logs are hash chains. From the install folder:

```bash
python3 mcp-server/audit_verify.py /cases/CASE-001/logs/tool-execution.jsonl
python3 .claude/hooks/post_tool_use.py --verify /cases/CASE-001/logs/claude-tool-calls.jsonl
```

Each detects an entry that was edited, deleted or inserted before the last one. Neither can detect entries cut from
the end, or hashes recomputed after a change, because the chains have no key. To catch those, record the head
somewhere the agent cannot write:

```bash
python3 mcp-server/audit_verify.py --head /cases/CASE-001/logs/tool-execution.jsonl          # prints COUNT HASH
python3 .claude/hooks/post_tool_use.py --head /cases/CASE-001/logs/claude-tool-calls.jsonl  # prints COUNT HASH
```

Later, `audit_verify.py LOG --expect-head COUNT HASH` or `post_tool_use.py --verify LOG --expect-head COUNT HASH`
fails unless the first COUNT entries are unchanged. Files under `logs/raw/` are not in a chain: check a `.out` file
by hashing it and comparing the result with its log entry's `output_sha256`.

## Evidence protection

From strongest to weakest:

1. **Read-only evidence at the operating-system level.** A read-only mount (`mount -o ro,loop,noexec`, `ewfmount`)
   or files owned by another user. This is the only layer that holds against an agent with a shell. Always use it.
2. **Claude Code permission rules.** The installer writes deny rules such as `Edit(//cases/**/evidence/**)` and
   `Edit(//mnt/evidence/**)`, and protects the audit logs the same way. These rules cover Claude Code's built-in
   file-editing tools and the shell file commands and redirections Claude Code recognizes. They do not cover MCP
   tools or programs started from Bash that open files themselves (a Python one-liner, for example). For evidence
   anywhere else, add a rule yourself, such as `"Edit(//srv/evidence/**)"` under `permissions.deny` in
   `~/.claude/settings.json` (the installer rewrites `.claude/settings.local.json` on every run).
3. **The MCP server's write guard.** The server refuses writes into every path named by `VALKYRIE_EVIDENCE_PATH`
   when Claude Code starts, and into the case's `evidence/` folder, using symlink-safe containment checks, and runs
   no tool until `VALKYRIE_EVIDENCE_PATH` is set. This is what stops VALKYRIE's own file-writing tools; Claude
   Code's permission rules do not apply to them.
4. **The PreToolUse hook.** It catches common destructive shell patterns. It is a safety net, not a boundary.
5. **Integrity checks.** Hash the evidence before and after the investigation.

[SECURITY.md](../SECURITY.md) describes the threat model, what each layer covers, and how to report a
vulnerability.

## Limits

- Volatility 3 runs only with the symbol tables already installed: memory analysis of an image whose kernel has no
  installed symbol table fails with `symbols_unavailable` (see
  [Volatility 3 symbol tables](#volatility-3-symbol-tables)).
- The automated tests do not run the forensic tools against real disk or memory images.
- The hook-based protections depend on Claude Code's hook and permission behavior; read-only evidence is the
  control to rely on.
- Findings from `/investigate` are produced by a language model. Check every cited `execution_id` against the logs
  before relying on a finding.
