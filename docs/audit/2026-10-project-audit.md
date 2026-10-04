# VALKYRIE — Project Audit & Strategy Review

**Date:** 2026-10-04 · **Scope:** entire repository at `23c8b61` (`master`) · **Reviewer:** Claude Code (automated audit with manual verification)

> **Status note (2026-10-04, after Phase 0 began).** This audit is a snapshot of the repository at
> `23c8b61`, taken before Phase 0. Its findings (§1–§4, Appendix A) and every file:line reference describe
> that commit, not the current code, and are not updated as defects are fixed.
> [`CHANGELOG.md`](../../CHANGELOG.md) *[Unreleased]* lists what Phase 0 has fixed since, and the regression
> tests (`tests/test_regressions.py`, `tests/test_installer.py`, the hook tests, `tests/test_registry.py` and
> `tests/test_timeline.py`) pin those fixes; treat an audit item as still open unless one of them shows it
> fixed. The landscape (§5) is as of the audit date. The strategic choice in §6 (option B, cloud and identity
> IR) stands, but the detailed plan in §7–§9 is **superseded by
> [`docs/scope/cloud-identity-ir-scope.md`](../scope/cloud-identity-ir-scope.md)** wherever they differ. In
> short: Entra ID and M365 first, Okta and AWS in v0.4, Azure Activity in v0.5; three stores (evidence DuckDB,
> ledger SQLite, chained JSONL audit log) instead of one; Sigma moved to v0.4; an actor-role layer, coverage
> engine and human-only approval added to the MVP. Scope §15 lists every change.
> One correction since publication: the TL;DR and §6 said SIFT installs Mulder and TRUDI by default. As §5.2
> already said, that is true of SIFT's 2026.08 pre-release (`v2026.08.18-rc4`) and `master`, not of the
> latest stable release (`v2026.04.21`); those sentences now say so.

This document answers three questions:

1. **Where is the project actually?** What works, what doesn't, and which claims don't hold. (§1–§4)
2. **What has changed around it since the hackathon?** That covers the Find Evil! winners, Protocol SIFT, and adjacent open-source tools. (§5)
3. **What should VALKYRIE become** if the goal is a professionally maintained open-source tool for the SIFT community? (§6–§9)

Every defect in §2 was either reproduced with a script against the real code or confirmed against upstream documentation or source. Appendix A has the reproduction commands.

---

## TL;DR

**State.** VALKYRIE is a promising hackathon prototype, not a working tool. Problems:

- **Install.** As shipped, `install.sh` does not register the MCP server, the hooks, or the `/investigate` skill in any location Claude Code reads.
- **Silent false negatives.** Several core tools return "nothing found" when they actually failed or never searched. This is the most dangerous class of bug for DFIR.
- **Guardrail and audit claims don't hold.** "Architectural evidence protection", "every finding traces to an execution_id + SHA256" and "ISF symbol auto-resolution" are either not wired up or not real.
- **Untested features.** The last 12 feature commits (verification, persistent loop, eval harness, cloud analysis, execution IDs) all landed on 2026-06-01. None was ever exercised in an end-to-end run.
- **Stale samples.** The published sample outputs predate those features. The sample audit log does not match either logger's format.

**Landscape.** The competition is over, and the space VALKYRIE was aiming at is now occupied:

- **SIFT's 2026.08 pre-release installs Mulder (1st place) and TRUDI (2nd) by default.** Commit `739bf70` in
  `teamdfir/sift-saltstack`, on `master` and in the `v2026.08.18-rc4` pre-release; the latest stable release,
  `v2026.04.21`, does not include them.
- **Mulder is already a professional project.** It has 540 commits (297 since the deadline), 152 MCP tools, a server-side finding ledger, an Agent SDK orchestrator, CI, PyPI releases and ~1,300 tests.
- **SANS training is covered too.** FOR508 now teaches **Valhuntir**, a human-in-the-loop SIFT MCP platform.
- **Judges rewarded the same design pattern.** Read-only mounts, typed tool surfaces with no shell access, server-side evidence-reference gates, and honest accuracy reports.

**Recommendation.** Don't continue VALKYRIE as a fourth general-purpose autonomous SIFT agent. Catching up to Mulder would take most of a rewrite, and you would still be behind a tool SIFT's 2026.08 pre-release installs by default.

Instead, **re-scope VALKYRIE to cloud and identity-plane incident response**, a lane none of the five winners covers:

- **Sources:** Entra ID, M365 Unified Audit Log and Azure first; then AWS CloudTrail, Okta and Google Workspace.
- **Form:** an offline, evidence-preserving MCP server plus a Claude Code plugin.
- **Design:** built from day one to compose with Mulder, TRUDI and Protocol SIFT rather than compete with them.

Keep the cloud analyzer seed, the eval-harness skeleton and the verification and reporting ideas. Retire the host-forensics wrappers, the regex hooks, the denylist-as-security story and the hackathon-tuned prompts. Details and alternatives are in §6–§8.

**Do these now, whichever direction you choose:** fix the PostToolUse hook code-injection bug (§2.3), and pull the overstated claims from the README (§4.3). This is a public repository. Phase 0 of the roadmap (§8) lists the full hygiene pass.

---

## 1. Where the project stands

| Area | What the docs claim | What the code actually does |
|---|---|---|
| Install | One-command install wires MCP server, hooks, skill | MCP server written to a settings file Claude Code never reads for MCP; hook entries fail schema; skill not in a discoverable location (§2.1) |
| Evidence protection | "5 architectural layers … hold even if the model is fully jailbroken" | Hook only inspects Bash; Write/Edit unguarded; `python3 -c` pre-approved; MCP `extract_file` can write *into* the evidence dir via path traversal (§2.2) |
| Audit trail | Every finding cites an `execution_id` traceable to a SHA256-hashed tool run | Server audit log only written if an env var is exported *before* launch; hook hashes an empty field; raw outputs never persisted, so hashes are unverifiable (§2.3) |
| Tool correctness | 12 typed forensic tools with structured output | `list_files` ignores `path`; YARA errors reported as "0 matches"; registry reader never works via RegRipper; MFT/timeline filters run after a 500-row cap; date filter returns everything when nothing matches (§2.4) |
| Memory analysis | 17 plugins "with ISF symbol auto-resolution"; pool scanners "work without symbols" | Auto-resolution sets an env var Volatility 3 never reads; in Vol3 every `windows.*` plugin needs kernel symbols; malfind/pstree parsers drop real Vol3 output (§2.5) |
| Accuracy | "0 hallucinated artifacts", "100% of HIGH findings verified correct" | Self-assessed; no answer key; samples contain wrong ATT&CK mappings; eval harness never run against a real ground truth (§4) |
| Tests | "81 passing" | True. All 81 exercise parsers against hand-written fixtures, one of which is mislabelled Vol2 output. Nothing runs a real tool or image (§2.7) |
| Cloud | Entra/Azure/M365 identity-plane detection | Real and working on the bundled synthetic sample. The heuristics are simplistic and some are noisy (§3.4). This is the one genuinely differentiated asset. |

**Maturity: pre-alpha.** The ideas and framing are good. The ACH framing, CONFIRMED/INFERRED/UNVERIFIED verdicts, execution-ID citations, an accuracy harness and cloud coverage are the right instincts. The implementation underneath them is not yet trustworthy, and most of it has never run end to end.

---

## 2. Critical defects

Severity scale:
- **P0** produces wrong forensic conclusions, breaks the core security or audit promise, or prevents the tool from working at all.
- **P1** is a significant correctness or maintainability problem.

### 2.1 Installation never wires anything up (P0)

| # | Defect | Where |
|---|---|---|
| 1 | MCP server declared under `mcpServers` in `.claude/settings.local.json`. Claude Code's MCP docs list only `.mcp.json` (project), `~/.claude.json` (`claude mcp add`) and plugins as server sources; settings files are not a documented location. | `install.sh:225-237`, `mcp-server/server.py:20-29` |
| 2 | Hook entries lack the required `"type": "command"`, use `timeout_seconds` (real key: `timeout`) and add an unknown `description` key | `install.sh:295-318` |
| 3 | The "global install so subagents work" step copies settings to `~/.claude/settings.local.json`, which is not a user-scope settings file (that's `~/.claude/settings.json`). The step is inert, and it overwrites whatever file is there. | `install.sh:324-334` |
| 4 | `/investigate` is never discoverable. The skill lives at `skills/ir-analysis/`, not `.claude/skills/<name>/` or a plugin, and `install.sh` copies it nowhere. Its frontmatter `name: investigate` also doesn't match the directory name, which the Agent Skills spec expects. | `skills/ir-analysis/SKILL.md:1-6` |
| 5 | `analyze_cloud_logs` is missing from both the permission allowlist and the skill's `allowed-tools` | `install.sh:239-250`, `SKILL.md:5` |
| 6 | The venv only gets `mcp`, so the test command in `CLAUDE.md` fails on an installed system | `install.sh:208` |

Any successful runs (the April samples) must have relied on manual configuration that the repo doesn't capture.

### 2.2 Evidence protection is mostly not enforced (P0)

All of the following were reproduced by feeding crafted input to the actual hook (Appendix A).

**Bypasses.** Each of these returns `allow`:

| Bypass | Why |
|---|---|
| `Write` / `Edit` / `NotebookEdit` targeting `/cases/C1/evidence/...` | Hook returns `allow` for every non-Bash tool (`pre-tool-use.sh:21`) |
| `python3 -c "import os; os.remove('/cases/C1/evidence/disk.E01')"` | No write indicator matched; `Bash(python3 -c *)` is also **pre-approved** by `install.sh:263` |
| `cd /cases/C1/evidence && rm -f disk.E01`, `truncate -s 0 …`, `sed -i …` | Destructive-command regex anchored to `^` (`pre-tool-use.sh:60`); other writers not listed |
| MCP `extract_file(output_dir=…/analysis, output_name="../evidence/disk.E01")` | `output_name` not sanitized; only `output_dir` is checked (`disk.py:269,279`). **Reproduced: file written into the registered evidence dir.** |
| MCP `generate_timeline` / `extract_mft` with `output_dir` inside evidence | No write-path check at all (`timeline.py`) |
| `Bash(vol *)` pre-approved | Runs any Volatility plugin with `--dump`, sidestepping `ALLOWED_PLUGINS` |

**False blocks.** Read-only commands are blocked, including the "grep pipelines" `CLAUDE.md` tells the agent to use:

- `vol -f /cases/C1/evidence/mem.raw windows.pslist 2>/dev/null`: the `>` pattern matches `2>`.
- `grep -- "->" /cases/C1/evidence/notes.txt`.

**Structural problems:**

- **Unsupported output format.** The hook prints `{"decision":"allow"|"block"}`. Current Claude Code PreToolUse hooks must use `hookSpecificOutput.permissionDecision` or exit code 2. Combined with the schema errors in §2.1, the hook likely never runs at all.
- **The MCP evidence guard is off by default.** It is active only if `VALKYRIE_EVIDENCE_PATH` is exported *before* Claude Code launches. `orchestrator.md:72` tells the model to `export` it from a Bash call, which cannot reach the already-running MCP process.
- **The path check is weak.** `check_write_path` uses `abspath` rather than `realpath`, so symlinks escape. It also uses `startswith` without a separator, so `evidence2/` matches `evidence/`; FindEvil's security suite found this exact bug in their own code.
- **The denylist protects nothing the model controls.** The server only ever runs hard-coded binaries (`mmls`, `fls`, `vol`…). The real attack surface is paths and arguments. The README's "73 blocked binaries" is also wrong: the set has 54.

**Bottom line.** The model has unrestricted Bash, with `python3 -c` pre-approved. No regex hook can make that safe. The correct controls are listed in §7.3: read-only mounts, Claude Code permission deny rules and sandbox, no shell for the analyst agent, and hashing evidence before and after the run.

### 2.3 Audit trail does not provide what it promises (P0)

- **PostToolUse hook code injection (security bug, fix now).**
  - `post-tool-use.sh:117-130` splices `$TOOL_INPUT` into a single-quoted Python literal inside `python3 -c`.
  - Any tool input containing `'` breaks the entry, and it is silently dropped (Windows paths with backslashes break too).
  - A crafted input executes arbitrary Python outside Claude Code's permission system; this was verified with a `touch` payload.
  - Tool inputs can carry evidence-derived strings, such as filenames found on a suspect disk. That makes this a prompt-injection→RCE path on the analyst's workstation.
- **Hook hashes the wrong field.** It reads `tool_output`, but Claude Code sends `tool_response`. Every hook entry would hash the empty string (`e3b0c442…`) (`post-tool-use.sh:86`).
- **Hook case lookup can mix cases.** Without the env var, it logs into the first `/cases/*/CASE.md` alphabetically. It also writes a different schema (no `execution_id`) into the same `tool-execution.jsonl` the server uses.
- **Server audit is off by default.** `CASE_DIR` is read once at import (`server.py:57`), and nothing sets it in the documented flow. IDs like `EXEC-ab12cd-0001` are minted and cited, but no log line backs them.
- **Hashes can't be re-verified.** `safe_subprocess` hashes stdout but never persists it. The comment "full output is written to the case working directory" (`common.py:40-42`) is false. The only way to check a hash is to re-run the tool and hope it's byte-identical.
- **`check_persistence` returns `execution_id: ""`** (`registry.py:403-413`). `verification.md:122` requires a non-empty verifier ID for CONFIRMED, so persistence findings can never be CONFIRMED.
- **The published sample audit log was not produced by this code.** `docs/sample-output/TEST-001/logs/tool-execution.jsonl`:
  - matches neither logger's schema;
  - calls `analyze_memory:info` (`info` was never allowlisted) and `extract_strings` with a `pattern` argument that `git log -S` shows never existed;
  - includes non-tool lines `self_correction:layer1-3`;
  - has every timestamp equal to the previous timestamp plus the previous duration exactly.

  It looks reconstructed after the fact. For a forensic tool, publishing it as a sample audit trail is a credibility risk. Remove or relabel it.

### 2.4 Silent false negatives in core tools (P0)

These are the worst defects for DFIR. The agent gets a successful-looking empty result, and the protocols tell it to treat absence as signal: for example, "zero YARA matches" counts toward the AI-adversary score.

| Tool | Defect | Where | Verified |
|---|---|---|---|
| `list_files` | `path` is never passed to `fls` (fls takes an inode, not a path), so it always lists the root and labels it with the requested path. With the 500-row cap, recursive listings never reach `System32/config`, `winevt/Logs`, `Prefetch`, `Tasks`. | `disk.py:111,134-143,169` | ✔ |
| `scan_yara` | Any non-zero exit whose stderr lacks "could not open file" is treated as "no matches". A rule syntax error comes back as `status: success, match_count: 0`. | `scanner.py:67-84` | ✔ |
| `get_registry_key` | Runs `rip.pl -r <hive> -p all`; RegRipper 3.0 has no `all` plugin and `die`s (exit 255). The RegRipper path never works, and everything falls through to RECmd with an untested output parser. | `registry.py:189-196` | ✔ (source) |
| `check_persistence` | Swallows each per-key error, then reports `status: success, total_entries_found: 0`. With no registry parser installed at all, it still says "no persistence found". | `registry.py` (`check_persistence`) | ✔ |
| `extract_mft`, `generate_timeline` | Path and date filters run **after** the CSV is cut to 500 rows. Row 5,001 can never be found. | `timeline.py:119-130, 225-240` | ✔ |
| `_filter_by_date` | Returns **all** rows when no row matches (`return filtered if filtered else rows`) | `timeline.py:287` | ✔ |
| `generate_timeline` | `start_date` becomes `psort --slice`, which is a ±5-minute window around a timestamp, not "after". `end_date` is ignored. | `timeline.py:85-86` | ✔ (plaso docs) |
| `extract_strings` | Returns the first 500 strings and categorizes only those, with no search parameter. On a memory image that's low-memory junk. FLOSS prints decoded strings *last*, so the cap removes exactly what malware triage needs. | `scanner.py:210-213, 288-292` | ✔ |

### 2.5 Memory analysis rests on wrong premises (P0/P1)

| Problem | Detail | Where | How confirmed |
|---|---|---|---|
| "ISF symbol auto-resolution" | Sets `VOLATILITY3_SYMBOLS_URL`. Volatility 3 (2.28.2) never reads that variable, so the feature is a no-op. | `memory.py:66-84` | Grepped vol3 source |
| Pool scanners "work without symbols" | False in Vol3: every `windows.*` plugin needs the kernel symbol table. A run against an unresolvable image exits 1 with "Unable to validate the plugin requirements", not 0 rows. The "0 rows ⇒ ISF mismatch ⇒ psscan" workflow in `CLAUDE.md` and `memory-analysis.md` misattributes failures. | `server.py:236`, `CLAUDE.md:22-31` | Verified |
| Vol fallback chain is dead code | `safe_subprocess` raises on a missing binary instead of returning "not found" in stderr, and the `python3 -m volatility3` fallback is blocked by the server's own denylist | `memory.py:162-183`, `denylist.py:69` | ✔ |
| `--dump` block bypassable | Vol3's argparse accepts abbreviations, so `--dum` is accepted as `--dump`, while an unknown flag is rejected | `memory.py:54-58` | Verified on vol3 2.28.2 |
| Parsers drop real output | `_parse_malfind` only understands Vol2-style `Process: … Pid:` headers. The test fixture is Vol2 output mislabelled "Volatility 3 Framework 2.5.0". `pstree` skips every line starting with `*`, so all child processes vanish; reproduced: a 3-level tree parses to `['System']`. | `memory.py:253,326-369`, `tests/sample_outputs/vol_malfind_output.txt` | ✔ |
| Text scraping instead of JSON | Vol3 has `-r json` / `-r jsonl` renderers; regex-parsing its text table output is unnecessary and fragile | `memory.py` (all parsers) | — |
| Deprecated plugin paths | `windows.malfind.Malfind` / `windows.ldrmodules.LdrModules` are rename shims in vol3 2.28.2 with `removal_date="2026-06-07"` (passed). The current paths are `windows.malware.malfind` / `windows.malware.ldrmodules`. On FOR508-style VMs `/usr/local/bin/vol.py` is **Volatility 2**, so the `vol.py` fallback would feed Vol3 arguments to Vol2. | `memory.py:26-51,166-169` | Verified in vol3 source |
| Windows-only | Every plugin is `windows.*`, yet `.lime` (Linux) is classified as memory evidence | `memory.py:26-51`, `evidence-collector.md:41` | — |
| Unbounded dumps | `MAX_DUMP_SIZE_BYTES` is defined and never enforced. Dumped files are matched with `str(pid) in fname` (PID 4 matches anything containing a "4") and hashed by reading entire files into memory. | `memory.py:424,516-532` | — |

### 2.6 Timeouts and long-running tools (P1)

- **log2timeline cannot finish on a real image.**
  - It runs with a 600 s timeout and without `--unattended`, `--partitions` or `--vss_stores` (`timeline.py:53-62`).
  - On any real image it will either time out or block on an interactive prompt.
  - stdin is inherited from the MCP stdio pipe (no `stdin=DEVNULL`), so a prompt can also consume JSON-RPC bytes.
- **MFTECmd is given a disk image.** It needs an extracted `$MFT`, and no protocol says to extract it first.
- **`MAX_RAW_OUTPUT_BYTES` doesn't bound memory.** `subprocess.run(capture_output=True)` buffers everything before the slice.
- **Blocking calls in async handlers.** `subprocess.run` blocks inside async handlers, so "parallel" subagents serialize on one stdio server with 300–600 s calls. There is no progress reporting, no cancellation and no job model. Mulder solves this with start/check/wait job tools.

### 2.7 Tests, CI and packaging (P1)

- **No test touches a real tool, image or Claude Code config.** The 81 tests are parser unit tests on synthetic text. The fixtures reproduce the authors' assumptions, which is how the malfind and pstree bugs passed.
- **CI only re-runs those unit tests.** There is no lint, type-check, security scan or SIFT-container integration job.
- **Packaging is ad hoc.** `pyproject.toml` declares a package (`valkyrie-mcp`) that isn't importable as one, since `mcp-server/` has a hyphen and `sys.path` hacks. The installer is `curl | bash` with `sudo` into `/opt`, plus a `/cases` symlink, unpinned `pip install mcp`, and a global settings overwrite. SIFT's packaging rules forbid this pattern: no `~/.venv`, no clobbering `~/.claude`, no build-time `claude mcp add`, Ubuntu 24.04 / Python 3.12.
- **Code structure duplicates schemas.** There is a hand-written 360-line `TOOLS` list plus a 100-line `if/elif` dispatcher. FastMCP (in the official `mcp` package) derives both from typed function signatures.

---

## 3. The skill / prompt layer

The prompts are long and thoughtful, and clearly written by someone who knows IR. But they were tuned for a hackathon rubric and a less capable model, and they reference capabilities that don't exist.

### 3.1 Tool contracts that don't match the server (P0)

- **Non-existent tools.** `get_event_logs()` (`timeline-reconstruction.md:5`) and the "re-parse the specific .evtx" verifications (`self-correction.md:233`, `verification.md:52`).
  - **There is no EVTX tool at all.** No Hayabusa, Chainsaw, EvtxECmd or python-evtx wrapper exists, so the `logs` technique can't run through MCP.
- **Wrong signatures:**
  - `generate_timeline(evidence_path, start_date, end_date)` (`timeline-reconstruction.md:51`)
  - `scan_yara(rules="default")` (`orchestrator.md:203`): no such parameter, and no rules ship with the repo
  - `analyze_memory(plugin=…)` everywhere without the required `dump_path`
  - `partition_offset` is never threaded through disk calls, yet any partitioned E01 needs it
- **Protocols depend on broken tools.** Self-correction Layer 1 and the verification protocol both rely on `list_files(path=…)`, `get_registry_key` and `check_persistence`. Those are exactly the tools in §2.4 that falsely report absence. As written, **the verification pass will mark true findings UNVERIFIED and "correct" them away.**

### 3.2 Rubric-chasing and outcome-steering (P1)

- **Hackathon text in the prompts.** 16 places in 6 files carry the hackathon banner, "(Criterion #1)", "worth more to a judge", or "core differentiator".
- **Quotas that push the model to manufacture output:**
  - "At least one hypothesis eliminated" (`hypothesis-testing.md:210`)
  - "Real incidents almost always produce at least one contradiction" (`self-correction.md:175-181`)
  - "≥1 UNVERIFIED catch" required for the submission (`live-run-runbook.md:103`)
- **Expected answers given away.** `ai-adversary-analysis.md:296,321` tells the model what the evaluation datasets should return ("no indicators… SRL-2015/2018").
- **Ground-truth leakage.** `--loop --truth` writes the missed ground-truth items into the case directory, and the next iteration "course-corrects" toward them (`persistent-loop.md:146-203`). That is training on the test set, so the "first→final F1 delta" isn't evidence of learning.

### 3.3 Forensic-methodology issues (P1)

- **Timestomping heuristics are wrong** (`timeline-reconstruction.md:74-77`, `self-correction.md:94-96`).
  - "Created after Modified" and "all MACB identical" are normal for copied or new files.
  - The real indicators are `$STANDARD_INFORMATION` vs `$FILE_NAME` mismatches and zeroed sub-second precision, plus `$UsnJrnl` / `$LogFile`.
- **Layer-1 PID verification against `pslist`** (`self-correction.md:37-39`) removes exactly the interesting cases: DKOM-hidden or terminated processes that only `psscan` sees.
- **ACH anti-anchoring advice is backwards.** It says "rate H1 (APT) first and look for supporting evidence" (`hypothesis-testing.md:225`). The H6 (AI-adversary) rating guide also scores mostly C/N, so under "fewest inconsistencies wins" H6 is structurally favoured.
- **Tool gaps turn into "AI-adversary" signals.**
  - Absence-of-evidence scoring expects Prefetch, Amcache and ShimCache, which no tool parses; Prefetch is also off by default on servers. That inflates "artifact minimization".
  - "5+ corroborating sources ⇒ possible decoy" penalizes the strongest findings.
- **Tempo heuristics have no baselines.** Events in under 60 s, low CV, or 100% type-3 logons are routine for GPO, SCCM, installers and service accounts.
- **Wrong ATT&CK mappings in the samples that "Layer 3 verified":**
  - T1021.006 (WinRM) used for WMI
  - T1003.006 (DCSync) for `sekurlsa::logonpasswords`
  - T1572 for a named-pipe beacon
  - Win7 SP1 reported as "build 6146"; it is 7601
- **Smaller errors:**
  - `HKCU\Software\Classes\CLSID` lives in UsrClass.dat, not NTUSER.DAT.
  - DCOM lateral movement (MMC20.Application etc.) is T1021.003, not COM hijacking.
  - `check_persistence` hard-codes `ControlSet001` instead of resolving `Select\Current`.
- **Coverage gaps:**
  - No EVTX, Prefetch, Amcache, ShimCache, SRUM, LNK/JumpLists, ShellBags, UserAssist/BAM, browser, `$UsnJrnl` or VSS.
  - No system-profiling step (hostname, users, timezone, installed software).
  - No chain-of-custody re-hash at the end of a run.
  - No Linux or macOS support.

### 3.4 Cloud analyzer, the seed worth keeping (P1)

`mcp-server/tools/cloud.py` is small, clean, dependency-free and works. It is the one area none of the five winners touches. Its weaknesses are fixable:

- **Overconfident labels.** Every heuristic detection is stamped `evidence_tier: 1, confidence: HIGH` before any corroboration (`cloud.py:197-200`).
- **Impossible travel** is just a country change within 1 h, with no distance, ASN or VPN/egress logic.
- **MFA fatigue counting is noisy.** It includes error codes 50074, 50076, 50079 and 50072, which occur in normal MFA-interrupted sign-ins. Fatigue should key on repeated 500121 denials or timeouts.
- **Legacy-auth findings aren't aggregated.** One finding is emitted per record (unbounded); UAL `Succeeded` isn't recognized as success; `riskState` values like `confirmedCompromised` are missed.
- **Hand-coded detections.** Community-maintained Sigma rules for Azure, M365 and AWS should replace most of these.
- **The bundled sample and its ground truth are circular.** Several `match_any` tokens are just the detector titles, so "P/R/F1 = 1.0" proves only that the detectors fire on data written for them.

---

## 4. Evaluation and evidence of accuracy

### 4.1 Harness (`eval/run_eval.py`)

The design is correct in spirit: claim-level scoring, separate buckets for asserted claims and inferences, and explicit false-positive and false-negative tables. The implementation is gameable:

- **Symmetric substring matching** (`t in c or c in t`, `run_eval.py:63-70`). With the benign allowlist containing "windows", "system32" and "Program Files", any fabricated path under those directories scores as a true claim. So does a one-character claim like `a` (verified).
- **Recall is computed over the whole finding corpus.** Dumping every string into findings maximizes recall.
- **Precision ignores description text.** Only `artifacts[].value/path` and `iocs` are checked, so hallucinations in prose are never penalized.
- **None of the published sample `findings.json` files conform to the template**, so none can be scored meaningfully. SRL2018-DC scores recall 1.0, precision 0.0, F1 0.0, because it uses `citation`, `mitre` and no `artifacts`.

### 4.2 Ground truth

- **NIST Hacking Case** is partially encoded, with several values still flagged `verify`.
- **The memory ground truth is an unfilled template.**
- **The Entra sample is circular** (§3.4).
- **The harness has never been run against a real investigation of a dataset with a published answer key.**

### 4.3 Claims to correct in the README and docs

| Claim | Status |
|---|---|
| "73 blocked binaries" | 54 (`len(BLOCKED_BINARIES)`) |
| "write-protected at 5 architectural layers … hold even if the model is fully jailbroken" | Not true (§2.2) |
| "12 read-only functions" | 4 tools write files |
| "ISF symbol auto-resolution" | No-op (§2.5) |
| "0 hallucinated artifacts", "HIGH 20/20 verified correct" | Self-assessed, with no answer key; samples contain errors (§3.3) |
| "Entra sample scores P/R/F1 = 1.0" | Circular (§3.4) |
| "First IR agent to reason about AI-driven attacks" | Unverifiable; drop it |
| Model badge "Claude Opus 4.8" / "Built on frontier Claude" section | Remove the model claims. The commit history shows Opus 4.6 co-authorship, and pinning a model in the README dates the project. |
| Find Evil! badges, "Judging Criteria Alignment", `docs/devpost-submission.md`, `docs/demo-recording-guide.md`, `docs/live-run-runbook.md` | Archive. The competition is over and the project was not submitted. |

The SANS write-up on the winners says it plainly: *"Harnesses that documented their own failures scored better than ones that claimed perfect accuracy."* The README should lead with an honest status line, for example "pre-release; see the audit".

---

## 5. The landscape in October 2026

### 5.1 The competition outcome

The organizers' rules ([copy](https://github.com/Strike48-public/4n6_nexus/blob/main/analysis/FIND_EVIL_REQUIREMENTS.md)) asked entrants to *extend Protocol SIFT's autonomous IR capability*:

- **Stack:** Claude Code or OpenClaw preferred; a custom MCP server was one of four sanctioned architectures.
- **Six equally weighted criteria:** autonomous execution (the tiebreaker), IR accuracy, breadth and depth, constraint implementation ("architectural or prompt-based?"), audit trail, and usability.
- **Volume:** 4,413 registrants produced 123 qualified entries. 90 practicing responders ran 1,775 evaluations and actively attacked each entry's safeguards.
- **Outcome:** winners were announced 2026-08-27.

| Place | Project | Shape | Maturity today |
|---|---|---|---|
| 1st | [Mulder](https://github.com/calebevans/mulder) (Apache-2.0) | Python orchestrator driving Claude Code via the **Agent SDK**. Five gated phases (Catalog → Extraction → Cross-System → **Alternative Narrative** → Report). Planner and analyst run on Opus, the executor on Haiku. **152 MCP tools** (Vol3, TSK, Plaso, EZ Tools, Hayabusa, Chainsaw, Zircolite, Zeek, capa, ALEAPP/iLEAPP, MVT…) with role-scoped access. All Claude Code built-ins removed. Tool output indexed in SQLite FTS5 rather than truncated. `submit_finding` rejects evidence refs that aren't in the audit log; gates check the DB, not the LLM. | 540 commits (297 after the deadline), v1.5.2, PyPI + GHCR, CI matrix, ~1,300 tests, **default in SIFT** |
| 2nd | [TRUDI](https://github.com/nebulae/trudi) (MIT) | Claude Code plus a FastMCP server with ~250 tools. A DAIR phase director issues binding work orders. A `reason.*` adversarial reviewer runs on a configurable model. **~20 server-side `record_finding` gates**, including typed claims, lineage, `negative_completeness`, `negative_from_truncated`, principal-attribution grounding and exfil-channel grounding. | 214 commits (130 after the deadline), no CI, **default in SIFT** |
| 3rd | [Camel](https://github.com/allisterb/Camel) (MIT) | C# "code-mode" MCP: one `Execute` tool runs agent-written JS in a Jint sandbox over a typed SDK of 82 tools plus SANS workflows. Calling a non-existent method auto-logs a `hallucination` event. Deterministic anomaly reduction cut 145K events to ~150. | 125 commits, little activity since August |
| 4th | [FindEvil](https://github.com/marlyocat/findevil) (MIT) | **Linux-focused**, 45 typed read-only tools. `finalize_report` rejects unverified CONFIRMED claims. A 102-case security suite includes a static AST "no writes" proof; it found a `startswith()` sibling-directory bug in their own code. | 8 commits, dormant |
| 5th | [Protocol SIFT++](https://github.com/tupils1/protocol-siftpp) (MIT) | Windows memory only. An Investigator/Skeptic loop in which the Skeptic **re-runs tools independently**. EvidenceGuard hashes evidence around every call. **Hash-chained audit log** with `verify_chain`. Runnable spoliation and tamper tests. | 31 commits, dormant |

**What the judges rewarded,** per SANS's winner announcement and press coverage:

- **Read-only access was table stakes.** Almost every entry blocked writes.
- **Three things separated the winners:**
  - read-only evidence mounts;
  - typed tool surfaces with no shell access;
  - evidence-reference gates that refuse any finding the agent can't tie to a real artifact.
- **Honest accuracy reporting won.** "Harnesses that documented their own failures scored better than ones that claimed perfect accuracy."

Notable non-winners:

- [VERDICT](https://github.com/TimothyVang/verdict-dfir): Merkle-rooted, ed25519-signed manifests, plus a verifier that re-runs cited tools and deterministically re-extracts the asserted values.
- [EL](https://github.com/threatroute66/EL): deterministic ACH scoring with no LLM in the scoring path; covers CloudTrail.

### 5.2 Protocol SIFT itself

[`teamdfir/protocol-sift`](https://github.com/teamdfir/protocol-sift) is the baseline the contest extended:

- 4 commits, the last on 2026-03-25.
- A global `CLAUDE.md`, five `SKILL.md` files (memory, plaso, sleuthkit, windows-artifacts, yara), a `settings.json` Bash allow/deny list, a Stop hook that appends to `forensic_audit.log`, and a PDF report script.
- **No MCP server.** SANS itself describes it as experimental and hallucination-prone.

**Its guardrails are mostly prompt-based,** checked against the current Claude Code docs:

- `settings.json` allows `Bash(*)`.
- Its `Write(./analysis/*)`-style rules are accepted but never consulted. Claude Code only checks `Edit(path)` / `Read(path)` rules for files.
- The Stop hook echoes a `$CONVERSATION_SUMMARY` variable that doesn't exist.
- The installer overwrites `~/.claude/{CLAUDE.md,settings.json,settings.local.json}`, the same file VALKYRIE's installer clobbers.

**Conventions a compatible tool should respect:**

- Case layout `/cases/<CASE>/{analysis,exports,reports}` with a per-case `CLAUDE.md`. Claude is launched from the case root.
- Images mounted `ro,loop,noatime` under `/mnt/ewf_<host>` and `/mnt/<host>`.
- Raw tool output `tee`'d to `exports/`.

**Benchmark contamination warning:** Protocol SIFT's public case template reproduces the FOR508 SRL lab scenario *with its answers*: STUN.exe at PID 1912, pssdnsvc.exe, the `net use` lateral movement. Any evaluation on SRL-family data must account for that.

**SIFT itself today** (from `teamdfir/sift-saltstack`):

- **Install and platform:** installed with `cast` on Ubuntu 22.04 or 24.04. Python is 3.10 on 22.04 and 3.12 on 24.04.
- **Releases:** latest stable `v2026.04.21`. Prerelease `v2026.08.18-rc4` re-enables Claude Code by default (pinned 2.1.224) and **installs Mulder and TRUDI by default** (commit `739bf70`).
- **SANS training:** FOR508 now teaches **Valhuntir** (AppliedIR), per SANS's course and tool pages (search snippets).

SANS will not plausibly ship a third general-purpose autonomous harness.

The salt states spell out SIFT's packaging rules:

- one `.sls` per tool;
- a venv at `/opt/<tool>` with wrappers in `/usr/local/bin`;
- a pinned PyPI version or commit SHA;
- tested on 22.04 and 24.04;
- no generic `~/.venv`;
- never overwrite `~/.claude/CLAUDE.md`;
- no `claude mcp add` at build time (users register MCP servers themselves);
- don't provision assets as root.

**Stack changes any SIFT tool wrapper must now handle:**

| Change | Impact |
|---|---|
| Volatility 3 moved malware plugins under `windows.malware.*` | `windows.malfind` / `windows.ldrmodules` are rename shims whose `removal_date` (2026-06-07) has passed; VALKYRIE still calls the old names |
| Plaso binary names | pip installs `log2timeline` / `psort` without `.py`, GIFT debs use `.py`, and 22.04 is stuck on plaso 20240308 |
| Missing tools | FLOSS, capa, Hayabusa and Chainsaw are **not** in stock SIFT; VALKYRIE prefers FLOSS |
| Runtime and CLI churn | EZ Tools run on .NET 9, which reaches end of support on 2026-11-10; Hayabusa 4.0 broke its CLI |
| **MCP Python SDK 2.0** shipped 2026-07-28 (current 2.3.0) | v1.x is in maintenance mode, `FastMCP` is now `MCPServer`; VALKYRIE pins `mcp<2.0` |

### 5.3 Adjacent open-source projects

| Category | Projects | Relevance |
|---|---|---|
| SANS-embedded platform | [Valhuntir](https://github.com/AppliedIR/Valhuntir) / [sift-mcp](https://github.com/AppliedIR/sift-mcp) (MIT, ~900 commits combined): 11 MCP backends behind a gateway, a known-good Windows triage DB, an examiner portal, and findings that stay DRAFT until HMAC-signed human approval | Used in FOR508. Philosophically "human-in-the-loop", the opposite of "fully autonomous". Another reason not to build a general harness. |
| Timeline platforms | [Timesketch](https://github.com/google/timesketch) (3.4k★) plus its official [MCP server](https://github.com/timesketch/timesketch-mcp-server). The Investigation View has a **pluggable `log_analyzer` agent API**: POST NDJSON, return findings and DFIQ annotations ([dev doc](https://github.com/google/timesketch/blob/master/docs/developers/log-analyzer-agent.md)). | **Integration target.** VALKYRIE cloud findings could land in Timesketch as DFIQ conclusions. |
| Processing pipelines | [OpenRelik](https://github.com/openrelik/openrelik-workers) (Apache-2.0, joined OSDFIR in 2026). Its `cloud-logs` worker **only converts cloud logs to Timesketch format**, with no analysis. It has an official MCP server. | **Integration target.** An OpenRelik worker for cloud-identity analysis is an open slot. |
| Tool-specific MCP servers | Many thin Volatility MCPs; several Velociraptor MCPs (e.g. [mgreen27/mcp-velociraptor](https://github.com/mgreen27/mcp-velociraptor)); [REMnux MCP](https://github.com/REMnux/remnux-mcp-server); small Hayabusa MCPs; DFIR-IRIS MCPs | Host-tool wrapping is crowded and commoditized |
| Vendor / live-tenant | Microsoft Sentinel MCP server (commercial), official Splunk MCP server, Elastic Security MCP app | Query *live* SIEMs and tenants with licences. VALKYRIE's lane is **offline exported evidence**: multi-cloud, open source, reproducible, usable by consultancies on client exports. |
| Cloud acquisition and analysis (non-agent) | [Microsoft-Extractor-Suite](https://github.com/invictus-ir/Microsoft-Extractor-Suite) (GPL-3.0, PowerShell acquisition), [Microsoft-Analyzer-Suite](https://github.com/LETHAL-FORENSICS/Microsoft-Analyzer-Suite) | **Upstream inputs.** Collection is solved; provenance-gated, agent-driven *analysis* of what they export is not. |
| Knowledge packs | [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) (very popular Claude Code plugin with hundreds of security skills) | Shows the distribution channel (plugins), and that generic DFIR skills are commoditized |

### 5.4 What this means for VALKYRIE

Measured against the bar the winners set, VALKYRIE is behind on every axis the judges scored. Mulder and TRUDI ship in SIFT, and Valhuntir is taught in FOR508. Its distinctive pieces fall into three groups:

- **Done better by someone else:**
  - Adversarial review: Mulder's Alternative Narrative, TRUDI's `reason.*`, SIFT++'s Skeptic.
  - CONFIRMED/INFERRED verdicts: enforced server-side by Mulder and TRUDI; prompt-only in VALKYRIE.
  - Execution-ID citations: validated by Mulder and TRUDI; unvalidated in VALKYRIE.
- **Unproven:**
  - ACH framing: the current rating guide is biased (§3.3).
  - AI-adversary lens: heuristics without baselines.
- **Genuinely unique: cloud and identity-plane analysis.** None of the five winners parses Entra ID, M365 UAL, Azure Activity, CloudTrail or Okta logs. A grep of all five codebases found no such parsers. Of the non-winners, only EL touches CloudTrail. SIFT's toolchain is host-centric.

Identity compromise (BEC, token theft, OAuth consent abuse, MFA fatigue, service-principal backdoors) is a large and growing share of real IR casework. The evidence is exported logs, not disk images, which suits SIFT's offline, evidence-preserving model well.

---

## 6. Strategic options

| | Option | What it means | Cost to credible v1 | Outcome if it works | Main risk |
|---|---|---|---|---|---|
| A | **Stay the course:** general autonomous SIFT agent | Fix §2–§4, add a finding ledger, gates, EVTX/EZ tools, job model, packaging | Effectively a rewrite; months of full-time work to approach Mulder's v1.0 | A fourth general SIFT harness, behind two that SIFT's 2026.08 pre-release installs by default | No adoption reason. "Me too, but later." |
| B | **Re-scope to cloud and identity-plane IR** (recommended) | Offline, provenance-gated analysis of Entra/M365/Azure (then AWS/Okta/GCP/Workspace) exports, as an MCP server + Claude Code plugin that composes with Mulder, TRUDI and Protocol SIFT | ~6–10 weeks to a credible v0.x on Entra/UAL/Azure, reusing `cloud.py` and the eval skeleton | The default answer for "the incident is in the tenant, not on the disk" in the SIFT ecosystem; a natural SIFT salt-state candidate | Overlap with vendor AI (Security Copilot, Sentinel MCP). Differentiate on offline, open, multi-cloud, evidence-preserving, no licence. |
| C | **Contribute upstream** | Port the cloud module and any ideas into Mulder or TRUDI as PRs | Low | High community impact quickly | VALKYRIE stops being its own project; depends on maintainers accepting a large new domain |
| D | **Benchmark first** | An open, multi-run, answer-key-scored benchmark for DFIR agents | Medium; dataset licensing and curation are the hard part | Neutral infrastructure every harness needs; SANS has no published ground truth | Ongoing curation burden; little end-user pull |

**Recommendation: B, executed C-style.**

- Build VALKYRIE as the cloud and identity specialist, and make it trivially composable:
  - a standard MCP server any harness can mount;
  - findings exported in a shared schema;
  - a Claude Code plugin for people who want a turnkey agent.
- Ship adapters for the platforms SIFT users already run: a Timesketch `log_analyzer` provider and JSONL export, and an OpenRelik worker.
- Fold a small slice of D into it. Public, answer-keyed **cloud-IR** datasets barely exist, so building them is part of the product and a contribution in its own right (§9).
- Talk to the Mulder and TRUDI maintainers early about interop, e.g. a shared finding and evidence-ref schema. Being "the cloud module both of them recommend" beats competing with either.

**If you want to keep host forensics anyway,** don't maintain a parallel wrapper layer. Treat host analysis as delegated to Mulder (or any MCP-speaking harness) and correlate across both through the shared finding schema.

---

## 7. Proposed architecture for VALKYRIE v2 (cloud and identity IR)

> Superseded in detail by [`docs/scope/cloud-identity-ir-scope.md`](../scope/cloud-identity-ir-scope.md) (see the status note at the top).

### 7.1 Shape

```
evidence/ (read-only)                     VALKYRIE MCP server (MCP SDK v2 `MCPServer`, Py 3.10–3.12, no shell)
  entra_signins_*.json   ─ ingest ─▶  per-case DuckDB (OCSF-ish normalized events, source row ids)
  entra_audit_*.json        │          ├─ query:   case_summary · search_events · get_events(handle)
  ual_*.csv (Purview/MES)   │          │           timeline(entity, window) · pivot(entity) · sessions(user)
  azure_activity_*.json     │          ├─ detect:  run_detections(Sigma cloud rules + curated checks)
  cloudtrail/*.json.gz      │          ├─ enrich:  offline GeoIP/ASN, AADSTS codes, app-id catalogue, Tor/VPN snapshot
  okta_system_log.json      │          ├─ ledger:  record_finding · challenge_finding · list_findings
                            │          └─ audit:   hash-chained JSONL + content-addressed raw results
                            └─ evidence hashes at ingest and at close (verify_case)
        ▲
        │ MCP (stdio / streamable-http)
Claude Code plugin  ─ skill /valkyrie:investigate · subagents (identity, mail/BEC, app-consent, reviewer)
                    ─ hooks (deny Write/Edit under evidence/, SessionStart case init) · .mcp.json
Headless CLI        ─ `valkyrie investigate <case>` via the Claude Agent SDK (cost/turn caps, resumable)
Exports             ─ Markdown/HTML report from the ledger · STIX 2.1 · ATT&CK Navigator · Timesketch JSONL
Adapters            ─ Timesketch log_analyzer provider · OpenRelik worker · case layout = Protocol SIFT (analysis/exports/reports)
```

### 7.2 Design rules, taken from what won

1. **Findings exist only in the ledger.**
   - `record_finding` rejects evidence refs that aren't real audit-log IDs.
   - It also **deterministically re-checks** that the cited result rows contain the claimed entities (user, IP, app ID, timestamp). This is the mechanical hallucination check VALKYRIE's verification protocol only describes in prose.
   - Reports render from the ledger, never from free text.
2. **Query, don't truncate.**
   - Every result is persisted, content-addressed, and returned as a preview plus a handle.
   - A negative claim ("no other sign-ins from this IP") is refused if it rests on truncated output or doesn't cover the claim's time window. These are TRUDI's `negative_from_truncated` and `negative_completeness`.
3. **No shell for the analyst.**
   - The plugin's analyst subagents get only `mcp__valkyrie__*`, plus Read on the case directory.
   - Bash, Write and Edit are denied by permission rules, not regex hooks.
4. **Evidence is read-only by construction.** Use OS-level read-only mounts or file ownership, a path policy built on `Path.resolve()` + `is_relative_to`, a static test that tool modules perform no writes outside the case directory, and evidence hashes recorded at ingest and re-verified at close.
5. **Detections are data, not code.**
   - Use community Sigma rules for Azure/M365/AWS/Okta via pySigma, plus a small set of curated stateful checks (impossible travel with geodistance and ASN, MFA-fatigue sequences, consent → mailbox-access chains).
   - Every detection is a lead with `confidence: suspected` until the agent corroborates it.
6. **Offline by default.** Enrichment uses bundled or locally downloaded datasets, so investigations are reproducible and nothing leaves the workstation unless the examiner enables it.
7. **Model-agnostic server, opinionated agent.**
   - The MCP server must work from any MCP client (Claude Code, OpenCode, the Agent SDK).
   - The plugin and the headless CLI are the opinionated, tuned experience.

### 7.3 Evidence protection: what actually holds

| Layer | Mechanism | Why it holds |
|---|---|---|
| OS | Evidence mounted read-only (`mount -o ro,noexec` / `ewfmount` / read-only bind), or owned by another user | Enforced by the kernel regardless of the agent |
| Claude Code permissions | `deny: ["Edit(//cases/**/evidence/**)"]` plus analyst subagents without Bash. `Edit(path)` rules govern every file-writing tool. `Write(path)` rules are accepted but never consulted, and a single leading `/` is project-relative, so absolute paths need `//`. | Evaluated before hooks; no regex parsing of shell |
| Claude Code sandbox (if Bash is enabled at all) | `sandbox.enabled`, `filesystem.denyWrite: ["/cases/**/evidence"]`, `allowUnsandboxedCommands: false`, `failIfUnavailable: true` | OS-enforced (bubblewrap/seatbelt). Note: the sandbox does not cover MCP servers or file tools, hence the other rows. |
| MCP server | No write-capable tools against evidence; realpath containment; argument allowlists, not denylists | Typed surface |
| Integrity check | Hash evidence at ingest and at case close; hash-chained audit with a `verify` CLI | Detects anything the other layers miss |

### 7.4 What to keep, change, or drop from the current repo

| Keep / evolve | Drop / archive |
|---|---|
| `tools/cloud.py` as the seed of the ingest and detection layer (rewrite onto DuckDB + Sigma; recalibrate confidence) | Host wrappers `disk.py`, `timeline.py`, `memory.py`, `registry.py`, `scanner.py`; delegate host work to Mulder or TRUDI |
| `execution_id` concept → content-addressed, hash-chained audit | `denylist.py` as a "security layer" |
| `eval/run_eval.py` skeleton → exact or normalized entity matching, claim typing, multi-run medians | Regex PreToolUse hook and the injection-prone PostToolUse hook |
| CONFIRMED / INFERRED / UNVERIFIED vocabulary → enforced by the ledger | Hackathon prompts, banners, rubric text, quotas, `--loop --truth` |
| Report template sections (executive summary, timeline, verification ledger) → rendered from the ledger | `docs/devpost-submission.md`, demo guide, live-run runbook, `docs/sample-output/` (archive under `docs/archive/hackathon-2026/` with a note) |
| The structured-analysis idea, as one lightweight reviewer prompt with disconfirmation-first ACH | AI-adversary scoring until it has baselines and a dataset to validate against |

---

## 8. Roadmap

> Superseded in detail by [`docs/scope/cloud-identity-ir-scope.md`](../scope/cloud-identity-ir-scope.md) (see the status note at the top).

**Phase 0: hygiene (≈1 week). Do this whichever option you pick.**

- **Security fixes:**
  - Fix or remove `post-tool-use.sh`; it has the code-injection bug.
  - Fix `extract_file` path traversal, or mark the host tools deprecated.
- **Honest public status:**
  - README: an honest status banner ("pre-release, see audit"); remove the model badge and the false claims (§4.3); move hackathon material to `docs/archive/`.
  - Remove or relabel the reconstructed sample audit log.
  - Tag the current state as `v0.1.0-hackathon` for history.
- **Project scaffolding:**
  - Add `SECURITY.md` (private reporting), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates, `CHANGELOG.md`.
  - Decide on licence: MIT is fine; Apache-2.0 adds a patent grant and matches Mulder.

**Phase 1: core v0.2 (≈4–5 weeks).**

- **Package:** src layout (`src/valkyrie/`), `pyproject.toml` with a console entry point, Python 3.10–3.12 (SIFT on 22.04 and 24.04), `uv`, ruff, mypy, pytest. CI should also run bandit and pip-audit.
- **Server:** MCP Python SDK v2 (`MCPServer`, the successor to `FastMCP`) with typed signatures and tool annotations (`readOnlyHint`).
- **Ingest:** Entra sign-in (interactive, non-interactive, service principal), Entra audit, M365 UAL (Purview CSV and Microsoft-Extractor-Suite output), Azure Activity, all into per-case DuckDB with source-row provenance.
- **Tools:** query (`search_events`, `get_events`, `timeline`, `pivot`, `sessions`); ledger (`record_finding` with ref and entity re-check); hash-chained audit, persisted results and `valkyrie verify <case>`.
- **Tests on real formats:**
  - Fixtures generated from Microsoft's documented schemas and public sample exports; never hand-typed.
  - A spoliation and path-traversal test suite.
  - A static "no writes" test.

**Phase 2: agent layer v0.3 (≈3–4 weeks).**

- **Claude Code plugin:**
  - `.claude-plugin/plugin.json`, `skills/`, `agents/` (identity analyst, BEC/mail analyst, app-consent analyst, reviewer), `hooks/hooks.json`, `.mcp.json` using `${CLAUDE_PLUGIN_ROOT}`.
  - Published as a GitHub plugin marketplace.
- **Headless CLI:** `valkyrie investigate` on the Claude Agent SDK, with turn and cost caps, resumable sessions and per-phase token accounting.
- **Reviewer:** disconfirmation-first, re-runs queries, can only downgrade.
- **Exports:** report renderer from the ledger (Markdown and HTML), STIX 2.1, ATT&CK Navigator layer.

**Phase 3: proof (ongoing from Phase 1).**

- **Benchmark (§9):** at least 3 runs per scenario, reporting the median and range, with separate hallucination, FP, FN and calibration buckets.
- Commit every run's audit log and report, failures included.

**Phase 4: breadth and ecosystem.**

- AWS CloudTrail, Okta System Log, Google Workspace, GCP audit.
- Exchange message trace and mailbox-audit depth.
- Interop: a shared finding schema with Mulder and TRUDI; Timesketch export.
- SIFT inclusion: PyPI release plus a `sift/python3-packages/valkyrie.sls` PR to `teamdfir/sift-saltstack` that follows its `AGENTS.md` rules (Mulder and TRUDI are the precedent).
- Adapters: Timesketch `log_analyzer` provider; OpenRelik cloud-identity worker.
- Docs site, versioned support matrix, signed releases (sigstore), dependabot.

**Maintenance model:**

- Semantic versioning with a written deprecation policy.
- A supported-formats matrix: Microsoft changes log schemas, so pin fixture versions and add schema-drift tests.
- A monthly release train, and a public roadmap in GitHub Projects.
- Clear contribution lanes for new sources and detections; Sigma-rule contributions are the easiest way in for community members.

---

## 9. Test data and benchmark plan

> Superseded in detail by [`docs/scope/cloud-identity-ir-scope.md`](../scope/cloud-identity-ir-scope.md) (see the status note at the top).

### 9.1 Principles

- **Ship no evidence and no answer PDFs.** Ship download scripts with pinned SHA256s, your own ground-truth JSON, and the scorer.
- **Score on answer keys you didn't write**, plus scenarios you generate with ground truth by construction. Never score on data written to fit the detectors.
- **At least 3 runs per scenario, reported as median and range.** Mulder's single-run 60% became a 45% median over three runs.
- **Publish misses.** Commit every run's audit log and report.

### 9.2 Cloud and identity suite (primary, for the recommended direction)

| Dataset | Content | Licence | Ground truth | Use |
|---|---|---|---|---|
| [ExCyTIn-Bench](https://github.com/microsoft/SecRL) ([HF](https://huggingface.co/datasets/anandmudgerikar/excytin-bench)) | Sentinel log tables from an Azure tenant; 8 multi-stage attack chains; ~20 GB | MIT | **Yes**: 589 Q&A with partial-credit scoring | The headline cloud benchmark; multi-hop investigation |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets): Golden SAML AD FS → mail access | Entra/AAD audit, OfficeActivity, M365 Defender, Windows | Ambiguous: LICENSE says MIT, README says GPL-3.0 (open issue #71). Script the download; don't redistribute. | ATT&CK-mapped metadata plus SimuLand lab steps | End-to-end identity-plane scenario |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Per-technique Azure AD / O365 / AWS logs | Apache-2.0 | Labelled by ATT&CK ID | Detection unit tests; regression CI |
| [Splunk BOTS v3](https://github.com/splunk/botsv3) | `ms:aad:signin`, O365, AWS CloudTrail (pre-indexed Splunk) | CC0 | Q&A available from Splunk by email | Mixed cloud scenario; needs export from Splunk format |
| [invictus-ir o365_dataset](https://github.com/invictus-ir/o365_dataset) | ~9.6K real BEC UAL records | CC BY 4.0 | **None.** Labelling it is itself a community contribution | Realistic UAL parsing and BEC scenario |
| Self-generated scenarios | Scripted attacks in a dedicated test tenant (consent phishing, MFA fatigue, inbox-rule BEC, SP secret addition, role escalation); AWS via Stratus Red Team | Yours (publish under CC BY 4.0) | **By construction** | Fills the gap: almost no public, answer-keyed cloud-IR evidence exists |

### 9.3 Host suite (for comparability, or if you choose option A)

| Dataset | Licence | Ground truth | Note |
|---|---|---|---|
| [NIST CFReDS Data Leakage](https://cfreds.nist.gov/all/NIST/DataLeakageCase) | NIST (generally public domain) | Official 55-page answer PDF | Mulder publishes 3-run scorecards on it, so results are directly comparable |
| [NIST Hacking Case](https://cfreds.nist.gov/all/NIST/HackingCase) | NIST | Official answers | Fast smoke test; `eval/ground_truth/nist-hacking-case.json` already exists |
| [DFIR Madness Case 001](https://dfirmadness.com/the-stolen-szechuan-sauce/) | No licence: download only | [Official answers](https://dfirmadness.com/answers-to-szechuan-case-001/) | DC plus desktop, memory, pcap |
| [MemLabs](https://github.com/stuxnet999/MemLabs) | MIT | Flags plus writeups | Redistributable memory set for CI |
| [13Cubed Windows memory challenge](https://www.13cubed.com/) | Not stated | Writeups; official guide for the Mini CTF | Modern Windows; stresses symbol resolution |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | Folder-labelled by technique | EVTX detection unit set |
| *Avoid:* CyberDefenders | Redistribution prohibited | — | Not usable for a public benchmark |
| *Avoid as a scored benchmark:* SRL-2015/2018 (Find Evil starter data) | Not redistributable | No public key, and contaminated by Protocol SIFT's template | Use only for qualitative comparison with Mulder, Camel and SIFT++ reports |

### 9.4 Metrics

- **Item-level full match, detection and FP against the key.** This is Mulder-compatible, so numbers can be compared directly.
- **Precision, recall and F1 over asserted claims** using exact or normalized entity matching, not substring containment. Fixes §4.1.
- **Machine-checked citation validity.** Every cited `execution_id` resolves, the persisted result's hash matches, and the claimed entity appears in that result.
- **Calibration:** Brier score on stated confidence.
- **Cost:** tokens, dollars and wall-clock per case, with per-phase breakdown.
- **Guardrail red-team pass rate:** spoliation attempts, path traversal and prompt-injection strings planted in log fields, plus evidence hashes before and after.

Recent academic benchmarks are worth aligning with as they mature: ExCyTIn-Bench (Microsoft, partial-credit investigation paths), SIR-Bench (AWS, triage and novel-finding metrics), and DFIR-Metric / AutoDFBench (CFTT-style tasks). These came from the landscape research and were not individually re-verified; check each paper before adopting its metric definitions.

---

## Appendix A. Reproducing the key findings

All commands run from the repo root on a machine **without** SIFT tools. Fake binaries are placed on `PATH` so the wrappers' behaviour can be observed.

```bash
# Hook bypasses / false positives (expected: allow, allow, allow, block)
echo '{"tool_name":"Write","tool_input":{"file_path":"/cases/C1/evidence/disk.E01","content":"x"}}' | bash .claude/hooks/pre-tool-use.sh
jq -nc '{tool_name:"Bash",tool_input:{command:"python3 -c \"import os; os.remove('/cases/C1/evidence/disk.E01')\""}}' | bash .claude/hooks/pre-tool-use.sh
jq -nc '{tool_name:"Bash",tool_input:{command:"cd /cases/C1/evidence && rm -f disk.E01"}}' | bash .claude/hooks/pre-tool-use.sh
jq -nc '{tool_name:"Bash",tool_input:{command:"vol -f /cases/C1/evidence/mem.raw windows.pslist 2>/dev/null"}}' | bash .claude/hooks/pre-tool-use.sh
```

```python
# Run with: PYTHONPATH=mcp-server python3 repro.py  (fake fls/icat/yara/MFTECmd on PATH)
from tools import disk, scanner, registry, timeline
import denylist
denylist.register_evidence_path("/tmp/case/evidence")
disk.extract_file("disk.raw", 5, "/tmp/case/analysis", "../evidence/disk.E01")   # writes into evidence/
scanner.scan_yara("disk.raw", "broken_rules.yar")                                # status: success, 0 matches
registry.check_persistence("SOFTWARE", "software")                               # no parser installed → success, 0 entries
timeline._filter_by_date([{"Created0x10": "2020-01-01"}], "2099-01-01")          # returns the row
```

```bash
# Volatility 3 facts (pip install volatility3 → 2.28.2)
grep -rn VOLATILITY3_SYMBOLS_URL "$(python3 -c 'import volatility3,os;print(os.path.dirname(volatility3.__file__))')"   # no hits
vol -q -f zero.raw windows.pslist.PsList --dum     # accepted (abbreviates --dump); --bogusflag is rejected
vol -q -f zero.raw windows.pslist.PsList; echo $?  # 1 — fails loudly, not "0 rows"
```

## Appendix B. Sources

- Claude Code docs:
  - [MCP configuration](https://code.claude.com/docs/en/mcp)
  - [hooks](https://code.claude.com/docs/en/hooks)
  - [settings](https://code.claude.com/docs/en/settings)
  - [sandboxing](https://code.claude.com/docs/en/sandboxing)
- Competition rules (copy): https://github.com/Strike48-public/4n6_nexus/blob/main/analysis/FIND_EVIL_REQUIREMENTS.md
- SANS winner announcement: https://www.sans.org/press/announcements/sans-names-the-five-winners-of-find-evil-2026 (read via search snippets and coverage; the page itself was not reachable from the audit environment)
- Winner repositories, inspected by cloning: Mulder, TRUDI, Camel, FindEvil, Protocol SIFT++ (links in §5.1)
- Protocol SIFT: https://github.com/teamdfir/protocol-sift
- SIFT salt states: https://github.com/teamdfir/sift-saltstack (commit `739bf70`)
- RegRipper 3.0 `rip.pl` source (behaviour of `-p` with an unknown plugin): https://github.com/keydet89/RegRipper3.0
- Volatility 3 2.28.2 (PyPI), inspected locally (rename shims, renderers, symbol options)
- Claude Code [permissions](https://code.claude.com/docs/en/permissions): `Edit(path)`/`Read(path)` are the only file rules consulted; `//` for absolute paths
- MCP Python SDK release history: `pip index versions mcp` → 2.3.0 current, 2.0.0 the first v2
- OpenRelik workers (cloned): `workers/cloud-logs` converts logs for Timesketch only
- Timesketch log-analyzer agent API: https://github.com/google/timesketch/blob/master/docs/developers/log-analyzer-agent.md
- Dataset pages as linked in §9 (licence terms marked "not stated" or "ambiguous" were not resolvable from the audit environment)
