# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project will follow
[Semantic Versioning](https://semver.org/) from its first release.

## [Unreleased]

Phase 0 (hygiene) of the re-scope described in `docs/audit/2026-10-project-audit.md`, two rounds of adversarial
review of that work, and the cloud & identity-plane scope (`docs/scope/cloud-identity-ir-scope.md`).

### Added
- **`valkyrie-ir`, the new command-line toolkit (`src/valkyrie_ir/`), with SendGrid as its first source**
  (0.2.0.dev1). It provides:
  - `case init`: case layout and manifest;
  - an evidence write guard that resolves symlinks and checks hard links on every output path;
  - a hash-chained audit log with `verify`;
  - `intake` of Email Activity CSV exports (plain, `.gz` or `.zip`) and Stats API JSON. Every file is hashed before
    parsing, every record keeps its ordinal, record id and a hash of its verbatim values, and unparseable records
    are stored with their record numbers, not dropped;
  - `sendgrid inspect`, which shows the column mapping without reading values;
  - `sendgrid report`, which writes Markdown, JSON and CSV. Its coverage section covers the export cap, which end
    of the requested window is missing, empty minutes, field population by event type and time-zone assumptions.
    The report also covers:
    - cross-export de-duplication;
    - the timeline with citations to source records;
    - originating IPs, send requests, senders, subjects, link domains, recipient domains and outcomes;
    - Stats reconciliation;
    - "what we cannot see".

  Outputs contain no recipient addresses, attacker-controlled strings are escaped, and CSV cells are protected
  against formula injection. See `docs/sendgrid-triage.md`.
- **Targeting analysis in the SendGrid report** (offline, heuristic where labelled): recipient domain types
  (consumer, ISP, education, government, military, organisation), organisations targeted, countries from ccTLDs and
  national mailbox providers, mail hosting from recorded MX hosts, campaigns (same sender and normalised subject,
  with per-recipient personalisation folded into placeholders), subject scripts and a heuristic language guess,
  language-by-country locales, and trends (concentration, outcomes per recipient, personalisation, senders in the
  recipient's own domain, repeat recipients, earliest sends). Reference tables live in `src/valkyrie_ir/knowledge/`
  with their compile date. Full tables are written as CSV.
- `sendgrid recipients --include-personal-data`: the only command that writes recipient addresses, to an owner-only
  `analysis/valkyrie/restricted/` folder (all recipients, clickers, campaign-by-recipient, earliest and repeat
  recipients), hashed into the audit log.
- Model-assisted enrichment, kept apart from the evidence: `sendgrid enrich-export` writes questions (organisation
  domains and campaign subjects, no recipient addresses); the Claude Code skill `sendgrid-enrich` or
  `sendgrid enrich-run` fills them (Anthropic, OpenAI, Gemini, or a local OpenAI-compatible server such as Ollama;
  keys from the environment only; hosted APIs need `--allow-external`; every request and response kept in a
  transcript); `sendgrid enrich-import` validates answers against the export and fixed sector and intent
  vocabularies, hashes them and stores their provenance. The report shows them in a section labelled
  "model-generated, unverified". The API request formats were tested against a simulated server, not the live
  APIs.
- An adversarial review (four reviewers, each finding reproduced by an independent verifier) produced 48 findings,
  all fixed before release with regression tests. The main fixes:
  - an export intaken twice (for example as a zip and as its unzipped CSV) no longer erases its own records from
    the analysis;
  - zip intake is all-or-nothing and can be retried;
  - coverage edges are judged on send events;
  - gaps between slices and time no export asked for are reported;
  - repeated Stats API pulls are never summed;
  - records swallowed by an unclosed quote stop the intake;
  - a data row in place of a header is refused;
  - redaction happens before grouping;
  - absent columns read "not in this export", never zero;
  - verify re-derives every stored record and checks the manifest against the audit log;
  - new commands `evidence annotate` and `show`;
  - output order is reproducible.
- Research: a SaaS export use-case survey (`docs/research/2026-10/saas-export-use-cases.md` and `saas-export.*`),
  SendGrid evidence notes, and a DuckDB scale benchmark.

### Changed
- Roadmap: SendGrid support moved ahead of the Entra/M365 parsers (decided 2026-10-09). The MVP moves back about
  four weeks (`docs/scope/cloud-identity-ir-scope.md` §12). The project keeps the name VALKYRIE, with PyPI
  distribution `valkyrie-ir`.
- `pyproject.toml`: version 0.2.0.dev1; adds the `valkyrie-ir` console script and the `duckdb` dependency.

### Security
- **PostToolUse hook replaced.** The old shell hook spliced tool input into a `python3 -c` string, which allowed
  code execution from crafted tool input and silently dropped entries containing quotes. It also hashed a
  non-existent field (`tool_output`). The new `post_tool_use.py`:
  - handles all data as JSON and hashes `tool_response`;
  - writes ASCII-only, hash-chained entries to `logs/claude-tool-calls.jsonl`, using binary I/O under a lock;
  - finds the previous entry by searching backwards with no length limit (a 64 KiB text-mode window used to stop
    logging after a large non-ASCII entry);
  - also logs `PostToolUseFailure` and `PermissionDenied` events;
  - reports a failed write (exit 2 plus a `systemMessage`) instead of losing the entry silently;
  - refuses to write through a symlink or hard link at the log path, or into evidence through a symlinked
    `logs/` directory;
  - provides `--verify`, `--head` and `--expect-head COUNT HASH` (which give up after 30 s if an append holds
    the lock). The chain has no key, so entries cut from the end are detected only against a head recorded
    outside the agent's reach.
- **PreToolUse hook replaced.** The old hook inspected only Bash, used an unsupported output format, missed common
  destructive forms, and blocked read-only commands containing `2>/dev/null`. The new `pre_tool_use.py`:
  - covers Write, Edit, MultiEdit and NotebookEdit, and uses the documented `permissionDecision` contract;
  - never answers "allow", and answers "ask" on an internal error or any command it cannot parse;
  - parses every command with a quote-aware lexer: newlines and here-documents, compound commands and one-line
    `function`/`coproc` bodies, variables and `${...}` expansions (including `${NAME:-...}` defaults, `%`/`%%`
    suffix removal and command substitutions inside them), command substitutions inside arithmetic, and ANSI-C
    `$'...'` quoting;
  - treats tree-wide writes on a directory that *contains* evidence as risky, as well as writes into it;
  - understands compressor and extractor modes, output-file options, `find -exec`/`-execdir` with `{}`, mount
    options (the last `ro`/`rw` wins; a read-write remount over evidence asks) and the redirections `>|`, `>&`
    and `<>`;
  - matches globs on disk, with Bash's bracket syntax, within a fixed budget (1 s, 20,000 entries). A pattern over
    budget is treated as known only at run time. Literal targets are judged before any glob is walked;
  - budgets each Bash command at 5 s, checking the clock while it lexes, expands and analyses the command. Out of
    time, it answers with the strongest decision found so far, or "ask", because Claude Code does not block a
    call whose hook timed out;
  - asks when a write target known only at run time may be relative to a working directory inside or above
    evidence.

  It remains defense in depth, not a boundary (see SECURITY.md).
- `extract_file` rejected neither path separators nor `..` in `output_name`, so it could write into the evidence
  directory. It now accepts plain file names only, checks the final path, and never overwrites an existing file.
- `check_write_path` now uses `realpath`, defeating symlink escapes, and compares by path components, so
  `evidence2/` no longer matches `evidence/`.
- `generate_timeline` and `extract_mft` check every output file, not just the directory, and create files with
  `O_NOFOLLOW`, so a planted symlink cannot redirect a write into evidence.
- Volatility arguments that write files are blocked including abbreviations (`--dum` for `--dump`). Each plugin
  now accepts only its own allowlisted arguments, which also closes `--log` and `--plugin-dirs`. Each run gets a
  fresh `-o` temporary directory.
- `safe_subprocess` no longer lets tools inherit the MCP server's stdin (the JSON-RPC pipe).
- The `/investigate` skill's `allowed-tools` no longer pre-approve bare `Bash` or `Write`. A skill's
  `allowed-tools` grant approvals for the whole turn.
- **Installer permissions.** The installer:
  - no longer pre-approves `python3 -c`, `vol`, `find -name` or other commands that can write files;
  - no longer overwrites `~/.claude/settings.local.json`;
  - adds `Edit(//cases/**/evidence/**)` deny rules, plus rules for the resolved real paths.

### Fixed
- **`valkyrie-ir` intake and case integrity (adversarial re-check, 2026-10-09).** Each fix has a regression test in
  `tests/test_valkyrie_ir_intake.py`:
  - implausible timestamps (before 2009-01-01 or more than two days after the intake, for example `1970-01-01`,
    `0001-01-01` or a year outside Python's range) no longer crash intake or reach `ts_utc`. They are kept in
    `ts_raw`, counted as `ts_implausible` in the manifest and warned about;
  - a click URL with an invalid UTF-8 percent escape in its host (`%FF`) no longer aborts the whole intake: the host
    is kept as written;
  - zip files: a member that is not the requested source or cannot be parsed with the options given (a README, a
    bounces CSV, Stats JSON in an activity intake, another delimiter or encoding) is recorded as not parsed with the
    reason, and the other members are parsed. Intaking the zip again with other options parses only those members.
    Member sniffing honours `--delimiter` and `--encoding`. Encrypted and Deflate64 zips are refused with exit 3 and
    no traceback. Partial extractions left by an interrupted run are removed;
  - line accounting is exact: consecutive blank lines, CR-only blank lines and rejected records that span lines are
    accounted for, blank lines inside quoted values are no longer counted twice, and UTF-16 files are counted on
    decoded text (little-endian files intake; big-endian files are refused with a clear message instead of storing 0
    records). Lines inside values that look like separate records (records merged by an unclosed quote, including
    runs that close again and parse as one record) stop the intake unless accepted. Rejected records are numbered
    by physical line (header = line 1). An accepted file records `records_upper_bound` for the export-cap check;
  - `--ts-format` is tried before the built-in formats, so `%p` (AM/PM) and `%z` formats parse;
  - files re-saved by Excel: `--encoding cp1252` is accepted, a header that is not valid UTF-8 suggests it, and a
    file whose records are not valid UTF-8 is refused (nothing stored) unless `--encoding` is given, instead of
    storing every such record as rejected;
  - a multi-file intake commits and audits each file before reading the next, so a later failure leaves earlier
    files recorded (verify accepts them) and re-running the same command skips them. SIGTERM and SIGHUP are handled
    like Ctrl-C (exit 143 and 129). Store rows left by a killed intake are removed, and recorded, by the next intake.
    The new `valkyrie-ir case repair` (with `--dry-run`) recovers a case whose `case.json` was written but not
    recorded (kill -9, power loss): it restores the last recorded version, kept in `logs/manifests/`, when the
    difference is what an interrupted intake leaves, and refuses anything else;
  - paths inside the case are recorded relative to the case directory, so verify on a copied or moved case checks
    the copy's files, and the copy refuses a hand-edited `case.json`;
  - `evidence annotate` on a zip container applies the change to its members;
  - a day, scope and metric repeated inside one Stats API file is no longer added up: the store keeps the highest
    value and the manifest lists every value (`stats_repeats`, `stats_values_read`). Stats values outside the 64-bit
    range and deeply nested JSON give a clear error, and stats rows are inserted in a transaction;
  - weekly or monthly Stats API files are detected from the date steps when `--aggregated-by` is not given; a
    single-date file gets a note, and `evidence annotate --aggregated-by` corrects it afterwards;
  - an unexpected error prints one line and exits with the new code 4 (`VALKYRIE_DEBUG=1` prints the traceback),
    instead of a traceback with exit 1, which means "done, needs attention".
- **Installer:**
  - registers the MCP server in `.mcp.json`, which Claude Code reads (settings files cannot declare MCP servers),
    and passes `VALKYRIE_CASE_DIR` and `VALKYRIE_EVIDENCE_PATH` through to it;
  - writes hooks in the documented schema, with quoted paths, including the `PostToolUseFailure` and
    `PermissionDenied` events;
  - installs by `git clone`, so re-running it updates an install safely, and explains a checkout git refuses to
    use (another owner), an unreachable origin, and uncommitted changes in the source checkout;
  - makes the `/investigate` skill discoverable via `.claude/skills/investigate`.
  - recognises analyzeMFT 3.x's `analyzemft` command as well as 2.x's `analyzeMFT.py`.
- **MCP audit log (`logs/tool-execution.jsonl`):**
  - entries are hash-chained (`prev_hash`, `entry_hash`), with the same scheme as the hook log, and checked with
    `python3 mcp-server/audit_verify.py <log>` (also `--head` and `--expect-head`);
  - runs that time out, or whose binary is missing or not executable, are logged with `exit_code: null` and an
    error, and the error response carries their `execution_id`;
  - if an entry cannot be written, the tool call fails instead of only logging a warning;
  - the log and `logs/raw/` copies are never written inside evidence, or through a symlink or hard link;
  - a missing Volatility 3 binary is audited like any other missing binary.
- **What an audit hash covers:**
  - For a tool's stdout, the hash covers the raw bytes, which are kept under `logs/raw/<execution_id>.out`.
    Only the first 50 MB are kept and hashed; the entry is then marked `truncated`.
  - Tools whose real output is a file record that file's hash:
    - `extract_file` keeps no copy;
    - `generate_timeline` and `extract_mft` CSVs are copied to `logs/raw/` only if they are 50 MB or smaller;
    - the plaso store is never copied.
  - The registry tools keep RECmd's JSON as `logs/raw/<execution_id>.recmd.json`.
  - `analyze_cloud_logs` keeps its complete result, before citations and the 500-finding response cap, and says
    so in `output_note`.
- **Silent false negatives in the legacy tools:**
  - `list_files` now honors `path`, normalizes Windows-style paths (backslashes, drive letters), and flags
    reallocated entries. A listing cut off at the 50 MB output cap is an error when filtering by `path`, and a
    warning otherwise;
  - YARA errors are reported as errors instead of "0 matches";
  - MFT and timeline filters run before truncation;
  - date filters that match nothing return nothing;
  - string categories are computed over all strings, not just the first 500, and de-duplicated with totals;
  - the version-number filter in `extract_strings` no longer drops real IP addresses that follow `-v` or words
    such as "conversion";
  - a FLOSS failure, and a failed UTF-16LE strings pass, are reported instead of being dropped silently.
- **Registry (`get_registry_key`, `check_persistence`):**
  - uses RECmd's JSON output instead of RegRipper with a non-existent `-p all` plugin. RECmd always exits 0, so
    success is judged by its output. Fixtures are captured from real RECmd runs;
  - passes every RECmd option value attached to its option (`--kn=<key>`) and the hive path as an absolute path.
    RECmd's command-line parser expanded a separate argument starting with `@` as a response file, so a key path
    such as `...\Run\@/path` could inject `--saveTo <file>` and write registry data to any file, bypassing the
    evidence write guard. A RECmd wrapper script that splits its arguments at spaces again (such as SIFT's
    `dotnet RECmd.dll ${*}` wrapper) gets no value containing whitespace; set `VALKYRIE_RECMD` to `RECmd.dll`;
  - separates "key absent" (`key_present: false`) from an error. `absence_reliable` is false when the parent key
    is missing, when the hive is dirty and was parsed without all its transaction logs (such reads carry
    `hive_integrity_warnings`), or when the path has a `/` below the top level or a key name with leading or
    trailing whitespace, which RECmd matches literally;
  - rejects key paths that can never exist offline (`HKLM:`, `Registry::`, `Computer\HKEY_...`, `ROOT\...`,
    empty segments), and reports when the last path segment is actually a value of the parent key, compared
    case-insensitively (`parent_has_value_named`);
  - takes `value_name` (an empty one is an error; one with stray whitespace that matches nothing sets
    `value_absence_reliable: false`), resolves the control set from `Select\Current`, and caps
    recursive listings at 500 keys with the full count;
  - `check_persistence` fails instead of reporting "no persistence" when no key could be read or the resolved
    control set is missing, marks unreadable locations `found: null`, and first checks that the hive matches
    `hive_type`;
  - creates the kept RECmd JSON without following symlinks.
- **Memory analysis:**
  - uses Volatility 3's JSON renderer instead of regex-scraping text tables, which silently dropped malfind output
    and pstree child processes;
  - uses the current `windows.malware.*` plugin paths;
  - no longer falls back to `vol.py`, which is Volatility 2 on some SIFT VMs;
  - `dump_process_memory` reports the files a run actually created, with their SHA-256.
- **Timeline generation:**
  - runs log2timeline unattended over all partitions and volumes;
  - reuses an existing plaso store only when its sidecar file shows it was built from the same input and
    completed;
  - applies date ranges as a psort `DATETIME()` filter, as inclusive whole UTC days (previously `--slice`, a
    ±5-minute window);
  - accepts pip-style (`log2timeline`) and deb-style (`log2timeline.py`) binary names;
  - uses realistic, configurable timeouts.
- **MFT parsing (`extract_mft`):**
  - refuses input that does not start with the `FILE` signature before any parser runs (extract `$MFT` with
    `extract_file` first);
  - judges MFTECmd by its CSV, since it exits 0 on failure;
  - does not fall back to analyzeMFT after MFTECmd's "Unknown file type!";
  - reports analyzeMFT failures that it catches and exits 0 on. analyzeMFT 3.1.x is run with `--verbose`: it
    reports a failed read of the `$MFT` ("Error reading record", after which it stops and writes a partial CSV)
    only as a warning, which it otherwise hides;
  - passes the `$MFT`, source and output paths to MFTECmd, analyzeMFT, log2timeline and psort as absolute paths.
    MFTECmd's command-line parser expanded an argument starting with `@` as a response file, so a relative path
    such as `@r` let a file `r` add options such as `--json <dir>` and write output into any directory, bypassing
    the evidence write guard.
- **`valkyrie-ir sendgrid report` (adversarial re-check, 2026-10-09):**
  - one placeholder or implausible timestamp (for example `9999999999` or `0001-01-01`) no longer produces a
    100 MB report, a memory error or a silently skipped missing-slice check. Times before 2009 or two days or more
    after intake no longer set spans, edges, gap checks or series, and are listed with their record numbers in §3
    and `implausible_timestamps.csv`. The hourly and minute series are zero-filled over at most 400 days. The
    Markdown shows at most 168 hours (then days; `daily.csv` is new). Minute-gap checks are computed from the
    records, so they run over any span instead of being skipped;
  - the global Stats comparison no longer counts a message twice when one export has a subuser column and an
    overlapping one has not;
  - exports without a `message_id` column make the Stats comparison "not evaluable" instead of "the exports hold
    0". Exports without an event column or without send events make it a lower bound ("at least N"), and the
    time they cover is reported as not evaluable instead of as a missing slice;
  - metrics that need an absent column are `n/a` in the Markdown, `null` in the JSON and empty under a header
    marked `(n/a: ...)` in the CSV, never 0 (per-hour, minute, originating-IP, API-key, sender, subject and
    recipient-domain tables);
  - a From address is withheld only when it equals the same record's recipient, so the abused sender identity
    stays in §6. Senders are grouped on the address (lower-cased, `%40` and full-width `@` read as `@`). Display
    names are counted, and shown only when an address always uses the same one. E-mail-like tokens (`@`, `＠`,
    `﹫`, `%40`) are replaced in display names, subjects and reasons;
  - `sendgrid report` exits 1 when §1 lists anything that needs attention (for example a truncated export).
    Informational lines are printed as `NOTE:`;
  - repeated day, scope and metric values inside one Stats file are no longer added together: the highest is used
    and the others are listed as conflicts. A weekly or monthly file is described as not compared, instead of
    "holds no daily values";
  - a report never overwrites an earlier one: outputs are created exclusively, and a second report in the same
    second gets a `_02` suffix;
  - line and paragraph separators (U+2028, U+2029) are removed from report text again. Link hosts are grouped on
    their IDNA ASCII (`xn--`) form, with the Unicode form and an IDN or mixed-script flag next to it, so full-width
    spellings merge and look-alike hosts can be told apart;
  - recipients without a readable domain are counted in a `(no domain)` row;
  - rejected records are described with the numbering the intake recorded (`reject_line_numbers`), or as the CSV
    reader's line count when the intake did not record one;
  - exports with different column layouts are de-duplicated on the fields they share, with times compared to the
    second, instead of only on identical rows;
  - with `--accept-unaccounted-lines`, parsed, rejected and unaccounted lines that reach the export cap mark the
    export as possibly truncated.

### Changed
- README, CLAUDE.md, tool descriptions and skill prompts rewritten to describe what the code actually does.
  Removed hackathon rubric references, output quotas, expected-answer hints, and the claims the audit found
  unsupported (e.g. "5 architectural layers", "ISF symbol auto-resolution", "0 hallucinated artifacts").
- `--loop --truth` no longer scores between iterations: ground truth is scored by the operator after the loop, so
  the agent never sees it.
- Hackathon documents and sample outputs moved to `docs/archive/hackathon-2026/`. The sample audit log, which was
  not produced by this code, is now labelled `RECONSTRUCTED-NOT-A-CAPTURE`.
- Tests split by area. `tests/conftest.py` strips `VALKYRIE_*` variables and resets server state, so running the
  suite from an investigation shell cannot write into a real case. Test stubs work from paths containing spaces.

### Removed
- The fake ISF symbol "auto-resolution": an environment variable Volatility 3 never reads.
- Text parsers for Volatility output and their hand-written fixtures (one was Volatility 2 output labelled as
  Volatility 3).

### Added
- `docs/scope/cloud-identity-ir-scope.md`: the cloud & identity-plane scope and roadmap (v0.2 to v1.0), and
  `docs/research/2026-10/`, the dated research notes behind it.
- `docs/audit/2026-10-project-audit.md`: a full project audit and strategy review.
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates, Dependabot configuration.
- Regression tests for the audit's defects and the review findings, in `tests/test_regressions.py`,
  `tests/test_installer.py`, the hook tests, `tests/test_registry.py` and `tests/test_timeline.py`.
- `mcp-server/audit_verify.py`: checks the MCP audit log's hash chain.

### Licensing
- Parts of `skills/ir-analysis/SKILL.md` and `skills/ir-analysis/protocols/orchestrator.md` are derived from
  Blevene/structured-analysis-skill (Apache-2.0), not only "inspired by" it: they share verbatim lines. Both files
  now carry a derivation notice, the Apache-2.0 text is in `LICENSES/Apache-2.0.txt`, and the README says so.

### Deprecated
- The host-forensics MCP wrappers and the `/investigate` skill. They receive security and correctness fixes only
  while the project re-scopes to cloud & identity-plane incident response.
- `analyze_cloud_logs`. The scope withdraws it from the MCP server at v0.3.0, when the new Entra/M365 detections
  replace it, and removes it at v1.0.

## [0.1.0-hackathon] - 2026-06-01

Snapshot of the code built for the SANS Find Evil! 2026 hackathon (not submitted). Git tag `v0.1.0-hackathon`.
See the audit for known issues.
