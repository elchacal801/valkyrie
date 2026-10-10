# Changelog

All notable changes to VALKYRIE are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version numbers follow
[Semantic Versioning](https://semver.org/) from 1.0.0.

## [Unreleased]

Development version: `valkyrie-ir` 0.2.0.dev1.

### Added

- **`valkyrie-ir`**, an offline command-line tool for SendGrid exports (`src/valkyrie_ir/`; Python 3.10 or later;
  depends on DuckDB). Commands:
  - `case init`: creates a case (`case.json`, `evidence/`, `analysis/valkyrie/`, `reports/`, and the hash-chained
    audit log `logs/valkyrie-audit.jsonl`).
  - `case repair` (with `--dry-run`): recovers a case after an interrupted intake. It restores the last recorded
    `case.json` from `logs/manifests/`, removes store rows and zip extractions that no manifest entry refers to, and
    refuses any other difference.
  - `sendgrid inspect`: shows how an export's columns map, without reading any values.
  - `intake`: hashes and parses Email Activity CSV exports (plain, `.gz` or `.zip`) and Stats API JSON, and records
    the requested window, export filter, supplier and collection time.
  - `evidence annotate`: records or corrects that metadata afterwards; on a zip, for every member.
  - `sendgrid report`: writes the triage report as Markdown, JSON and CSV tables.
  - `show`: prints one verbatim record by its record ID.
  - `verify`: re-hashes evidence and outputs, re-checks every stored record against its original values, and checks
    the audit chain, optionally against a head recorded elsewhere (`--expect-head`).
  - `sendgrid recipients --include-personal-data` (and `--delete`), `sendgrid enrich-export`,
    `sendgrid enrich-import` and `sendgrid enrich-run` (below).
- **Intake** keeps the provenance of every record and refuses input it cannot account for:
  - every file is hashed before it is read, and `--expected-sha256` checks it against a collection-time hash;
  - every record keeps its evidence ID, position, record ID and a hash of its original values; records that do not
    parse are stored with their physical line numbers, not dropped;
  - every physical line is accounted for. Records swallowed by an unclosed quote stop the intake unless
    `--accept-unaccounted-lines` is given. A data row in place of a header is refused;
  - a file that is not valid UTF-8 is refused unless `--encoding` is given (`cp1252` for files re-saved by Excel).
    Little-endian UTF-16 is read; big-endian UTF-16 is refused;
  - `--ts-format` is tried before the built-in timestamp formats, and `--assume-tz` sets the zone of timestamps
    without an offset. Timestamps before 2009-01-01, or two days or more after the intake, are kept verbatim but not
    used as times;
  - zip members are parsed one by one. A member that is not the requested source, or cannot be parsed with the
    options given, is recorded as not parsed with the reason; intaking the zip again with other options parses only
    those members. Encrypted zips and unsupported compression methods (such as Deflate64) are refused;
  - a multi-file intake commits each file to the case and the audit log before reading the next. Re-running the
    same command skips files already in the case;
  - repeated Stats API values for one day, scope and metric are not added together: the highest is used and all are
    listed. Weekly and monthly Stats files are detected from their dates.
- **Triage report** (`sendgrid report`):
  - coverage first: the export cap, which end of the requested window is missing, empty minutes, gaps between
    slices, field population by event type, time-zone assumptions and implausible timestamps;
  - records that appear in several exports are counted once, also across exports with different column layouts;
  - a timeline with citations to source records; originating IPs, send requests, API keys, senders, subjects, link
    domains, recipient domains and outcomes; reconciliation with SendGrid's daily Stats counts; and a list of what
    the evidence cannot show;
  - a value that needs a column the exports lack is `n/a` in the Markdown, `null` in the JSON and empty under a
    header marked `(n/a: ...)` in the CSV, never 0. When only some exports have an event column, an event count of
    a row whose records all come from the others is `n/a` (empty in the CSV), and one of a row that holds some such
    records is a lower bound marked `≥`; the tables carry `records_without_event`. This holds for every table with
    event counts: the time series, senders, subjects, recipient domains, originating IPs, API keys, targeting,
    campaigns, enrichment and the restricted export. A campaign's originating IPs, link domains, template IDs and
    send requests are `n/a` when no export has the column they need;
  - no recipient addresses, in the report, its CSV tables, the enrichment exports or anything sent to a model:
    - e-mail-like tokens, also written with `(at)`, `[at]`, `&#64;`, `%40` or a full-width `＠`, become `<email>`,
      and so does a recipient address of the case written with spaces (`name at domain`);
    - in subjects, bounce reasons, From display names and link hosts, recipient mailbox names become
      `<rcpt-mailbox>` wherever the characters around them are not ASCII letters or digits
      (`Scan_<rcpt-mailbox>_20261009.pdf`, `Voicemail-<rcpt-mailbox>-0042`): the record's own recipient's,
      whatever it is (a role name such as `info`, a first name such as `mark`, one or two letters); any recipient's
      that holds a dot, `_`, `-`, `+` or an apostrophe; a colleague's in text sent to the same organisation domain;
      and that of any recipient whose domain the text names, in Unicode or `xn--` form or as a subdomain. A link
      host that spells out the clicking recipient's domain shows `<rcpt-domain>` in its place;
    - From addresses are compared with recipient addresses normalised (Unicode NFC, lower case, trailing dot and
      `mailto:` removed, `%40`, `＠`, `﹫`, `(at)` and `&#64;` read as `@`, display names stripped, internationalised
      domains in their ASCII form, a `+tag` ignored); text is compared in Unicode NFC. A From address equal to the
      record's own recipient is withheld; one that is a recipient address anywhere in the case is shown as
      `<recipient address>@<domain>` and listed in full only in the restricted export. A From local part that is a
      recipient mailbox name holding a dot, `_`, `-`, `+` or an apostrophe, or that the address used only for
      recipients with that mailbox name or their colleagues (a sender personalised per recipient), is shown as
      `<rcpt-mailbox>@<domain>`;
  - attacker-controlled strings are escaped and length-limited, domains are defanged, link hosts are grouped on their
    IDNA form with IDN and mixed-script flags, and CSV cells are protected against formula injection;
  - a report never overwrites an earlier one, and the command exits 1 when section 1 lists anything that needs
    attention.
- **Targeting analysis** in the report, offline and labelled heuristic where it is: recipient domain types
  (consumer mailbox, ISP mailbox, education, government, military, organisation), organisations targeted
  (subdomains folded with hand-compiled public-suffix rules), countries from country-code domains (internationalised
  ones included) and national mailbox providers, mail hosting from the MX hosts SendGrid recorded, campaigns,
  subject scripts and a language guess, and trends (outcomes per recipient, personalisation, repeat recipients, the
  earliest sends). Reference tables are in `src/valkyrie_ir/knowledge/` with their compile date. Campaigns:
  - messages with the same normalised sender (numbers and IDs in the local part as `#`, subdomains folded, the
    recipient's own organisation domain as `<rcpt-org-domain>`) and subject template (the recipient's mailbox name
    as `<rcpt-mailbox>`; the recipient's domain, organisation, and each part of the mailbox name that can be a name
    (`maria` and `garcia` in maria.garcia, matched with or without accents) as placeholders where they differ
    between messages; numbers in any script as `#`). Personalised subjects such as "Dear <rcpt-name>
    <rcpt-name>, ..." and "<rcpt-name>, <rcpt-name>: ..." form one campaign, also for recipients whose mailbox
    name is a role word or very short; a subject whose name cannot be read from the mailbox name joins the
    campaign of the same sender whose template it matches word for word;
  - From addresses taken from the recipient list at several domains form one campaign
    (`<recipient address>@<several domains>`). A subject sent from three or more From addresses that each sent it
    at most twice, or from three or more addresses at one domain none of which sent most of its messages (senders
    rotated every few messages), forms one campaign (`<various From addresses>@...`); a recipient address used as
    From joins it only when it sent the subject at most twice;
  - each campaign has a `campaign_key`: a SHA-256 of its grouping sender (`sender_key` in `campaigns.csv`: numbers
    as `#`, subdomains folded, recipient details masked) and its template. It stays the same when evidence is added
    unless the grouping changes; only keys that would collide are lengthened;
  - without `message_id`, messages are counted per 'processed' record.
- **Restricted recipient export**: `sendgrid recipients --include-personal-data` is the only command that writes
  recipient addresses. It writes them to a folder under `analysis/valkyrie/restricted/` that only the owner can open
  (on Linux and macOS), refuses symbolic links there, and hashes every file into the audit log. The files carry
  campaign IDs and keys, `records_without_event` and `records_without_message_id`; a count the records cannot
  answer is empty, never 0. `senders_also_recipients.csv` lists in full the From addresses that are also recipient
  addresses. `sendgrid recipients --delete FOLDER` deletes such a folder and records the deletion, after which
  `verify` no longer expects its files.
- **Model-assisted enrichment**, kept apart from the evidence:
  - `sendgrid enrich-export` writes questions about organisation domains and campaign subjects, with the report's
    masking and no recipient addresses;
  - the Claude Code skill `/sendgrid-enrich` (`skills/sendgrid-enrich/`, linked from `.claude/skills/`) or
    `sendgrid enrich-run` fills the answers. `enrich-run` supports Anthropic, OpenAI, Gemini and OpenAI-compatible
    servers such as a local Ollama. It reads API keys from the environment only and refuses a key with a control,
    space or non-ASCII character; a reply that contains a secret key is not used or kept. It needs
    `--allow-external` for a hosted endpoint, checks the export before sending, never follows redirects (a redirect
    stops the run and is named by its target's host and port only, and without a host that holds part of a key or
    credential), refuses replies over 4 MB, bounds each whole request with `--timeout` (at most 3600 seconds), tries
    a request up to 3 times on a network error or timeout and up to 5 times on HTTP 408, 409, 429, 500, 502, 503,
    504 or 529, and keeps every request as sent, with its response or error, in a transcript. Answers received before
    a failure are kept and imported;
  - `sendgrid enrich-import` validates the answers against the export and fixed sector and intent lists, reads only
    answer files not imported before with the same content (or those named with `--files`), keeps copies of them,
    hashes everything and records who produced the answers. `verify` checks the stored answers against these
    records. Reports show them in a section labelled "model-generated, unverified".
- `sendgrid enrich-run --provider bedrock`: Claude on Amazon Bedrock (InvokeModel) in the customer's AWS account,
  with a Bedrock API key (`AWS_BEARER_TOKEN_BEDROCK`) or AWS access keys (`AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and, for temporary credentials, `AWS_SESSION_TOKEN`). Requests made with access keys are
  signed with AWS Signature Version 4 (Python standard library, no AWS SDK). `--model` is required.
- `sendgrid enrich-run --provider vertex`: Claude on Google Vertex AI (rawPredict) in the customer's Google Cloud
  project, with an OAuth access token from `GOOGLE_OAUTH_ACCESS_TOKEN` or from `gcloud auth print-access-token`
  (run without a shell or input, with a 60-second limit and a 64 KiB limit on its output, and again once its token
  is two minutes old; a renewal that fails 3 times stops the run and keeps the answers received). `--model` is
  required.
- `sendgrid enrich-run --region` (for Bedrock, defaulting to `AWS_REGION`, then `AWS_DEFAULT_REGION`; for Vertex
  AI, to `CLOUD_ML_REGION`) and `--project` (Vertex AI only, defaulting to `GOOGLE_CLOUD_PROJECT`, then
  `CLOUDSDK_CORE_PROJECT`). Either option with a provider it does not apply to is refused before anything is sent.
- The API key rule of `enrich-run` covers the cloud credentials: an AWS access key ID, secret access key or
  session token, a Bedrock API key, a Google access token or the signature of a recent AWS request of 12 characters
  or more is a secret. A reply that contains one is not used or kept (with HTTP 401 or 403 the run stops): as
  written, once its JSON is decoded, in the model's text with its text parts joined, or in the answers' JSON in that
  text once decoded. Error messages, transcripts and the audit log show `<credential>` in its place. Request headers
  are never kept, and `--timeout` bounds Bedrock and Vertex AI requests as a whole. The audit log records the
  region, the project and the kind of credential used, never its value.
- Exit codes: 0 done; 1 done with warnings, or verification failed; 2 usage error; 3 error, with nothing changed by
  the failing step; 4 unexpected error (`VALKYRIE_DEBUG=1` prints the traceback); 130, 129 and 143 for Ctrl-C,
  SIGHUP and SIGTERM.
- Documentation: getting started, the SendGrid triage guide, the SendGrid evidence sources reference, the roadmap,
  the host-forensics agent guide, and a synthetic SendGrid example (`examples/sendgrid/`).
- `mcp-server/audit_verify.py`, which checks the hash chain of the MCP audit log (`--head`, `--expect-head`).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates, and Dependabot
  configuration.
- A derivation notice on the parts of `skills/ir-analysis/` derived from Blevene/structured-analysis-skill, credited
  in `NOTICE`.
- Regression tests for the fixes below.

### Changed

- Licence: the Apache License 2.0 (`LICENSE`) replaces the MIT License. `NOTICE` holds the copyright and
  third-party notices. Copies obtained under the MIT License keep it.
- Scope: incident response from exported cloud, identity and SaaS logs, starting with SendGrid, and a planned
  host-forensics pack on the same core that imports SIFT tool output and Mulder case files (files only, never the
  Mulder package). See `docs/roadmap.md`.
- The optional extra for the host-forensics MCP server's SDK is named `mcp-server`.
- `pyproject.toml`: distribution `valkyrie-ir`, version 0.2.0.dev1, console script `valkyrie-ir`, dependency on
  `duckdb`.
- `/investigate --loop` never reads ground truth. To benchmark a loop, the operator scores the preserved
  `report/findings.vN.json` files with `eval/run_eval.py` after the loop ends.
- `tests/conftest.py` clears `VALKYRIE_*` variables and resets server state, so the test suite cannot write into a
  real case.
- `sendgrid enrich-run --provider anthropic` uses `claude-sonnet-5-5` (Claude Sonnet 5.5) unless `--model` names
  another model; the default was `claude-opus-5-5`.

### Deprecated

- The host-forensics MCP server, the `/investigate` skill and the hooks receive security and correctness fixes only.
- `analyze_cloud_logs` leaves the MCP server at v0.3.0 and is deleted at v1.0.

### Fixed

- **Installer**: registers the MCP server in `.mcp.json` and passes `VALKYRIE_CASE_DIR` and
  `VALKYRIE_EVIDENCE_PATH` to it; writes hooks in Claude Code's documented schema; installs with `git clone`, so
  running it again updates an install safely; makes `/investigate` discoverable through `.claude/skills/`; accepts
  analyzeMFT 3.x (`analyzemft`) as well as 2.x.
- **MCP audit log** (`logs/tool-execution.jsonl`): entries are hash-chained. Runs that time out or whose binary is
  missing are logged with `exit_code: null` and an error. A tool call fails when its entry cannot be written. Raw
  output is kept under `logs/raw/` (the first 50 MB, marked `truncated` beyond that) and is never written inside
  evidence or through a link.
- **Silent false negatives** in the host-forensics tools:
  - `list_files` honours `path`, accepts Windows-style paths and flags reallocated entries; a listing cut off at the
    output cap is an error when filtering by `path`;
  - YARA errors, FLOSS failures and failed UTF-16LE string passes are reported, not returned as empty results;
  - MFT and timeline filters run before truncation; date filters that match nothing return nothing; string
    categories cover all strings, de-duplicated with totals;
  - the version-number filter in `extract_strings` keeps IP addresses.
- **Registry** (`get_registry_key`, `check_persistence`): reads RECmd's JSON output and decides success from it;
  separates "key absent" from an error, with `absence_reliable` false when the answer cannot be trusted (missing
  parent key, dirty hive without its transaction logs); rejects key paths that cannot exist offline; resolves the
  current control set; `check_persistence` fails instead of reporting "no persistence" when no key could be read.
- **Memory analysis**: uses Volatility 3's JSON renderer and its current `windows.malware.*` plugin paths, never
  falls back to `vol.py`, and `dump_process_memory` reports the files it created with their SHA-256.
- **Timeline generation**: runs log2timeline unattended over all partitions and volumes; reuses a plaso store only
  when it was built from the same input and completed; applies date ranges as inclusive whole UTC days; accepts the
  pip and Debian binary names.
- **MFT parsing** (`extract_mft`): refuses input without the `FILE` signature; decides MFTECmd's success from its
  CSV; reports analyzeMFT read failures that it otherwise prints only as warnings.

### Security

- **Host-forensics MCP server:** every tool call is refused unless `VALKYRIE_CASE_DIR` is an absolute, existing
  directory outside the evidence, `VALKYRIE_EVIDENCE_PATH` holds one or more absolute, existing paths, and the
  case's audit log can be opened for appending; the error names the variable. Volatility 3 runs with `--offline`,
  so it never downloads symbol tables, and its logged warnings and errors are returned (`volatility_messages`);
  timeliner names each sub-plugin that failed and marks the timeline incomplete. MFTECmd's arguments get the same
  checks as RECmd's. Volatility 3 plugin names follow the current `windows.malware.*` layout.
- **PostToolUse hook:** every path in `VALKYRIE_EVIDENCE_PATH` (separated by `:`) is protected, as in the server
  and the PreToolUse hook.
- **PostToolUse hook** (`.claude/hooks/post_tool_use.py`): tool input is handled as JSON data, so crafted
  input cannot execute code. Entries are ASCII-only and hash-chained in `logs/claude-tool-calls.jsonl`, written
  under a lock; a failed write is reported, not dropped; writes through a symlink or hard link are refused.
  `PostToolUseFailure` and `PermissionDenied` events are logged. `--verify`, `--head` and `--expect-head` check the
  chain.
- **PreToolUse hook** (`.claude/hooks/pre_tool_use.py`): covers Bash, Write, Edit, MultiEdit and NotebookEdit with
  Claude Code's `permissionDecision` contract. It never answers "allow". It answers "ask" on an internal error and on
  any command it cannot parse; when its 5-second budget runs out, it answers with the strongest decision found so far,
  or "ask". A quote-aware lexer handles compound commands, here-documents, variable and command substitution,
  redirections, `find -exec`, compressor and extractor modes and mount options. It is defense in depth, not a
  boundary.
- `extract_file` accepts plain file names only, checks the final path and never overwrites a file.
- `check_write_path` resolves symlinks and compares paths by component, so `evidence2/` does not match
  `evidence/`.
- `generate_timeline` and `extract_mft` check every output file and create files with `O_NOFOLLOW`.
- Volatility arguments that write files are blocked, including abbreviations; each plugin accepts only its own
  allowlisted arguments; each run gets a fresh output directory.
- `safe_subprocess` does not pass the MCP server's stdin to tools.
- RECmd and MFTECmd receive option values attached to their options and absolute paths, so an argument starting with
  `@` cannot be read as a response file that adds output options.
- The `/investigate` skill's `allowed-tools` do not pre-approve `Bash` or `Write`.
- The installer does not pre-approve commands that can write files and does not overwrite
  `~/.claude/settings.local.json`. It adds `Edit` deny rules for evidence paths and their resolved real paths.

### Removed

- The ISF symbol "auto-resolution" setting, an environment variable Volatility 3 never reads.
- The text parsers for Volatility output and their hand-written fixtures.
- Output quotas and expected-answer hints in the `/investigate` skill prompts.
- Planning and archive documents under `docs/`. The roadmap is in `docs/roadmap.md`, and the SendGrid source
  reference in `docs/reference/sendgrid-evidence-sources.md`.

## [0.1.0] - 2026-06-01

First version: the host-forensics MCP server, the `/investigate` skill and the hooks. Not published as a package or
tagged release.
