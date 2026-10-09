# SendGrid triage with `valkyrie-ir`

`valkyrie-ir` turns SendGrid exports into a coverage-first triage report, offline. It hashes every export before
reading it and never writes to it. It keeps each row's provenance, says what the exports cannot show, and never
lists the recipient column in its shareable outputs (see [Privacy](#privacy) for exactly what is shown). The report
also shows who was targeted: recipient domains, organisations, countries, mail hosting, campaigns, languages and
trends. No language model is involved unless you choose the optional enrichment step (section 8), which keeps model
output apart and labels it unverified.

Status: **pre-release (0.2.0.dev1)**. Supported inputs are Email Activity CSV exports and Stats API JSON:

- Activity CSVs from the console, the API, or a bulk export from SendGrid support, plain or as `.gz` or `.zip`.
- Stats API JSON from `GET /v3/stats` or `/v3/subusers/stats`.

Email Logs API JSON, Event Webhook batches and configuration snapshots are planned, not yet parsed. See
[`docs/research/2026-10/sendgrid-evidence.md`](research/2026-10/sendgrid-evidence.md) for the sources and their limits.

## Install

Requires Python 3.10 or later.

```bash
git clone https://github.com/elchacal801/valkyrie && cd valkyrie
python3 -m venv .venv && source .venv/bin/activate      # Windows: py -m venv .venv; .venv\Scripts\activate
pip install -e .
valkyrie-ir --version
```

On Windows the case lock is not available, so do not run two `valkyrie-ir` commands on the same case at once.

## Workflow

### 1. Create a case and protect the evidence

```bash
valkyrie-ir case init ~/cases/SG-2026-001
cp ~/Downloads/activity_export.csv ~/cases/SG-2026-001/evidence/
chmod -R a-w ~/cases/SG-2026-001/evidence
```

### 2. Check how the columns map

`inspect` reads only the header and prints how each column maps. It prints no values, so the output is safe to
share.

```bash
valkyrie-ir sendgrid inspect ~/cases/SG-2026-001/evidence/activity_export.csv
```

If a column is not recognised, map it on intake, for example `--map "Event Time=ts"`. The valid fields are listed
in `src/valkyrie_ir/sendgrid/schema.py`.

### 3. Intake each export with what you asked for

Record the window you requested and the exact filter you used. The filter matters most when `api_key_id` is empty
in the rows: it is then the only basis for saying the rows belong to a key.

```bash
valkyrie-ir intake ~/cases/SG-2026-001 ~/cases/SG-2026-001/evidence/activity_export.csv \
  --source sendgrid-activity-csv \
  --requested-start 2026-10-07T00:00:00Z --requested-end 2026-10-08T00:00:00Z \
  --filter "API key: dev-key (exact filter text from the console)" \
  --received-from "SendGrid console export by J. Analyst" \
  --expected-sha256 <hash taken when the file was downloaded, if you have one>
```

Intake each slice or support file the same way, or several at once (`intake CASE evidence/*.csv ...`). Overlapping
slices are fine: records that appear in more than one export are counted once. If a slice repeats a file already in
the case, or a zip holds a file already intaken, the copy is recorded but not parsed again.

Each file is committed to the case, and recorded in the audit log, before the next one is read. If a later file
fails, the files before it stay in the case (the error lists them) and verify accepts them. Fix the problem and run
the same command again: files already in the case at the same path with the same SHA-256 are skipped with a note.

**Zip files** (for example a bulk export from SendGrid support). Members are extracted into
`analysis/valkyrie/extracted/` and parsed one by one, judged by content rather than by name. A member that is not
the source you asked for (a README, a bounces or suppressions CSV, Stats API JSON during an activity intake), or that
cannot be parsed with the options given (no timestamp column, another delimiter or encoding, unaccounted lines), is
recorded as not parsed, with the reason, and the intake warns (exit 1). The other members are parsed. To parse such a
member, run the intake of the same zip again with the options that fit it, for example `--source
sendgrid-stats-json`, `--map 'Event Time=ts'`, `--delimiter ';'` or `--encoding cp1252`. Only members not yet parsed,
whose last attempt used different options, are read again; each keeps its evidence number and records the earlier
attempt under `retries` in `case.json`. Encrypted zips and zips that use compression methods Python cannot read (for
example Deflate64, written by Windows Explorer for large files) are refused with exit 3 and nothing changed: extract
a copy with 7-Zip into `evidence/`, keep the original and its hash, and intake the extracted files.

If you forgot the window or the filter, add them afterwards. The change is recorded in the audit log. Annotating a
zip's container entry applies the change to every member of that zip:

```bash
valkyrie-ir evidence annotate ~/cases/SG-2026-001 1 --requested-start 2026-10-07T00:00:00Z \
  --requested-end 2026-10-08T00:00:00Z --filter "API key: dev-key"
```

Do not edit `case.json` by hand. Commands refuse to run after an edit made outside `valkyrie-ir`.

Intake checks that every physical line of a CSV is accounted for: the header, the lines of each parsed and each
rejected record (a quoted value can span lines), and blank lines between records. It also looks inside multi-line
values for lines that have the shape of a separate record (a timestamp in the timestamp column followed by the
delimiter). That is what records merged by an unclosed quote look like, including runs that close again further on
and parse as one record. Rejected records are listed by physical line number in the file (header = line 1), so
`sed -n 'Np' FILE` shows them.

Intake stops, and stores nothing from that file, in these cases:

- the first line looks like data rather than a header (for example, a chunk cut with `split`);
- lines are not accounted for, or lines inside values look like separate records. Both usually mean an unclosed
  quote swallowed records; the error gives the first line to inspect. `--accept-unaccounted-lines` stores what
  parses anyway; intake then warns how many records the file may hold and whether that could reach the export
  cap (`records_upper_bound` in `case.json`);
- records that are not valid UTF-8, when no `--encoding` was given. The file was probably re-saved by Excel. Re-run
  with `--encoding cp1252` (or `latin-1`); `--encoding utf-8` keeps UTF-8 and stores those records as rejected.

Options for files that are not plain UTF-8 CSV with standard timestamps:

- `--encoding cp1252` for files re-saved by Excel on Windows (`latin-1` also works but reads the euro sign and curly
  quotes as control characters). These files are converted to a temporary UTF-8 copy under
  `analysis/valkyrie/work/`, which is deleted after parsing; the hash and record ids are those of the original;
- `--encoding utf-16` for little-endian UTF-16 ("Unicode text"). Big-endian UTF-16 is refused: convert a copy;
- `--ts-format` for localised dates. It is tried before the built-in formats, for example
  `--ts-format '%d/%m/%Y %H:%M'`, `--ts-format '%m/%d/%Y %I:%M %p'` (US Excel, AM/PM) or
  `--ts-format '%d/%m/%Y %H:%M:%S %z'` (with an offset, which is then not flagged as assumed);
- `--delimiter ';'` (also applied to zip members).

Timestamps that carry no time zone are read as UTC and flagged. If the export is in another zone, pass for example
`--assume-tz America/New_York`.

Timestamps that parse to a time before 2009-01-01 or more than two days after the intake are treated as implausible:
placeholders such as `1970-01-01` or `0001-01-01`, or a misread format. They are kept verbatim in the store
(`ts_raw`) but not used as times (`ts_utc` is empty), counted in `case.json` as `ts_implausible`, and the intake
warns.

### 4. Add SendGrid's own daily counts (recommended)

Create a **new** restricted API key with read-only Stats access. Never use the leaked key. Save the responses
unchanged, then intake them:

```bash
curl -sS -H "Authorization: Bearer $SG_STATS_KEY" \
  "https://api.sendgrid.com/v3/stats?start_date=2026-10-06&end_date=2026-10-09&aggregated_by=day" -o stats.json
sha256sum stats.json
valkyrie-ir intake ~/cases/SG-2026-001 stats.json --source sendgrid-stats-json --expected-sha256 <hash>
```

Notes on the Stats API:

- Accounts in the EU region use `api.eu.sendgrid.com`.
- For subusers, query `/v3/subusers/stats?subusers=NAME&start_date=...` as well.
- The report compares SendGrid's daily `processed` count with the distinct messages in the exports. A positive
  delta means messages are missing from the exports.
- Pull the same day again later if you like. Values are never added together, across files or when a day repeats
  inside one file (for example two pulls joined with `jq -s add`): the highest is used, any differences are listed,
  and `case.json` lists every value read under `stats_repeats`.
- A single-date daily file gets a note: if it was really a weekly or monthly bucket, the comparison is wrong.
- Record when each pull was made with `--collected-utc`.
- For a weekly or monthly pull, pass `--aggregated-by week|month`. Those files are not compared with daily activity.
  Without the option, dates a whole number of weeks apart are taken as weekly buckets, and dates 28 to 31 days apart
  as monthly, with a warning. A file with a single date cannot show how it was aggregated; it is taken as daily and
  intake prints a note. Correct it afterwards with
  `valkyrie-ir evidence annotate CASE N --aggregated-by week|month`.

### 5. Report

```bash
valkyrie-ir sendgrid report ~/cases/SG-2026-001
```

The command writes four things:

- `reports/sendgrid-triage-<time>.md`, the report to read;
- `reports/sendgrid-triage-<time>.json`, the same data in machine-readable form;
- `analysis/valkyrie/results/sendgrid-<time>/*.csv`, the full tables behind the report's top-N lists. These
  include per-minute, per-hour and per-day series, the originating-IP inventory, senders, subjects, link domains,
  recipient domains, reasons, field population, rejected records and records with implausible timestamps;
- a hash of every output in the audit log.

A report never overwrites an earlier one. A second report in the same second gets a `_02` suffix.

**Read §1 of the report first.** It lists every coverage problem found, including:

- an export at the 1,000,000-event cap, and which end of the requested window is missing. This is judged on send
  ('processed') events, because later opens and clicks of the same messages can trail the sends by hours;
- minutes without sends across all exports together, which is how a missing or empty slice shows up. An export
  without an event column, or without send events, cannot show missing sends: the time it covers is reported as
  not evaluable, never as a gap;
- rows that could not be parsed;
- timestamps that could not be parsed or that had no time zone;
- implausible timestamps (before 2009, or two days or more after intake, such as a `9999999999` placeholder).
  They are listed in §3 and kept out of spans, edges, gap checks and the series. The series are zero-filled over
  at most 400 days, and §1 says so when that limit applies;
- minutes with no records;
- fields that are empty or absent, for example `api_key_id`.

`sendgrid report` exits 1 when §1 lists anything that needs attention; those lines are printed as `WARNING:`.
Lines that are only information, such as duplicates counted once, are printed as `NOTE:` and do not change the
exit code.

### 6. Who was targeted

The report's targeting section (§8) is built from the same store, offline:

- **Recipient domain types.** Each domain is a consumer mailbox (gmail.com, web.de, qq.com ...), an ISP mailbox
  (comcast.net, orange.fr ...), education (.edu, .ac.uk ...), government (.gov, .gob.es, .gouv.fr ...), military,
  international organisation, or 'organisation or other'. The tables are in `src/valkyrie_ir/knowledge/` with the
  date they were compiled; they are incomplete.
- **Organisations targeted.** Organisation domains by recipients, with outcomes, openers and clickers, the country
  their TLD points to and their mail host. Subdomains are folded into the registrable domain heuristically.
- **Countries.** From the ccTLD, the home country of a national mailbox provider, or the US-only .gov/.mil. Generic
  TLDs (.com), international providers (gmail.com) and ccTLDs sold for generic use (.io, .co) give no country, and
  the report says so instead of guessing. A domain's country is not where the recipient lives.
- **Mail hosting.** The provider of the MX host SendGrid recorded for deliveries (Google Workspace, Microsoft 365,
  Proofpoint, Mimecast ...). No DNS lookups are made.
- **Campaigns.** Messages with the same From address and the same subject after normalisation: addresses become
  `<email>`, the recipient's own domain, organisation, mailbox and first name become placeholders, and numbers
  become `#`. A From address in the recipient's own domain becomes `user@<rcpt-domain>`. This merges per-recipient
  personalisation into one campaign; it is a heuristic, not a SendGrid object. Campaign IDs (C0001 ...) are
  numbered by first send and are the same in every output made from the same evidence.
- **Languages and scripts.** Script is exact. Language is a heuristic guess from script-specific letters, common
  words and diacritics, with a confidence; short subjects are often 'undetermined'. A language-by-country table
  shows locale targeting.
- **Trends.** Concentration (share of the 10 largest domains, consumer versus organisation), outcomes per recipient
  (a high bounce share suggests a scraped or bought list), personalisation, senders impersonating the recipient's
  own domain, repeat recipients and the earliest sends, which often go to the sender's own test addresses.

The full tables are in the results folder: `recipient_domains_classified.csv`, `organisations.csv`,
`countries.csv`, `mailbox_providers.csv`, `mail_hosts.csv`, `campaigns.csv`, `campaign_hourly.csv`,
`campaign_link_domains.csv`, `languages.csv`, `scripts.csv`, `locales.csv`, `earliest_sends.csv` and
`repeat_recipients_by_rank.csv`. Message bodies are not in the exports, so intent is judged from subjects and
senders only.

### 7. The full recipient list (restricted)

To answer exactly who was sent to, for example for breach notification:

```bash
valkyrie-ir sendgrid recipients ~/cases/SG-2026-001 --include-personal-data
```

This is the only command that writes recipient addresses out. It writes to
`analysis/valkyrie/restricted/recipients-<time>/`, with the folder readable only by you (0700) and the files 0600:

- `recipients.csv`: every address with its domain classification, sends, outcomes, opens, clicks, campaign IDs, first
  send and first click, and the record ID of its first record;
- `clicked.csv`: everyone who clicked, with the clicked link domains;
- `campaign_recipients.csv`: one row per campaign and recipient;
- `earliest_recipients.csv`: the first 1,000 sends in time order (look here for the sender's test addresses);
- `repeat_recipients.csv`: addresses sent more than once, most first.

Every file is hashed into the audit log and checked by `verify`. Treat the folder like the evidence itself.

### 8. Enrichment: descriptions, sectors, translations and intent (optional)

Company descriptions, industry sectors, subject translations and the intent of each campaign need world knowledge,
so they come from a language model or an analyst, never from valkyrie-ir itself. The step is kept apart from the
evidence:

1. `valkyrie-ir sendgrid enrich-export CASE` writes the questions to `analysis/valkyrie/enrichment/export-<time>/`:
   the largest organisation domains (`--domains`, default 500) and campaigns (`--subjects`, default 300), with
   counts and the offline hints. **No recipient addresses.** Subjects can still contain names.
2. The answers are filled in by one of:
   - **Claude Code**, with no API key: run `/sendgrid-enrich <export folder>` in Claude Code from this repository.
     The skill fills `filled/domains-*.csv` and `filled/subjects-*.csv`. It grants no tool approvals, so each write
     asks you first. Then run
     `valkyrie-ir sendgrid enrich-import CASE <export folder> --enriched-by "Claude Code, reviewed by <name>"`.
   - **A model API or a local model**, with `valkyrie-ir sendgrid enrich-run`, which asks the model in batches,
     validates every answer, retries rejected answers once, and imports the result:

     ```bash
     # Claude API (default model claude-opus-5-5; --model to change it)
     export ANTHROPIC_API_KEY=...
     valkyrie-ir sendgrid enrich-run CASE EXPORT_DIR --provider anthropic --allow-external

     # OpenAI or Google Gemini (name the model)
     export OPENAI_API_KEY=...   # or GEMINI_API_KEY
     valkyrie-ir sendgrid enrich-run CASE EXPORT_DIR --provider openai --model MODEL --allow-external

     # A local model: nothing leaves the machine (Ollama shown; LM Studio, llama.cpp and vLLM work the same way)
     ollama pull MODEL
     valkyrie-ir sendgrid enrich-run CASE EXPORT_DIR --provider openai-compatible \
       --base-url http://localhost:11434/v1 --model MODEL
     ```

     Hosted APIs receive the export's domains, senders and subjects, so `--allow-external` is required for any
     endpoint that is not on this machine, and plain `http://` to a remote host is refused. Keys are read from the
     environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, and
     `VALKYRIE_LLM_API_KEY` for an OpenAI-compatible server that needs one) and are never written to the case.
     Every request and response is kept in `llm-<time>/transcript.jsonl` inside the export folder, and the run is
     recorded in the audit log with the provider, model and endpoint. `--base-url` also points the hosted providers
     at a gateway or proxy. The request formats were tested against a simulated server, not the live APIs; check
     the first real run's transcript.
3. The import refuses answers whose key is not in the export, values outside the fixed sector and intent lists in
   `vocabulary.json`, missing confidence, over-long text, keys answered twice, and questions edited after export.
   Valid answers are copied to `enrichment/import-<time>/`, hashed into the audit log and stored in the case.

The next report adds a section "Model-assisted enrichment (model-generated, unverified)" (§9) with the imports and
who made them, coverage, recipients by sector, the organisations with their descriptions, intent per campaign, and
each campaign's subject with its English translation. Subjects are attacker-written and may try to steer a model,
so check these values before relying on them, for example before notifying an organisation.

### 9. Verify before you share

```bash
valkyrie-ir verify ~/cases/SG-2026-001
```

Verify checks:

- every evidence file and every recorded output, by re-hashing them;
- that every manifest entry matches the intake that recorded it;
- every stored record's hashes and its timestamp text, originating IP, event, recipient and message ID, re-derived
  from its verbatim values;
- that the store holds no rows for evidence outside the manifest, and that no extraction or working copy was left
  behind by an interrupted intake;
- the audit chain;
- that no file in `reports/` or `results/` is missing from the audit log.

It exits with code 1 on any problem. Each report states the audit head it was made from. On a shared copy, run
`valkyrie-ir verify CASE --expect-head HASH` to detect a log that was cut short.

Paths inside the case are recorded relative to the case directory, so a copied or moved case checks its own files,
and a hand-edited `case.json` in the copy is refused like in the original. Evidence intaken from outside the case
keeps its absolute path.

### If an intake was interrupted

Ctrl-C, SIGTERM and SIGHUP (for example a dropped SSH session) stop the intake cleanly: the file being parsed is
rolled back, the failure is recorded in the audit log, and the files committed before it stay in the case. Re-run
the same command.

A kill -9, an out-of-memory kill or a power loss can stop an intake between writing `case.json` and recording it in
the audit log. Commands then refuse to run, because `case.json` no longer matches the log. Run:

```bash
valkyrie-ir case repair ~/cases/SG-2026-001 --dry-run   # shows what it would change
valkyrie-ir case repair ~/cases/SG-2026-001
```

Repair compares `case.json` with the last recorded version (every recorded version is kept in `logs/manifests/`).
If the only differences are evidence entries that an interrupted intake added (or a zip member retry it started), it
restores the recorded version, removes the store rows of the evidence that is no longer in the manifest, and removes
leftover extractions and working copies. It records what it did in the audit log, never touches evidence files, and
tells you which files to intake again. Any other difference (for example a hand edit) is refused: repair prints the
path of the last recorded version so that you can review and restore it yourself. Store rows left by a killed intake
for evidence that never reached the manifest are also removed automatically, and recorded, by the next intake.

To look at a cited record, run `valkyrie-ir show CASE RECORD_ID`. It prints the verbatim record, which contains
personal data.

Exit codes:

- 0: done.
- 1: done, but something needs attention (the warnings are printed; for `sendgrid report`, §1 lists a coverage
  problem or no activity was analysed), verification failed, or `case repair` changed the case.
- 2: usage error.
- 3: error; the failing step changed nothing. In a multi-file intake, the files before it stay in the case and are
  listed.
- 4: unexpected error (a bug, or an environment problem such as memory or disk space). One line is printed; set
  `VALKYRIE_DEBUG=1` for the traceback. Run `valkyrie-ir verify` on the case before continuing.
- 130: interrupted by Ctrl-C; 129 by SIGHUP, 143 by SIGTERM.

## Reading the report

- **Originating IPs.** These are the clients that made the send requests: the attacker's infrastructure if the key
  was abused. Each row gives first and last seen, volume and request count.
- **Send requests.** These are distinct `recv_message_id` values (exact), or the `message_id` prefix when that
  column is absent (heuristic). "Recipients per send request" shows how the sender batched its sends.
- **Field population.** For each event type, this shows how many rows carry `api_key_id`, `credential_id`,
  `originating_ip` and the other key fields. The report says `n/a` when the column is absent and gives a count of
  empty values when it is present. Neither proves that something did not happen.
- **`n/a` in tables.** A count that needs a column no export has (for example 'Processed' without an event column)
  is `n/a` in the Markdown, `null` in the JSON, and an empty cell under a header marked `(n/a: ...)` in the CSV.
  It is never 0. When only some exports lack the column, the table says which, and the counts cover the others.
- **From addresses.** Senders are grouped on the address, lower-cased, with `%40` and full-width `@` read as `@`.
  The display name is shown only when an address always uses the same one; otherwise the number of different
  display names is given.
- **Link domains.** Hosts are grouped on their IDNA ASCII form (Python's IDNA 2003 codec), so full-width spellings
  of one host count together. A non-ASCII host is shown as `xn--...` next to its Unicode form, flagged `IDN`, and
  flagged again when one label mixes scripts (for example Cyrillic and Latin), so look-alike hosts can be told
  apart.
- **Duplicates across exports.** Exports with the same columns are de-duplicated on identical rows. When the
  layouts differ (header case, column order, timestamp format), records are matched on the fields every export has,
  with times compared to the second; §3 names the fields.
- **Stats reconciliation.** When some exports' sends cannot be counted (no event or `message_id` column, or no
  send events), the exports' figure is shown as a lower bound (`≥ N`) and the delta as an upper bound.
- **What we cannot see.** Calls that send no mail never appear in message activity: key validation, key creation,
  contact exports and settings changes. Ask SendGrid support for key audit records. The checklist is in
  `docs/research/2026-10/sendgrid-evidence.md`.

## Privacy

The report's Markdown, JSON and CSV outputs contain:

- recipient counts and recipient domains, but never the recipient column;
- subjects, bounce reasons and From display names with every e-mail-like token (containing `@`, `＠`, `﹫` or
  `%40`) replaced by `<email>` before counting;
- From addresses. A From address equal to the same record's recipient (the "sent from your own account" lure) is
  withheld with its display name. Any other From address is shown, because it is the sender identity, even if
  that address also received mail in another record;
- link domains, not full URLs.

The store `analysis/valkyrie/evidence.duckdb` keeps every row verbatim, so treat it as evidence-sensitive, like
the exports. So is `analysis/valkyrie/restricted/`, which holds recipient addresses only when you asked for them
(section 7). Enrichment exports hold domains, senders and subjects but no recipient addresses; `enrich-run` sends
them to the model you choose (section 8).
