# SendGrid triage with `valkyrie-ir`

`valkyrie-ir` turns SendGrid exports into a coverage-first triage report, offline. It hashes every export before
reading it and never writes to it. It keeps each row's provenance, says what the exports cannot show, and never
lists the recipient column in its outputs (see [Privacy](#privacy) for exactly what is shown). No language model is
involved.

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

Intake each slice or support file the same way. Overlapping slices are fine: records that appear in more than one
export are counted once. If a slice repeats a file already in the case, or a zip holds a file already intaken,
the copy is recorded but not parsed again.

If you forgot the window or the filter, add them afterwards. The change is recorded in the audit log:

```bash
valkyrie-ir evidence annotate ~/cases/SG-2026-001 1 --requested-start 2026-10-07T00:00:00Z \
  --requested-end 2026-10-08T00:00:00Z --filter "API key: dev-key"
```

Do not edit `case.json` by hand. Commands refuse to run after an edit made outside `valkyrie-ir`.

Intake stops, and stores nothing, in these cases:

- the first line looks like data rather than a header (for example, a chunk cut with `split`);
- some lines of the file are not accounted for by parsed or rejected records. This usually means an unclosed quote
  swallowed records. Inspect the file. `--accept-unaccounted-lines` stores what parses anyway; the report then
  treats every count as a lower bound.

Options for files that are not plain UTF-8 CSV with standard timestamps:

- `--encoding latin-1` for files re-saved by Excel;
- `--ts-format '%d/%m/%Y %H:%M'` for localised dates;
- `--delimiter ';'`.

Timestamps that carry no time zone are read as UTC and flagged. If the export is in another zone, pass for example
`--assume-tz America/New_York`.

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
  inside one file (for example two pulls concatenated): the highest is used, and any differences are listed.
- A single-date daily file gets a note: if it was really a weekly or monthly bucket, the comparison is wrong.
- Record when each pull was made with `--collected-utc`.
- For a weekly or monthly pull, pass `--aggregated-by week|month`. Those files are not compared with daily activity.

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

### 6. Verify before you share

```bash
valkyrie-ir verify ~/cases/SG-2026-001
```

Verify checks:

- every evidence file and every recorded output, by re-hashing them;
- that every manifest entry matches the intake that recorded it;
- every stored record, re-derived from its verbatim values;
- the audit chain;
- that no file in `reports/` or `results/` is missing from the audit log.

It exits with code 1 on any problem. Each report states the audit head it was made from. On a shared copy, run
`valkyrie-ir verify CASE --expect-head HASH` to detect a log that was cut short.

To look at a cited record, run `valkyrie-ir show CASE RECORD_ID`. It prints the verbatim record, which contains
personal data.

Exit codes:

- 0: done.
- 1: done, but something needs attention (the warnings are printed; for `sendgrid report`, §1 lists a coverage
  problem or no activity was analysed), or verification failed.
- 2: usage error.
- 3: error; the failing step changed nothing.
- 130: interrupted.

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

The Markdown, JSON and CSV outputs contain:

- recipient counts and recipient domains, but never the recipient column;
- subjects, bounce reasons and From display names with every e-mail-like token (containing `@`, `＠`, `﹫` or
  `%40`) replaced by `<email>` before counting;
- From addresses. A From address equal to the same record's recipient (the "sent from your own account" lure) is
  withheld with its display name. Any other From address is shown, because it is the sender identity, even if
  that address also received mail in another record;
- link domains, not full URLs.

The store `analysis/valkyrie/evidence.duckdb` keeps every row verbatim, so treat it as evidence-sensitive, like
the exports.
