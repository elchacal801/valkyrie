# SendGrid triage with `valkyrie-ir`

`valkyrie-ir` turns SendGrid exports into a triage report on your own machine. It hashes each export before reading
it, never writes to it, and keeps the provenance of every record. The report starts with what the exports cannot
show: missing time, truncated exports, unparsed rows and absent fields. It then covers the timeline, the sending
sources, the content, the delivery outcomes and who was targeted. It lists no recipient addresses. A separate command
writes them to a restricted folder when you need them, for example for breach notification.

Every command runs offline except `sendgrid enrich-run`, which sends questions to a language model you choose. No
language model is involved anywhere else.

Status: pre-release, version 0.2.0.dev1.

## Contents

- [What you need](#what-you-need)
- [The workflow at a glance](#the-workflow-at-a-glance)
- [Step 1. Create a case and protect the evidence](#step-1-create-a-case-and-protect-the-evidence)
- [Step 2. Check how the columns map](#step-2-check-how-the-columns-map)
- [Step 3. Intake each export](#step-3-intake-each-export)
- [Step 4. Add SendGrid's daily counts (recommended)](#step-4-add-sendgrids-daily-counts-recommended)
- [Step 5. Run the report](#step-5-run-the-report)
- [Step 6. See who was targeted](#step-6-see-who-was-targeted)
- [Step 7. List the recipients (restricted)](#step-7-list-the-recipients-restricted)
- [Step 8. Enrich with a language model (optional)](#step-8-enrich-with-a-language-model-optional)
- [Step 9. Verify before you share](#step-9-verify-before-you-share)
- [Reading the report](#reading-the-report)
- [Output files](#output-files)
- [Exit codes](#exit-codes)
- [Looking up a record](#looking-up-a-record)
- [Recovering an interrupted intake](#recovering-an-interrupted-intake)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)

## What you need

- **`valkyrie-ir`**, installed as described in [Getting started](getting-started.md). It needs Python 3.10 or later.
  Check the installation with `valkyrie-ir --version`.
- **The exports.** `valkyrie-ir` reads these sources:

  | Input | Where it comes from | `--source` |
  |---|---|---|
  | Email Activity CSV | The SendGrid console, `POST /v3/messages/download`, or a bulk export from SendGrid support. Plain, `.gz` or `.zip`. | `sendgrid-activity-csv` |
  | Stats API JSON | `GET /v3/stats` or `GET /v3/subusers/stats` | `sendgrid-stats-json` |

  Email Logs API JSON, Event Webhook batches and account configuration are not parsed yet (see the
  [roadmap](roadmap.md)). [SendGrid evidence sources](reference/sendgrid-evidence-sources.md) describes every source,
  its caps and retention, and what to request from SendGrid support. Some activity data expires after 3 days, so
  collect early.
- **What you asked for, for each export:** the time window and the exact filter, for example the API key filter in
  the console. Write them down when you make the export.
- **Optional: a new SendGrid API key with read-only Stats access**, to pull SendGrid's own daily counts
  ([step 4](#step-4-add-sendgrids-daily-counts-recommended)). Never use the leaked key.
- **A shell.** The commands below are for bash or zsh on Linux and macOS (or WSL on Windows). In Windows
  PowerShell, set the case folder with `$CASE = "$HOME\cases\SG-2026-001"`, use `Copy-Item` for `cp` and the
  read-only command from [Getting started](getting-started.md#3-how-a-case-works) for `chmod`, and end a continued
  line with a backtick instead of `\`. Windows is not covered by the automated tests and has two limits: there is no
  case lock, so never run two `valkyrie-ir` commands on the same case at the same time, and the restricted
  recipient folder is not owner-only ([step 7](#step-7-list-the-recipients-restricted)).

To try the workflow on synthetic data first, see [examples/sendgrid](../examples/sendgrid/README.md).

## The workflow at a glance

The commands keep the case directory in the shell variable `CASE`. Set it again if you open a new terminal.

```bash
CASE=~/cases/SG-2026-001
valkyrie-ir case init "$CASE"                                       # 1. create the case
cp ~/Downloads/activity_export.csv "$CASE/evidence/"                #    copy the exports in
chmod -R a-w "$CASE/evidence"                                       #    and make them read-only
valkyrie-ir sendgrid inspect "$CASE/evidence/activity_export.csv"   # 2. check the column mapping
valkyrie-ir intake "$CASE" "$CASE/evidence/activity_export.csv" \
  --source sendgrid-activity-csv \
  --requested-start 2026-10-07T00:00:00Z --requested-end 2026-10-08T00:00:00Z \
  --filter "API key: dev-key"                                       # 3. intake each export
valkyrie-ir sendgrid report "$CASE"                                 # 5. write the report; read its section 1 first
valkyrie-ir verify "$CASE"                                          # 9. check the case before sharing anything
```

Step 4 (SendGrid's daily counts) is recommended. Steps 7 (recipient list) and 8 (enrichment) are optional. Step 6
is a section of the report, not a command.

`valkyrie-ir --help` and `valkyrie-ir COMMAND --help` list every option.

## Step 1. Create a case and protect the evidence

```bash
CASE=~/cases/SG-2026-001
valkyrie-ir case init "$CASE"
```

The directory must be new or empty (an existing `evidence/` folder is allowed). The case ID is the directory name:
up to 64 letters, digits, `.`, `_` and `-`, starting with a letter or digit. Give a different ID with `--case-id`.
`case init` creates this layout:

| Path | Contents |
|---|---|
| `case.json` | The manifest: the case ID and every evidence file, with its hash and what was asked for. Never edit it by hand. |
| `evidence/` | The exports. `valkyrie-ir` never writes here. |
| `analysis/valkyrie/` | Derived data: the store `evidence.duckdb`, extracted zip members, result tables, enrichment files and the restricted folder. |
| `reports/` | The reports. |
| `logs/valkyrie-audit.jsonl` | A hash-chained log of the commands run on the case. |

Copy the exports into `evidence/` and make them read-only:

```bash
cp ~/Downloads/activity_export.csv "$CASE/evidence/"
chmod -R a-w "$CASE/evidence"
```

To add a file later, make the folder writable for a moment:

```bash
chmod u+w "$CASE/evidence"
cp ~/Downloads/second_slice.csv "$CASE/evidence/"
chmod -R a-w "$CASE/evidence"
```

Intake warns when an activity export is still writable, and section 2 of the report lists every evidence file that
was writable at intake.

**Evidence kept elsewhere.** You can intake a file where it is, outside the case. `valkyrie-ir` then records its
folder as an evidence folder and never writes there. This does not work for a folder that contains the case (for
example your home folder when the case is under it): copy the file into `evidence/` instead. To protect a whole
evidence tree from the start, name it at creation with `--evidence-dir DIR` (repeat the option for several trees).

## Step 2. Check how the columns map

```bash
valkyrie-ir sendgrid inspect "$CASE/evidence/activity_export.csv"
```

`inspect` reads the header line only. It prints each column name with the field it maps to, then the fields it did
not find. It prints no values from the rows. It reads CSV and `.csv.gz` files. For a zip, intake the zip: each
member is checked during intake.

Column names are matched after lower-casing and replacing every non-alphanumeric character with `_`, so
`Message ID` matches `message_id`. If a column is not recognised, map it at intake with `--map 'COLUMN=FIELD'`.
Repeat `--map` for several columns. `--map 'COLUMN=-'` leaves a column unmapped. Try a mapping with `inspect` first:

```bash
valkyrie-ir sendgrid inspect "$CASE/evidence/support_export.csv" --map 'Event Time=ts'
```

| Field | Meaning | Column names recognised |
|---|---|---|
| `ts` | Event time (required) | `processed`, `timestamp`, `event_timestamp`, `processed_at`, `event_time`, `time` |
| `event` | Event type: `processed`, `delivered`, `bounce`, `open`, `click` ... | `event`, `event_type`, `event_name` |
| `message_id` | SendGrid message ID | `message_id`, `sg_message_id`, `msg_id` |
| `recv_message_id` | ID of the send request | `recv_message_id`, `recv_msgid`, `x_message_id` |
| `api_key_id` | ID of the API key that sent the message | `api_key_id`, `apikeyid`, `api_key` |
| `credential_id` | Credential ID | `credential_id` |
| `email` | Recipient address | `email`, `to_email`, `recipient`, `to`, `rcpt_to` |
| `from_addr` | From address | `from`, `from_email`, `from_address`, `sender` |
| `subject` | Subject | `subject` |
| `originating_ip` | The client that made the send request | `originating_ip`, `client_ip`, `source_ip` |
| `outbound_ip` | The SendGrid IP that delivered the mail | `outbound_ip` |
| `outbound_ip_type` | Type of that IP | `outbound_ip_type` |
| `reason` | Delivery response or bounce reason | `reason`, `response` |
| `url` | Clicked link | `url` |
| `mx` | Receiving mail server | `mx`, `mx_server` |
| `attempt` | Delivery attempt | `attempt` |
| `asm_group_id` | Unsubscribe group | `asm_group_id` |
| `template_id` | Template | `template_id` |
| `category` | Category | `category`, `categories` |
| `subuser` | Subuser | `subuser`, `username`, `user` |
| `user_agent` | User agent | `useragent`, `user_agent` |

`inspect` also takes `--delimiter` and `--encoding`, as for intake. It exits with code 1 when it finds no timestamp
column.

The column mapping, delimiter, encoding and timestamp options are fixed when a file is intaken. To change them,
create a new case and intake the files again. Zip members that were not parsed are the exception (see
[Zip files](#zip-files-and-bulk-exports-from-sendgrid-support)).

## Step 3. Intake each export

```bash
valkyrie-ir intake "$CASE" "$CASE/evidence/activity_export.csv" \
  --source sendgrid-activity-csv \
  --requested-start 2026-10-07T00:00:00Z \
  --requested-end 2026-10-08T00:00:00Z \
  --filter "API key: dev-key (exact filter text from the console)" \
  --received-from "SendGrid console export by J. Analyst"
```

Always record the window and the filter. The report uses the window to tell which part of an export is missing.
When `api_key_id` is empty in the rows, the filter is the only basis for attributing them to a key. Intake warns
when either is missing; add them later with [`evidence annotate`](#correcting-the-window-filter-or-source-later).

| Option | Use |
|---|---|
| `--source` | Required: `sendgrid-activity-csv` or `sendgrid-stats-json`. |
| `--requested-start`, `--requested-end` | The window the export was asked for, in ISO 8601 (for example `2026-10-07T00:00:00Z`). A time without an offset is UTC. The end is exclusive: a whole day is `2026-10-07T00:00:00Z` to `2026-10-08T00:00:00Z`. |
| `--filter` | The exact filter or query used to make the export. |
| `--received-from` | Who supplied the file, for example `SendGrid support ticket 12345`. |
| `--collected-utc` | When the file was exported or pulled (ISO 8601). |
| `--note` | Free text stored with the evidence entry. |
| `--expected-sha256` | The SHA-256 taken when the file was downloaded. Intake stops if the file does not match. One file per command. |
| `--map`, `--delimiter`, `--encoding`, `--ts-format`, `--assume-tz` | For files that are not standard: see [step 2](#step-2-check-how-the-columns-map) and [Files that are not plain UTF-8 CSV](#files-that-are-not-plain-utf-8-csv). |
| `--accept-unaccounted-lines` | Store what parses even when lines are not accounted for: see [When intake stops](#when-intake-stops). |
| `--max-uncompressed-gb` | The largest total uncompressed size of a zip, in GB (default 200). |
| `--aggregated-by` | For Stats API files: `day`, `week` or `month` (see [step 4](#step-4-add-sendgrids-daily-counts-recommended)). |

For each file, intake prints its evidence number, SHA-256, size and custody. For an activity export it also prints
the records parsed and rejected, the timestamps it could not use, the time span and the column mapping. Then come
`NOTE:` lines (information) and `WARNING:` lines (need attention). Intake exits with code 1 when it printed a
warning.

**Several exports.** Intake each slice or support file with its own window and filter. One command can take several
files, but they all get the same options, so group only files made with the same window and filter:

```bash
valkyrie-ir intake "$CASE" "$CASE"/evidence/part-*.csv --source sendgrid-activity-csv \
  --requested-start 2026-10-07T00:00:00Z --requested-end 2026-10-08T00:00:00Z --filter "API key: dev-key"
```

Overlapping slices are fine: a record found in more than one export is counted once in the report.

**Re-running after a failure.** Each file is committed to the case, and recorded in the audit log, before the next
one is read. If a file fails, the files before it stay in the case and the error lists them. Fix the problem and run
the same command again: a file already in the case at the same path with the same SHA-256 is skipped with a note. A
file whose content is already in the case under another path is refused.

### Zip files and bulk exports from SendGrid support

Intake a zip as it is. Its members are extracted into `analysis/valkyrie/extracted/`, made read-only, and judged by
their content, not their name:

- A member that parses as the source you asked for is parsed.
- A member that does not is recorded as not parsed, with the reason: for example a README, Stats API JSON during an
  activity intake, a zip inside the zip, or a CSV with no recognised timestamp column, another delimiter or
  encoding, or unaccounted lines. Intake warns and exits with code 1. The other members are parsed.
- A member identical to evidence already in the case is recorded and not parsed again.
- macOS `__MACOSX/` and `._` entries are skipped.

The intake options apply to every member. A `--map` column must exist in at least one member.

To parse members that were not parsed, intake the same zip again with the options that fit them:

```bash
valkyrie-ir intake "$CASE" "$CASE/evidence/support_export.zip" --source sendgrid-activity-csv \
  --delimiter ';' --map 'Event Time=ts'
```

Only members not yet parsed are read, and only when their last attempt used different options. Each member keeps
its evidence number and the window and filter recorded at the first intake (unless you give new ones). `case.json`
records each earlier attempt under `retries`.

Intake refuses these zips, with exit code 3 and nothing changed:

- **Encrypted members.** Decrypt a copy with the password from the sender, keep the original and its hash, put the
  decrypted files in `evidence/` and intake those.
- **Compression methods Python cannot read**, such as Deflate64, which Windows Explorer writes for large files.
  Extract a copy with 7-Zip or `unzip` into `evidence/`, keep the original zip and its hash, and intake the extracted
  files.
- **A total uncompressed size above `--max-uncompressed-gb`** (default 200), a member with a compression ratio above
  1,000, and damaged or truncated zips.

### Files that are not plain UTF-8 CSV

| The file | Option |
|---|---|
| Was re-saved by Excel on Windows | `--encoding cp1252`. (`latin-1` also works, but reads the euro sign and curly quotes as control characters.) The file is converted to a temporary UTF-8 copy under `analysis/valkyrie/work/`, which is deleted after parsing. The hash and record IDs are those of the original. |
| Is UTF-16 ("Unicode text") | `--encoding utf-16` (little-endian). Big-endian UTF-16 is refused: convert a copy, for example with `iconv -f UTF-16BE -t UTF-8`, keep the original and its hash, and intake the copy. |
| Uses another separator | `--delimiter ';'` (a single character; a tab is `--delimiter $'\t'` in bash). |
| Has localised dates | `--ts-format`, a strptime format tried before the built-in formats, for example `'%d/%m/%Y %H:%M'`, `'%m/%d/%Y %I:%M %p'` (US Excel, AM/PM) or `'%d/%m/%Y %H:%M:%S %z'` (with an offset). |
| Has local times without an offset | `--assume-tz America/New_York` (any time zone name). The default is UTC. |

**Timestamps read without options:** 10-digit UNIX seconds, 13-digit milliseconds, UNIX seconds with a fraction,
14-digit `yyyymmddHHMMSS`, and text with `Z`, a numeric offset or a `UTC`/`GMT` suffix. Text without a zone, and
14-digit values, are read in the `--assume-tz` zone and flagged in the report as assumed. A `--ts-format` with `%z`
gives an exact instant and is not flagged. Anything else is left unparsed and counted.

**Implausible timestamps.** A time before 2009-01-01, or two days or more after the intake, is implausible: a
placeholder such as `1970-01-01`, `0001-01-01` or `9999999999`, or a misread format. The record is kept with its
timestamp text (`ts_raw`) but without a time (`ts_utc` is empty). `case.json` counts these records under
`ts_implausible` and intake warns. The report lists them and keeps them out of spans, edges, gap checks and series.

### When intake stops

Intake accounts for every physical line of a CSV: the header, the lines of each parsed and each rejected record (a
quoted value can span lines), and blank lines between records. It also looks inside multi-line values for lines
shaped like a separate record: a timestamp in the timestamp column followed by the delimiter. That is what records
merged by an unclosed quote look like.

Intake stops with exit code 3, and stores nothing from the file, when:

- **The first line looks like data, not a header**, for example a chunk cut with `split`. Put the header line back on
  a copy and intake the copy.
- **Lines are not accounted for, or lines inside values look like separate records.** Both usually mean an unclosed
  quote swallowed records. The error gives the first physical line to look at (the header is line 1; `sed -n 'Np'
  FILE` prints line N). To store what parses anyway, run again with `--accept-unaccounted-lines`. Intake then warns
  how many records the file may hold (`records_upper_bound` in `case.json`) and whether that could reach the export
  cap.
- **Records are not valid UTF-8 and no `--encoding` was given.** The file was probably re-saved by Excel. Run again
  with `--encoding cp1252`, or with `--encoding utf-8` to read it as UTF-8 and store those records as rejected.
- **No timestamp column was found.** Name it with `--map 'COLUMN=ts'`.
- **The file does not match `--expected-sha256`.**

Records the CSV reader rejects for other reasons (for example a wrong number of fields) do not stop the intake.
They are stored as rejected, intake warns, and the report lists them by line number.

### Correcting the window, filter or source later

```bash
valkyrie-ir evidence annotate "$CASE" 1 \
  --requested-start 2026-10-07T00:00:00Z --requested-end 2026-10-08T00:00:00Z \
  --filter "API key: dev-key"
```

The number is the evidence number intake printed. `annotate` also sets `--received-from`, `--collected-utc`,
`--note`, and for Stats API files `--aggregated-by`. Each change is recorded in the audit log and in the evidence
entry's `annotations`. Annotating a zip changes every member of that zip.

Do not edit `case.json` by hand. Commands refuse to run after an edit made outside `valkyrie-ir`.

## Step 4. Add SendGrid's daily counts (recommended)

The Stats API gives SendGrid's own daily counts. The report compares them with the exports and shows, for each day,
whether the exports hold every message SendGrid processed.

1. Create a **new** restricted API key with read-only Stats access. Never use the leaked key.
2. Pull the counts into `evidence/` and keep the response unchanged:

   ```bash
   read -rs SG_STATS_KEY        # paste the new read-only key, then press Enter
   chmod u+w "$CASE/evidence"
   curl -sS -H @- -o "$CASE/evidence/stats-day-2026-10-06_2026-10-09.json" \
     "https://api.sendgrid.com/v3/stats?start_date=2026-10-06&end_date=2026-10-09&aggregated_by=day" \
     <<<"Authorization: Bearer $SG_STATS_KEY"
   chmod -R a-w "$CASE/evidence"
   ```

   curl reads the key from standard input (`-H @-`), so the key does not appear in the process list.

3. Intake the file, with the aggregation you asked for and the time of the pull:

   ```bash
   valkyrie-ir intake "$CASE" "$CASE/evidence/stats-day-2026-10-06_2026-10-09.json" \
     --source sendgrid-stats-json --aggregated-by day --collected-utc 2026-10-09T15:30:00Z
   ```

Notes:

- Accounts in the EU region use `https://api.eu.sendgrid.com`.
- For subusers, also pull `/v3/subusers/stats?subusers=NAME&start_date=...&end_date=...&aggregated_by=day`. The
  report compares subuser rows only when the activity exports have a subuser column.
- A positive delta means SendGrid processed more messages that day than the exports hold.
- Pull the same days again later if you like: a day pulled before it ended can grow. Values are never added
  together, across files or when a day repeats inside one file (for example two pulls joined with `jq -s add`). The
  highest value is used, differing values are listed in the report, and `case.json` lists every value read under
  `stats_repeats`.
- Weekly and monthly files are not compared with daily activity. Without `--aggregated-by`, intake detects the
  aggregation from the dates: dates a whole number of weeks apart are taken as weekly and dates 28 to 31 days apart
  as monthly, with a warning. A file with a single date cannot show it: it is taken as daily, with a note. Correct
  it with `valkyrie-ir evidence annotate "$CASE" N --aggregated-by week` (or `month`, or `day`).
- SendGrid does not document the time zone of the Stats API's day boundaries, so counts can shift between adjacent
  days.
- A failed pull saves an error body instead of statistics. Intake refuses it.

## Step 5. Run the report

```bash
valkyrie-ir sendgrid report "$CASE"
```

The command writes:

- `reports/sendgrid-triage-<time>.md`: the report to read;
- `reports/sendgrid-triage-<time>.json`: the same content as JSON;
- `analysis/valkyrie/results/sendgrid-<time>/`: CSV tables behind the report (see [Output files](#output-files));
- an audit log entry with the SHA-256 of every output.

`<time>` is the UTC time of the run, for example `20261009T172314Z`. A report never overwrites another: a second
report in the same second gets a `_02` suffix. `--top N` sets the rows per table in the Markdown and JSON (default
25).

The command prints the paths, then each item of section 1 of the report: `WARNING:` lines need attention, `NOTE:`
lines are information (for example duplicates counted once). It exits with code 1 when section 1 lists anything that
needs attention, or when no activity was analysed.

**Read section 1 of the report first.** [Reading the report](#reading-the-report) explains every section.

The report always reads the whole case. Run it again after every intake, annotation or enrichment import.

## Step 6. See who was targeted

Section 8 of the report, "Targeting: who was sent to", answers who received the mail. It is built offline from the
recipient domains, subjects and senders in the exports, with no DNS or web lookups:

- **Recipient domain types:** consumer mailbox (`gmail.com`, `web.de`, `qq.com` ...), ISP mailbox (`comcast.net`,
  `orange.fr` ...), education (`.edu`, `.ac.uk` ...), government (`.gov`, `.gob.es`, `.gouv.fr` ...), military,
  international organisation, or organisation or other.
- **Organisations targeted:** organisation domains by recipients, with outcomes, openers, clickers, country and mail
  host.
- **Countries:** inferred from the recipient domains.
- **Mail hosting:** the provider of the MX host SendGrid recorded for deliveries (Google, Microsoft 365, Proofpoint,
  Mimecast ...).
- **Campaigns:** messages grouped by From address and normalised subject.
- **Languages and scripts** of the subjects, and language by recipient country.
- **Trends:** concentration, outcomes per recipient, personalisation, senders impersonating the recipient's own
  domain, repeat recipients and the earliest sends.

The classifications come from dated, hand-compiled tables in `src/valkyrie_ir/knowledge/`; section 8 states the date
they were compiled. They are incomplete, and every result built on them is a heuristic. The report shows recipient
domains, never recipient addresses. Message bodies are not in the exports, so the content analysis rests on
subjects and senders only. [Section 8](#8-targeting-who-was-sent-to) below gives the details.

## Step 7. List the recipients (restricted)

To answer exactly who was sent to, for example for breach notification:

```bash
valkyrie-ir sendgrid recipients "$CASE" --include-personal-data
```

This is the only command that writes recipient addresses out. `--include-personal-data` is required. It writes to
`analysis/valkyrie/restricted/recipients-<time>/`. On Linux and macOS the folders are readable only by you (0700)
and the files are 0600. On Windows these permissions are not applied: the folders keep the access rights they
inherit from the case folder, so keep the case in a folder only you can open.

| File | Contents |
|---|---|
| `recipients.csv` | Every address with its domain, organisation domain, domain type, country, sends, messages, campaign IDs, outcomes (delivered, bounced or blocked, dropped, deferred), opens, clicks, spam reports, unsubscribes, first send, first click, last event, and the record ID of its first record |
| `clicked.csv` | Every recipient who clicked, with clicks, first and last click, the clicked link domains and campaign IDs |
| `campaign_recipients.csv` | One row per campaign and recipient |
| `earliest_recipients.csv` | The first 1,000 sends in time order. The sender's own test addresses often appear here. |
| `repeat_recipients.csv` | Addresses sent more than one message, most first |
| `README.txt` | What the files are and how to handle them |

Campaign IDs match the report made from the same evidence. Cells a spreadsheet could read as a formula start with an
apostrophe. Every file is hashed into the audit log and checked by `verify`. Treat the folder like the evidence
itself and share it only with people who need it.

## Step 8. Enrich with a language model (optional)

Company descriptions, industry sectors, subject translations and the intent of each campaign need world knowledge.
They come from a language model or an analyst, never from `valkyrie-ir` itself, and stay apart from the evidence.
The report labels them "model-generated, unverified".

### Export the questions

```bash
valkyrie-ir sendgrid enrich-export "$CASE"
```

This writes `analysis/valkyrie/enrichment/export-<time>/` and prints its path:

| File | Contents |
|---|---|
| `domains.csv` | The largest organisation domains (`--domains`, default 500) with recipient counts and the offline hints (domain type, country, mail host), plus empty answer columns |
| `subjects.csv` | The largest campaigns (`--subjects`, default 300) with sender, subject template, an example subject, counts, script and language guess, plus empty answer columns |
| `vocabulary.json` | The allowed sectors, intents and confidence values, and the length limits |
| `README.md` | Instructions for whoever fills the answers |
| `export.json` | Hashes of the files above |
| `filled/` | Where the answer files go |

The questions contain no recipient addresses. Subjects can still contain names.

Keep the folder path in a variable for the next commands (folder names sort by time, so this takes the newest):

```bash
EXPORT=$(ls -d "$CASE"/analysis/valkyrie/enrichment/export-* | tail -n 1)
```

### Fill the answers

Choose one way.

**Claude Code, with no API key.** Start [Claude Code](https://code.claude.com/docs/en/overview) in the `valkyrie`
repository folder and run the skill with the export folder (`echo "$EXPORT"` prints its path):

```text
/sendgrid-enrich <export folder>
```

Claude Code finds the skill through the symbolic link `.claude/skills/sendgrid-enrich`. On Windows, Git checks out
symbolic links as plain text files unless they are enabled: clone with `git clone -c core.symlinks=true ...`
(this needs Developer Mode or administrator rights), or delete the file `.claude\skills\sendgrid-enrich` and copy
the folder `skills\sendgrid-enrich` in its place.

The skill writes `filled/domains-01.csv`, `filled/subjects-01.csv` and so on. It grants no tool approvals, so its
file writes and commands go through your normal Claude Code permission settings. Then import the answers, naming
who reviewed them:

```bash
valkyrie-ir sendgrid enrich-import "$CASE" "$EXPORT" \
  --enriched-by "Claude Code (sendgrid-enrich skill), reviewed by J. Analyst"
```

**A model API.** `enrich-run` sends the questions in batches, validates every answer, asks again once for rejected
answers, and imports the result:

```bash
# Claude API (default model claude-opus-5-5; --model to choose another)
export ANTHROPIC_API_KEY='...'
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider anthropic --allow-external

# OpenAI or Google Gemini (name the model)
export OPENAI_API_KEY='...'          # for Gemini: GEMINI_API_KEY or GOOGLE_API_KEY
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider openai --model MODEL --allow-external
```

**A local model: nothing leaves the machine.** Any server with an OpenAI-compatible API works, for example Ollama, LM
Studio, the llama.cpp server or vLLM. With Ollama:

```bash
ollama pull MODEL
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider openai-compatible \
  --base-url http://localhost:11434/v1 --model MODEL
```

**By hand.** Fill the answer columns described in the export's `README.md` and save the files as
`filled/domains*.csv` and `filled/subjects*.csv`, then run `enrich-import` as above.

Rules for `enrich-run`:

- A hosted API receives the export's domains, senders and subjects with their counts, never recipient addresses.
  `--allow-external` is required for every endpoint that is not on this machine (localhost). A model server on
  another machine counts as external, and plain `http://` to it is refused: use `https://`.
- API keys are read from the environment only: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` or
  `GOOGLE_API_KEY`, and `VALKYRIE_LLM_API_KEY` for an OpenAI-compatible server that needs one. Keys are never written
  to the case.
- `--base-url` also points a hosted provider at a gateway or proxy.
- Answers go to `filled/<domains|subjects>-<provider>-<time>.csv`. Every request and response is kept in
  `llm-<time>/transcript.jsonl` in the export folder. The audit log records the provider, model and endpoint.
- Other options: `--only domains` or `--only subjects`; `--batch N` rows per request (default 25); `--timeout`
  seconds per request (default 180); `--no-import` to write the answers without importing them (run `enrich-import`
  afterwards); `--enriched-by TEXT` to add, for example, the reviewer's name to the recorded provenance.
- Requests the server answers as busy or failed (for example HTTP 429 or 503) are retried with increasing waits.
  Batches that still fail are listed as warnings, the answers that did arrive are imported, and the command exits
  with code 1.
- A refused API key (HTTP 401 or 403), an unreachable server or a request that exceeds `--timeout` stops the run with
  exit code 3 and nothing imported. The transcript up to that point is kept and recorded in the audit log.
- The request formats are tested against a local stand-in server, not the live APIs. Check the transcript of your
  first run with each hosted provider.

### What the import checks

The import refuses all answers, and lists the problems, if any answer file has:

- a key that is not in the export, or a key answered twice;
- a sector or intent outside the lists in `vocabulary.json`, or a confidence other than `high`, `medium` or `low`;
- an answered row without a confidence;
- text longer than the limits in `vocabulary.json`;
- missing columns, or text that is not UTF-8.

It also refuses an export whose question files changed after `enrich-export` wrote them. Fix the rows it names and
run it again. Valid answers are copied to `analysis/valkyrie/enrichment/import-<time>/`, hashed into the audit log
and stored in the case. When a key is answered in several imports, the latest import is used.

### Enrichment in the report

The next report fills section 9, "Model-assisted enrichment (model-generated, unverified)". Subjects are written by
the sender and may try to steer a model. Check these values before relying on them, for example before notifying an
organisation.

## Step 9. Verify before you share

```bash
valkyrie-ir verify "$CASE"
```

`verify` checks:

- every evidence file and every recorded output, by hashing them again;
- that every evidence entry in `case.json` matches the intake that recorded it;
- every stored record against its verbatim values: the record and row hashes, the timestamp text, originating IP,
  event, recipient and message ID;
- that the store holds no rows for evidence missing from the manifest, and that no extraction or working copy was
  left behind by an interrupted intake;
- the audit chain;
- that every file in `reports/` and `analysis/valkyrie/results/` is recorded in the audit log.

It prints `PROBLEM:` lines and exits with code 1 when a check fails.

Section 12 of every report states the audit head it was made from. On a shared copy of the case, check that the log
was not cut short:

```bash
valkyrie-ir verify "$CASE" --expect-head HASH_FROM_THE_REPORT
```

Paths inside the case are recorded relative to the case directory, so a copied or moved case checks its own files. A
hand-edited `case.json` is refused in a copy as in the original. Evidence intaken from outside the case keeps its
absolute path, and `verify` says so when a copy points at the original's file.

## Reading the report

Conventions in the report:

- Strings shown as code (`like this`) come from the evidence and may be attacker-controlled. They are escaped,
  shortened, and stripped of control characters; domains are defanged (`example[.]com`).
- Every list says "Showing N of M". The full lists are in the CSV tables.
- `n/a` means the value needs a column that the exports do not have. It is never a zero. In the JSON it is `null`;
  in the CSV it is an empty cell under a header marked `(n/a: reason)`. When only some exports lack the column, the
  table says which, and its counts cover the others.
- "Not in this export" means the column is absent; "empty" means the column exists but holds nothing. Neither proves
  that something did not happen.
- A `record_id` identifies one record. `valkyrie-ir show` prints it ([Looking up a record](#looking-up-a-record)).
- In the CSV tables, cells a spreadsheet could read as a formula start with an apostrophe.

### 1. Read this first

Every problem found in the coverage, one per line. If nothing needs attention, it says that no coverage problems
were detected, which is not proof of completeness. The items include:

- **An export at the 1,000,000-event cap** (or within 1% of it), and which end of the requested window is missing.
  This is judged on send (`processed`) events: opens and clicks of the same messages can arrive hours after the
  sends.
- **Edges that fall short of the requested window**, or events outside it.
- **Minutes without sends.** Per export: minutes inside the requested window with no send events (or with no
  records at all, for an export without send events). Across all exports: minutes with no send in any export, which
  is how a missing or empty slice shows up.
- **Exports that cannot show missing sends**, because they have no event column or no send events. The time they
  cover is reported as not evaluable, never as a gap.
- **Time between the requested windows** that no export asked for.
- **Records that could not be parsed**, and lines accepted with `--accept-unaccounted-lines`.
- **Timestamps** that could not be parsed, that carried no time zone (read as the `--assume-tz` zone), or that are
  implausible.
- **Key fields absent from an export:** `event`, `message_id`, `email`, `originating_ip`, `api_key_id`.
- **Other gaps:** no requested window recorded, an export with no records, zip members not parsed, repeated column
  names, click URLs whose host could not be read.
- **The comparison with SendGrid's daily counts**, per day, when Stats API output is in the case.
- **Information** (printed as `NOTE:`): records found in several exports and counted once, zip members identical to
  other evidence, recipient values with no domain, and days where the exports match the Stats API exactly.

### 2. Evidence

One row per evidence file: ID, file name, SHA-256, size, source, role, records parsed and rejected, the requested
window, the export filter and the custody line. The role is `parsed`, `container` (a zip), `member-not-parsed`,
`member-duplicate` or `member-skipped`. Custody says whether the file matched a collection-time hash
(`--expected-sha256`), or which zip it came from. Evidence that was writable at intake is named below the table.

### 3. Coverage per export

For each activity export:

- records parsed and rejected, and whether the export cap was reached, nearly reached or possibly reached (with
  unaccounted lines);
- timestamps not parseable and implausible;
- the span of send events and the span of all events, and how many non-send events follow the last send;
- the sort order and timestamp precision;
- the requested window and the **missing part**: `none detected`, `start`, `end`, `both`, `unknown`,
  `whole window` or `not evaluable`. `start`, `end` and `both` are reported only for an export at or near the cap;
  otherwise sends that start or end well inside the window give `unknown`;
- the export filter, and the fields this export does not have;
- tables of minutes without sends, records with an implausible timestamp and rejected records (by line number;
  the section says whether that is the physical line or the CSV reader's count);
- **field population** by event type: for `api_key_id`, `credential_id`, `originating_ip`, `outbound_ip`,
  `message_id` and `recv_message_id`, how many records have the field filled and how many empty, or `n/a` when the
  column is absent. Check here before concluding that `api_key_id` is empty: it can be filled on some event types
  only.

"All exports together" follows when there are several exports or any gap. It says how duplicates across exports were
matched: on identical rows when the exports have the same columns, otherwise on the fields every export has, with
times compared to the second. It then gives the result of the check for minutes with no send in any export, the
exports that are not evaluable, the gaps (longest first) and the time between requested windows.

### 4. Timeline

- Records analysed after removing duplicates across exports, and records without a usable timestamp.
- The span of usable timestamps.
- Messages (distinct message IDs, and those with a send event).
- Send requests: distinct `recv_message_id` values (exact), or the `message_id` prefix before the first `.` when
  `recv_message_id` is absent (heuristic).
- Recipients: distinct addresses, counted and not listed.
- The first and last send, each with its originating IP, evidence number, parsed record number, timestamp as
  exported, message ID and `record_id`.
- The busiest minute.
- A per-hour table (records, sends, delivered, bounced or blocked, dropped, spam reports). Over 168 hours, the table
  is per day and the hourly series is in `hourly.csv`. Periods without records show zeros over a span of at most
  400 days: the requested windows together with the first and last timestamps, or, when that is longer, the
  requested windows alone, the first and last timestamps, or the 400-day stretch holding the most records. Outside
  that span only periods with records are listed, and section 1 says so.

### 5. Sending sources

- **Originating IPs**: the clients that made the send requests, which is the abuser's infrastructure if the key was
  abused. Each row gives the IP class, sends, records, messages, send requests, API keys, and first and last seen.
- **API key IDs** seen in the rows, with sends, records, originating IPs, and first and last seen.
- **Recipients per send request**: minimum, median, 90th percentile and maximum. This shows how the sender batched
  its sends.
- **SendGrid outbound IPs** that carried the mail.

### 6. Content (attacker-controlled)

- **From addresses**, lower-cased, with `%40` and the full-width `＠` read as `@`. A display name is shown only when
  the address always uses the same one; otherwise the number of different display names is given.
- **Subjects**, with every e-mail-like token replaced by `<email>` before counting.
- **Domains of clicked links**, grouped on their IDNA ASCII form (Python's IDNA 2003 codec), so full-width spellings
  of one host count together. A non-ASCII host is shown as `xn--...` next to its Unicode form and flagged `IDN`,
  and flagged again when one label mixes scripts (for example Cyrillic and Latin), so look-alike hosts can be told
  apart.

### 7. Recipients and outcomes (counts only)

Records per event type; recipient domains with recipients, sends, delivered, bounced or blocked, dropped, deferred
and spam reports (values with no readable domain are counted in the row `(no domain)`); and the bounce, drop and
deferral reasons, with e-mail-like tokens replaced.

### 8. Targeting: who was sent to

Present when the case holds a parsed activity export. A summary comes first: recipients and domains, the share at
mailbox domains and at organisation domains, the share held by the 10 largest domains, outcomes per recipient,
personalisation, the number of campaigns and the subject languages. Then:

- **8.1 Recipient domain types.** The type comes from the domain alone: a known consumer or ISP mailbox domain, or a
  registry suffix such as `.edu`, `.ac.uk`, `.gov`, `.gob.es` or `.mil`. Everything else is "organisation or other".
- **8.2 Organisations targeted.** Organisation domains by recipients, excluding mailbox domains, with outcomes,
  openers and clickers, the country (with its basis) and the mail host. Subdomains are folded into the registrable
  domain heuristically, without the Public Suffix List.
- **8.3 Consumer and ISP mailbox providers**, when any recipient uses one.
- **8.4 Countries.** From a country-code TLD (`.de`, `.co.uk`), the home country of a national mailbox provider
  (`web.de`, `mail.ru`), or the US-only `.gov` and `.mil`. Generic TLDs (`.com`, `.org`), international providers
  (`gmail.com`) and country codes sold for generic use (`.io`, `.co`, `.me` ...) give no country, and the report says
  so instead of guessing. A domain's country is where its registry or provider is, not where the recipient lives.
- **8.5 Mail hosting**, when the exports have an `mx` column: the provider of the most common MX host recorded per
  recipient domain. For an organisation, Google means Google Workspace and Microsoft 365 means Exchange Online.
- **8.6 Campaigns.** A campaign is the set of messages with the same From address and the same subject after
  normalisation: the subject is lower-cased, addresses become `<email>`, the recipient's own domain, organisation,
  mailbox name and first name become `<rcpt-domain>`, `<rcpt-org>`, `<rcpt-mailbox>` and `<rcpt-name>`, and words
  containing a digit become `#`. A From address in the recipient's own domain becomes, for example,
  `billing@<rcpt-domain>`. This merges per-recipient personalisation into one campaign. It is a heuristic, not a
  SendGrid object. Campaign IDs (`C0001` ...) are numbered by first send and are the same in every output made from
  the same evidence.
- **8.7 Languages, scripts and locales.** The script is exact. The language is a heuristic guess from
  script-specific letters, common words and diacritics, with a confidence; short subjects are often
  "undetermined". A language-by-country table shows locale targeting.
- **8.8 Trends.** Repeat sends (addresses sent to many times can be the sender's own monitoring or test inboxes), the
  earliest sends (often the sender's test addresses), and the recipients sent the most messages, by domain only.

### 9. Model-assisted enrichment (model-generated, unverified)

Until an enrichment import exists, this section says how to make one
([step 8](#step-8-enrich-with-a-language-model-optional)). After an import it shows:

- the imports and who filled them, with the hashes of the answer files;
- coverage: how many organisation domains and campaigns have answers;
- **9.1 Sectors**: recipients by sector;
- **9.2 Organisations**, with their descriptions;
- **9.3 Intent**: campaigns and sends by intent;
- **9.4 Campaign subjects, translated**, with intent, impersonated brand and theme.

Everything here is context for the analyst, not evidence.

### 10. Reconciliation with SendGrid statistics

Until Stats API output is in the case, this section says how to pull it
([step 4](#step-4-add-sendgrids-daily-counts-recommended)). After an intake it shows one row per day and scope:

- SendGrid's processed count and request count;
- the exports' processed messages: distinct message IDs with a send event that UTC day;
- the delta;
- a comparison note, for example how many of the day's 1,440 minutes have sends in the exports.

When some exports' sends cannot be counted (no event or `message_id` column, or no send events), the exports' figure
is a lower bound (`≥ N`) and the delta an upper bound (`≤ N`). A table of values that differ between pulls follows,
then notes on the comparison.

A positive delta has several candidate causes: the export cap or gaps between slices, activity retention expiry,
subusers or regions not exported, or a scope mismatch with the stats query. The report does not choose between
them.

### 11. What the evidence cannot show

What the exports cannot show, always including:

- calls to the SendGrid API that send no mail: API key validation (such as `GET /v3/scopes`), key creation or
  deletion, contact exports, settings changes;
- who created, used or revoked an API key, and from where, beyond the originating IP of send events;
- events outside the exported windows, and events after each export was made;
- whether delivered mail reached the inbox; "delivered" means the receiving server accepted it;
- activity that aged out of SendGrid's Email Activity retention before it was exported.

Then the gaps of this case: for example which key sent each message when `api_key_id` is absent or empty in every
record, fields no export has, records beyond the cap, rejected or implausible records, and zip members not parsed.
For what to ask SendGrid support, see
[What to request from SendGrid support](reference/sendgrid-evidence-sources.md#what-to-request-from-sendgrid-support).

### 12. Method

How the numbers were made: hashing, record IDs, duplicate matching, timestamp parsing, coverage edges, series spans,
link-host conversion, and the meaning of `n/a` and empty. It ends with the audit head for
`valkyrie-ir verify --expect-head`.

## Output files

All paths are inside the case. `<time>` is a UTC time such as `20261009T172314Z`.

| Path | Written by | Contents |
|---|---|---|
| `case.json` | `case init`, `intake`, `evidence annotate`, `case repair` | The manifest |
| `logs/valkyrie-audit.jsonl` | every command that writes to the case, and `show` | The hash-chained audit log |
| `logs/manifests/<sha256>.json` | every command that changes `case.json` | Each recorded version of `case.json`, used by `case repair` |
| `analysis/valkyrie/evidence.duckdb` | `intake`, `enrich-import`, `enrich-run`, `case repair` | The store: every record verbatim, with its provenance |
| `analysis/valkyrie/extracted/` | `intake` of a zip | Extracted zip members (read-only) |
| `reports/sendgrid-triage-<time>.md`, `.json` | `sendgrid report` | The report |
| `analysis/valkyrie/results/sendgrid-<time>/` | `sendgrid report` | The CSV tables below |
| `analysis/valkyrie/restricted/recipients-<time>/` | `sendgrid recipients` | Recipient addresses ([step 7](#step-7-list-the-recipients-restricted)) |
| `analysis/valkyrie/enrichment/export-<time>/` | `enrich-export`, `enrich-run` | Questions, `filled/` answers and `llm-<time>/transcript.jsonl` |
| `analysis/valkyrie/enrichment/import-<time>/` | `enrich-import`, `enrich-run` | The validated answers and `import.json` |

The CSV tables in `analysis/valkyrie/results/sendgrid-<time>/`:

| File | Contents |
|---|---|
| `minute_series.csv` | Per minute: records, sends, delivered, bounced or blocked, dropped, deferred, opens or clicks, spam reports |
| `hourly.csv`, `daily.csv` | The same counts (without deferred and opens or clicks) per hour and per day |
| `events.csv` | Records per event type |
| `empty_minute_ranges_per_export.csv` | Minutes without sends, per export |
| `empty_minute_ranges_all_exports.csv` | Minutes without a send in any export |
| `field_population.csv` | Per export, event type and field: filled, empty or absent |
| `rejected_records.csv` | Rejected records by line, with the error types |
| `implausible_timestamps.csv` | Records with an implausible timestamp |
| `stats_reconciliation.csv` | The section 10 table, when Stats API output is in the case |
| `originating_ips.csv`, `api_keys.csv`, `outbound_ips.csv` | Sending sources |
| `senders.csv`, `subjects.csv`, `link_domains.csv` | Content |
| `recipient_domains.csv`, `reasons.csv` | Recipient domains with outcomes; bounce, drop and deferral reasons |
| `recipient_domains_classified.csv` | Every recipient domain with its type, organisation domain, country, mail host and outcomes |
| `domain_types.csv`, `organisations.csv`, `mailbox_providers.csv`, `countries.csv` | Targeting tables |
| `mail_hosts.csv` | Mail hosting, when the exports have an `mx` column |
| `campaigns.csv`, `campaign_hourly.csv`, `campaign_link_domains.csv` | Campaigns, their sends per hour and their clicked link domains |
| `languages.csv`, `scripts.csv`, `locales.csv` | Subject languages and scripts, and language by recipient country |
| `earliest_sends.csv`, `repeat_recipients_by_rank.csv` | The `--top` earliest sends and most-sent recipients, by domain only (event and recipient columns needed) |
| `enriched_domains.csv`, `enriched_campaigns.csv`, `sectors.csv`, `intents.csv` | Enrichment, after an import |

Apart from `earliest_sends.csv` and `repeat_recipients_by_rank.csv`, every table holds all rows, not just the
`--top` rows shown in the report.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Done, but something needs attention; the warnings are printed. `intake`: a warning about a file (for example no window or filter recorded, rejected records, a zip member not parsed). `sendgrid report`: section 1 lists a problem, or no activity was analysed. `verify`: a check failed. `sendgrid inspect`: no timestamp column was recognised. `case repair`: it changed the case, or with `--dry-run` it found something to repair. `sendgrid enrich-run`: some batches failed. |
| 2 | Usage error: a missing or unknown option. |
| 3 | Error. The failing step changed nothing. In a multi-file intake, the files before it stay in the case and are listed; running the same command again skips them. |
| 4 | Unexpected error: a bug, or an environment problem such as memory or disk space. One line is printed; set `VALKYRIE_DEBUG=1` to print the traceback. Run `valkyrie-ir verify` on the case before continuing. |
| 130 | Interrupted by Ctrl-C. 129: by SIGHUP (for example a dropped SSH session). 143: by SIGTERM. |

Errors start with `error:`, warnings with `WARNING:` and information with `NOTE:`.

## Looking up a record

```bash
valkyrie-ir show "$CASE" RECORD_ID
```

Give at least 8 characters of a `record_id` from the report or a CSV table. `show` prints the verbatim record with
its evidence number and parsed record number. The record contains personal data. The lookup is recorded in the audit
log.

## Recovering an interrupted intake

Ctrl-C, SIGTERM and SIGHUP stop an intake cleanly: the file being parsed is rolled back, the failure is recorded in
the audit log, and the files committed before it stay in the case. Run the same command again.

A `kill -9`, an out-of-memory kill or a power loss can stop an intake between writing `case.json` and recording it
in the audit log. Commands then refuse to run, because `case.json` no longer matches the log. Run:

```bash
valkyrie-ir case repair "$CASE" --dry-run   # shows what it would change
valkyrie-ir case repair "$CASE"
```

`case repair` compares `case.json` with the last recorded version in `logs/manifests/`. When the only differences
are evidence entries added by an interrupted intake (or a zip member retry it started), it:

- restores the recorded version of `case.json`;
- removes the store rows of evidence that is no longer in the manifest;
- removes leftover extractions and working copies;
- records what it did in the audit log;
- tells you which files to intake again.

It never touches evidence files and never changes existing audit entries; it refuses a damaged audit log. Any other
difference, such as a hand edit, is refused with exit code 3: `case repair` prints the path of the last recorded
version so that you can review it and copy it back yourself. `case repair` exits with code 0 when there is nothing to
repair, and with code 1 after a repair or a dry run that found something.

The next intake also removes, and records, store rows and extractions left by a killed intake.

## Privacy

The report's Markdown, JSON and CSV outputs contain:

- recipient counts and recipient domains, never the recipient column;
- subjects, bounce reasons and From display names with every e-mail-like token (containing `@`, `＠`, `﹫` or `%40`)
  replaced by `<email>` before counting;
- From addresses. A From address equal to the same record's recipient (the "sent from your own account" lure) is
  withheld, with its display name. Any other From address is shown as the sender identity, even if that address
  also received mail in another record;
- link domains, never full URLs.

These hold personal data and need the same care as the exports:

- `analysis/valkyrie/evidence.duckdb`, which keeps every row verbatim;
- `analysis/valkyrie/restricted/`, which holds recipient addresses after `sendgrid recipients
  --include-personal-data`;
- the output of `valkyrie-ir show`.

Enrichment exports hold domains, senders and subjects, but no recipient addresses. `enrich-run` sends them to the
model you choose; with a local model they stay on the machine.

## Troubleshooting

For installation problems, see [Getting started](getting-started.md).

| Message or symptom | What to do |
|---|---|
| `... is not a VALKYRIE case (no case.json)` | Check the path, or create the case with `valkyrie-ir case init`. |
| `... is not empty` at `case init` | Create the case in a new directory and copy the exports into its `evidence/` folder. |
| `case id ... must be 1-64 characters` | Rename the directory, or give `--case-id`. |
| `another valkyrie-ir command is running on this case` | Wait for it to finish. |
| `case.json changed outside valkyrie-ir` | If an intake was killed or the machine lost power, run [`case repair`](#recovering-an-interrupted-intake). Otherwise run `valkyrie-ir verify`. Change evidence details with `evidence annotate`. |
| `... is in a directory that contains the case` | Copy the file into the case's `evidence/` folder and intake the copy. |
| `... is writable; make evidence read-only` | `chmod -R a-w "$CASE/evidence"`. |
| `the first line does not look like a header` | Put the original header line back on a copy and intake the copy. |
| `no timestamp column found` | Find the column with `sendgrid inspect` and add `--map 'COLUMN=ts'`. |
| `... record(s) are not valid UTF-8` | Run again with `--encoding cp1252`. |
| `UTF-16 encoded; intake it with --encoding utf-16` | Add `--encoding utf-16`. For big-endian UTF-16, convert a copy to UTF-8. |
| Lines not accounted for, or lines that look like separate records | See [When intake stops](#when-intake-stops). |
| `... is already in the case as evidence N` | The same content is already intaken. Correct its details with `evidence annotate`. |
| A zip member `was not parsed` | Intake the same zip again with the options that fit that member. |
| Encrypted zip, or compression method 9 (Deflate64) | Extract a copy with 7-Zip (with the sender's password, for an encrypted zip) into `evidence/`, keep the original and its hash, and intake the extracted files. |
| `... exceeds the limit` for a zip | Raise `--max-uncompressed-gb`. |
| A file name containing `[ ] * ? { }` is refused (only where a symbolic link cannot be created, for example on Windows without symlink rights) | Rename a copy of the file and intake that. |
| `no column for originating_ip, api_key_id` (or other fields) | If an unmapped column holds the field, start a new case and intake with `--map 'COLUMN=FIELD'`. |
| `the API returned an error body, not statistics` | The Stats API pull failed. Check the key, its Stats scope and the dates, and pull again. |
| Wrong times, or many timestamps flagged as assumed | Start a new case and intake with the right `--ts-format` or `--assume-tz`. |
| `the evidence store ... is missing` | Create a new case and intake the same files to rebuild the store. |
| `sendgrid report` exits with code 1 | Read section 1 of the report: it lists what needs attention. |
| `enrich-run`: `Pass --allow-external ...` | Add `--allow-external` if the case owner allows sending the questions to that service, or use a local model. |
| `enrich-run`: `no API key: set ...` | Export the named environment variable. |
| `enrich-run`: `--model is required` | Name the model; only `anthropic` has a default. |
| `enrich-run`: `URLError ... Connection refused`, or a timeout | Start the model server, check `--base-url`, or raise `--timeout`. |
| `enrich-import`: `... changed after it was exported` | The question files were edited. Run `enrich-export` again and fill the new export. |
| `enrich-import`: `the answers were not imported` | Fix the rows the message names and run the import again. |
| Exit code 4 | Run `valkyrie-ir verify` on the case. To see the traceback, run the command again with `VALKYRIE_DEBUG=1`. |
