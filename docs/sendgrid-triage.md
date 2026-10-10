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
- [Sharing results](#sharing-results)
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

  Email Logs API JSON, Event Webhook batches and account configuration snapshots are planned for v0.2.0 (see the
  [roadmap](roadmap.md)). [SendGrid evidence sources](reference/sendgrid-evidence-sources.md) describes every source,
  its caps and retention, and what to request from SendGrid support. Some activity data expires after 3 days, so
  collect early.
- **What you asked for, for each export:** the time window and the exact filter, for example the API key filter in
  the console. Write them down when you make the export.
- **Optional: a new SendGrid API key with read-only Stats access**, to pull SendGrid's own daily counts
  ([step 4](#step-4-add-sendgrids-daily-counts-recommended)). Never use the key under investigation.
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
| `email` | Recipient address | `email`, `to_email`, `recipient`, `to`, `rcpt_to`, `recipient_email` (also `Recipient Email`), `email_address`, `to_address`, `recipient_address`, `to_email_address`, `recipient_email_address`, `rcpt` |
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

Check that a column maps to `email`. Recipient masking and the privacy gate are built from the recipient addresses
in that column (see [Privacy](#privacy)): when a parsed activity export has none, `sendgrid report`,
`sendgrid enrich-export`, `sendgrid enrich-run` and `sendgrid enrich-import` stop with exit code 3 and name the
evidence. Map the column at intake (`--map 'COLUMN=email'`, in a new case for a file already intaken), or give
`--no-recipient-column` to go on without masking for that export's recipients.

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

Overlapping slices are fine: a record found in more than one export is counted once in the report, and the order the
exports are intaken in does not change any count. Between exports that have a column for the event and the
recipient:

- Two records are copies of one event when their message ID, event, recipient and time truncated to the second are
  the same, and the other fields any of the exports has agree wherever both copies fill them. A field one copy
  leaves empty, or whose column its export does not have (for example `api_key_id`, empty in a console export and
  filled in a support bulk export, or `useragent`, only in the support export), is not a difference, as long as the
  copies of that message, event, recipient and second hold no two different values in it.
- The record analysed takes each field from the copy that fills it: the sends of a key are attributed to it when any
  copy carries the key ID, and a delivery keeps the reason a console export holds when the support copy leaves it
  empty.
- An export timed to the whole second (or to the minute, hour or day) either truncates its times or rounds them to
  the nearest unit. Which one is told from its copies in exports with finer times: a copy at half a second or later
  is written in its own second when truncated and in the next one when rounded. Copies of a message, event and
  recipient that each export holds once decide; without them, copies alone in their second do. Without either, the
  times are read as truncated. Section 3 ("Duplicates across exports") names the exports that round, and
  `coarse_times` under `cross_file.dedup.exports` in the JSON says for each export which was found and from how many
  copies.
- A record timed to the whole second (or coarser) is paired one to one, in time order, with the finer copies of the
  same message, event and recipient that its time stands for, and takes their second. Two clicks 0.7 seconds apart,
  at 10:00:04.920 and 10:00:05.620, are written 10:00:05 and 10:00:06 when rounded: each is matched with its own
  copy.
- A record of an export without a message ID column takes the message ID of the copies in another export with the
  same event and recipient at the same time whose other filled fields agree with it, when those name exactly one
  message, and is then matched with them. The same time is the same second when both are timed finer than a second;
  otherwise the finer copy's time as the coarser one's export writes it, truncated or rounded.
- Copies that differ in a field both fill are counted twice, and section 1 says how many records that concerns:
  record and event counts can then be too high by up to that number. Copies that cannot be matched safely are
  counted too, and section 1 names the exports, the time and how many records too many the counts can hold:
  - a copy without a message ID whose agreeing copies at that time name more than one message, or none;
  - copies of one message, event and recipient whose times can stand for the same instant (a whole second rounded
    stands for the half seconds around it, truncated for the second after it; when that could not be told, both)
    but that were not paired one to one, for example between an export that rounds and one that truncates with no
    finer copy. Per message, event and recipient and pair of exports, the bound is the smaller of two numbers: the
    records holding a copy from the first export and none from the second that are near a copy from the second,
    and the other way round.

An export without an event or a recipient column is matched only on records identical in every column, which needs
the same columns; section 1 gives, for the time it shares with another export, how many records can be counted
twice.

**Re-running after a failure.** Each file is committed to the case, and recorded in the audit log, before the next
one is read. If a file fails, the files before it stay in the case and the error lists them. Fix the problem and run
the same command again: a file already in the case at the same path with the same SHA-256 is skipped with a note. A
file whose content is already in the case under another path is refused.

### Zip files and bulk exports from SendGrid support

Intake a zip as it is. Its members are extracted into `analysis/valkyrie/extracted/`, made read-only, and judged by
their content, not their name:

- A member that parses as the source you asked for is parsed.
- A member that does not is recorded as not parsed, with the reason: for example Stats API JSON during an activity
  intake, a zip inside the zip, or a CSV with no recognised timestamp column, another delimiter or encoding, or
  unaccounted lines. Intake warns and exits with code 1. The other members are parsed.
- During an activity intake, a member whose first line names columns from [step 2](#step-2-check-how-the-columns-map)
  (or given with `--map`) only when split at another delimiter (a tab, `;`, `|` or `,`), or only when read as
  UTF-16, is recorded as "another delimiter", with the options to use: for example "intake the zip again with
  `--delimiter $'\t'` and `--encoding utf-16`" for an export Excel saved as "Unicode Text" (`.txt`). A member whose
  first line names columns with the given delimiter but is UTF-16 without `--encoding utf-16` is recorded with "UTF-16
  encoded; intake it with --encoding utf-16". Intake the zip again with those options to parse it. A member in UTF-16
  without a byte order mark cannot be read: the reason says to convert an extracted copy to UTF-8 and intake that.
- During an activity intake, a member is recorded as "not a CSV" when it is named as a document (`.md`, `.markdown`,
  `.rst`, `.pdf`, `.htm`, `.html`, `.rtf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.eml`, `.msg`), or, for a member not
  named `.csv`, `.tsv` or `.psv` (a `README`, `notes.txt`), when its first line names none of those columns with any
  of these delimiters. A member named `.csv`, `.tsv` or `.psv` whose first line names no such column with any of them
  is still tried, and a failure gives the parser's reason. The member's text is never quoted in a message, in
  `case.json` or in a report. A "no timestamp column found" message lists the header cells only when at least one of
  them names a column the tool recognises or one given with `--map`; otherwise it gives their number.
- A member identical to evidence already in the case is recorded and not parsed again.
- macOS `__MACOSX/` and `._` entries are skipped.

The intake options apply to every member. A `--map` column must exist in at least one member.

To parse members that were not parsed, intake the same zip again with the options that fit them:

```bash
valkyrie-ir intake "$CASE" "$CASE/evidence/support_export.zip" --source sendgrid-activity-csv \
  --delimiter ';' --map 'Event Time=ts'
```

Only members not yet parsed are read, and only when their last attempt used different options. Each member keeps
its evidence number, its annotations and the window and filter recorded at the first intake (unless you give new
ones). `case.json` records each earlier attempt under `retries`.

A member that is not needed, such as a README, can be acknowledged:

```bash
valkyrie-ir evidence annotate "$CASE" 4 --acknowledge-not-parsed
```

The report then lists it in section 1 as information (`NOTE:`), not as a problem, so it no longer makes the report
exit with code 1; section 11 still names it. On a zip, the option applies to each of its members that was not
parsed. It is refused for evidence that was parsed. An acknowledgement stays when the zip is intaken again and the
member fails for the same reason; `--no-acknowledge-not-parsed` withdraws it.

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
`--note`, for Stats API files `--aggregated-by`, and for zip members that were not parsed `--acknowledge-not-parsed`
([Zip files](#zip-files-and-bulk-exports-from-sendgrid-support)). Each change is recorded in the audit log and in the evidence
entry's `annotations`. Annotating a zip changes every member of that zip.

Do not edit `case.json` by hand. Commands refuse to run after an edit made outside `valkyrie-ir`.

## Step 4. Add SendGrid's daily counts (recommended)

The Stats API gives SendGrid's own daily counts. The report compares them with the exports and shows, for each day,
whether the exports hold every message SendGrid processed.

1. Create a **new** restricted API key with read-only Stats access. Never use the key under investigation.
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
25). The report refuses to run (exit code 3) when a parsed activity export has no column mapped to `email`;
`--no-recipient-column` writes it anyway, with recipient masking off for that export's recipients (see
[Privacy](#privacy)).
`--shareable` also writes a shareable report for readers outside the response team
([Sharing results](#sharing-results)), under the same rule.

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
- **Campaigns:** messages grouped by From address and normalised subject, with personalised subjects (the
  recipient's mailbox name, domain, organisation or name in any position), random codes, and rotated or spoofed
  senders merged into one campaign.
- **Languages and scripts** of the subjects, and language by recipient country.
- **Trends:** concentration, outcomes per recipient, personalisation, senders impersonating the recipient's own
  domain, recipients sent more than one message and the earliest sends.

The classifications come from dated, hand-compiled tables in `src/valkyrie_ir/knowledge/`; section 8 states the date
they were compiled. They are incomplete, and every result built on them is a heuristic. The report shows recipient
domains, never recipient addresses, and masks recipient mailbox names in subjects and senders (see
[Privacy](#privacy)). Message bodies are not in the exports, so the content analysis rests on subjects and senders
only. [Section 8](#8-targeting-who-was-sent-to) below gives the details.

## Step 7. List the recipients (restricted)

To answer exactly who was sent to, for example for breach notification:

```bash
valkyrie-ir sendgrid recipients "$CASE" --include-personal-data
```

This is the only command that writes recipient addresses out. `--include-personal-data` is required. It writes to
`analysis/valkyrie/restricted/recipients-<time>/` (a second export in the same second gets `_02`). `restricted/` and
the folder must be real directories: a symbolic link there is refused. On Linux and macOS the folders are readable
only by you (0700) and the files are 0600. On Windows these permissions are not applied: the folders keep the access
rights they inherit from the case folder, so keep the case in a folder only you can open.

| File | Contents |
|---|---|
| `recipients.csv` | Every address with its domain, organisation domain, domain type, country, sends, messages, records, `records_without_event`, `records_without_message_id`, campaign IDs and `campaign_keys` (`ID=key` pairs), outcomes (delivered, bounced or blocked, dropped, deferred), opens, clicks, spam reports, unsubscribes, first send, first click, last event, and the record ID of its first record |
| `clicked.csv` | Every recipient who clicked, with clicks, first and last click, the clicked link domains, campaign IDs and `campaign_keys` |
| `campaign_recipients.csv` | One row per campaign and recipient, with `campaign_key`, sends, delivered, failed, opens, clicks, records and `records_without_event` |
| `earliest_recipients.csv` | The first 1,000 sends in time order (sends at the same instant in order of record ID), with `campaign_key` and the recipient's `recipient_records_without_event`. The sender's own test addresses often appear here. |
| `repeat_recipients.csv` | Addresses sent more than one message, most first: messages (one per message ID, or per 'processed' record without one, or per record when an export has neither column), sends, records, `records_without_event`, `records_without_message_id`, campaigns, and the first and last send and record |
| `senders_also_recipients.csv` | From addresses that are also recipient addresses in the case (compared without a `+tag`), in full: how many From values spell it and one of them, records, `records_without_event`, `records_without_message_id`, messages, sends, recipients, records sent to that same address, campaign IDs and keys, and first and last time. Every shareable output shows them as `<recipient address>@<domain>`. |
| `senders.csv` | Every From address as normalised, with the form the shareable outputs show it in (`shown_as`: recipient names in the local part and domain masked, or `<recipient address>@<domain>`), whether it is also a recipient address, records, messages, sends and campaign IDs and keys |
| `README.txt` | What the files are and how to handle them |

A count that needs the event column (sends, delivered, opens, clicks ...) is empty for a row whose records all come
from exports without one, and is a lower bound when `records_without_event` is not 0; `messages` is empty when no
export has a `message_id` column, and a lower bound when `records_without_message_id` is not 0. An empty cell never
means 0. `clicked.csv` and `earliest_recipients.csv` need the event column: without one in any export they hold
their header only, and with it missing from some exports they leave those exports' records out. `README.txt` says
which, file by file. Campaign IDs match the report made from the same evidence; they are renumbered when evidence is added.
Campaign keys stay the same unless added evidence changes a campaign's grouping, so they link these files to later
reports.
Cells a spreadsheet could read as a formula start with an apostrophe. Every file is hashed into the audit log and
checked by `verify`. Treat the folder like the evidence itself and share it only with people who need it.

When the list is no longer needed, delete the folder and record the deletion:

```bash
valkyrie-ir sendgrid recipients "$CASE" --delete "$CASE"/analysis/valkyrie/restricted/recipients-<time>
```

The folder must hold only the files the export wrote; anything else (or a symbolic link) is refused and nothing is
deleted. The audit log records each deleted file with its SHA-256, and `verify` no longer expects the files; it
reports a deleted file that is present again. A file that changed since it was recorded is still deleted, with a
warning and exit code 1. The addresses remain in the evidence and in `analysis/valkyrie/evidence.duckdb`.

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
| `domains.csv` | The largest organisation domains (`--domains`, default 500) with recipients, sends (empty when none of the domain's records has an event column) and `records_without_event`, the offline hints (domain type, country, mail host), plus empty answer columns |
| `subjects.csv` | The campaigns with the most messages (`--subjects`, default 300; messages counted per message ID, or per 'processed' record without one, then records) with campaign ID and `campaign_key`, sender, subject template, an example subject, messages, sends (empty when none of the campaign's records has an event column), `records_without_event`, recipients, script and language guess, plus empty answer columns |
| `vocabulary.json` | The allowed sectors, intents and confidence values, and the length limits |
| `README.md` | Instructions for whoever fills the answers |
| `export.json` | Hashes of the files above, and a `privacy` block: the number of recipient addresses the privacy gate checked the files for, the evidence without a recipient column and whether recipient masking was `on`, `off` or `partial` (as in the report's JSON), the senders shown as `<recipient address>@<domain>`, and the names the privacy gate masked in each file |
| `filled/` | Where the answer files go |

The questions contain no recipient addresses. Like the report, `enrich-export` refuses a case with an activity
export that has no recipient column unless `--no-recipient-column` is given (`enrich-run` and `enrich-import` take
the same option). With that option, the recipients of that export are neither masked nor looked for, so the questions
can hold their addresses and names: the command's summary line, the README in the folder and the `privacy` block of
`export.json` say that recipient masking was off for that evidence, and the import commands they suggest carry
`--no-recipient-column`. The questions hold the campaign senders, templates and example subjects as the report shows
them, masked the same way (see [Privacy](#privacy)): a sender that is also a recipient address anywhere in the case
is `<recipient address>@<domain>`, recipient names in a sender's local part and in subjects are
`<rcpt-mailbox>` or `<rcpt-name>`, a subject sent from many one-off or rotated senders has
`<various From addresses>@...`, and templates and example subjects carry `<rcpt-domain>`, `<rcpt-org>` and
`<email>` where the recipient's domain, organisation or an address stood. The privacy gate checks every file before
`export.json` records its hash. Subjects can still contain other personal data the sender wrote in them. The README in
the folder gives its own absolute path in the import command; a second export in the same second gets `_02`.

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
# Claude API (default model claude-sonnet-5-5; --model to choose another)
export ANTHROPIC_API_KEY='...'
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider anthropic --allow-external

# Claude on Amazon Bedrock, in your own AWS account (name the model ID or inference profile ID)
export AWS_BEARER_TOKEN_BEDROCK='...'   # a Bedrock API key; or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider bedrock --region us-east-1 \
  --model MODEL_ID --allow-external

# Claude on Google Vertex AI, in your own Google Cloud project (name the model)
gcloud auth login                        # or: export GOOGLE_OAUTH_ACCESS_TOKEN='...'
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider vertex --project PROJECT_ID --region global \
  --model MODEL_ID --allow-external

# OpenAI or Google Gemini (name the model)
export OPENAI_API_KEY='...'          # for Gemini: GEMINI_API_KEY or GOOGLE_API_KEY
valkyrie-ir sendgrid enrich-run "$CASE" "$EXPORT" --provider openai --model MODEL --allow-external
```

**Claude in your own cloud account.** With `--provider bedrock` or `--provider vertex`, the questions go to Claude
through your organisation's AWS or Google Cloud account, in the region you name.

| | `bedrock` (Amazon Bedrock) | `vertex` (Google Vertex AI) |
|---|---|---|
| Endpoint | `https://bedrock-runtime.<region>.amazonaws.com/model/<model>/invoke` | `https://<region>-aiplatform.googleapis.com/v1/projects/<project>/locations/<region>/publishers/anthropic/models/<model>:rawPredict`; the host is `aiplatform.googleapis.com` for `global`, and `aiplatform.us.rep.googleapis.com` or `aiplatform.eu.rep.googleapis.com` for `us` or `eu` |
| Credentials, in this order | `AWS_BEARER_TOKEN_BEDROCK` (a Bedrock API key); otherwise `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, plus `AWS_SESSION_TOKEN` for temporary credentials. Requests with access keys are signed with AWS Signature Version 4; the secret key never leaves the machine | `GOOGLE_OAUTH_ACCESS_TOKEN`; otherwise the output of `gcloud auth print-access-token` |
| Region | `--region`, else `AWS_REGION`, else `AWS_DEFAULT_REGION` | `--region`, else `CLOUD_ML_REGION` |
| Project | | `--project`, else `GOOGLE_CLOUD_PROJECT`, else `CLOUDSDK_CORE_PROJECT` |
| `--model` (required) | A model ID or inference profile ID as the Bedrock console lists it, or an inference profile ARN | The Claude model ID as Vertex AI Model Garden lists it |

- The account or project needs access to the model in that region. A refusal (HTTP 401 or 403) stops the run; the
  transcript holds the service's reply, unless the reply contains a credential (see the rules below).
- `valkyrie-ir` does not read AWS profiles, files under `~/.aws/` or Google application-default credentials. Export
  the variables above.
- `gcloud` runs without a shell, with no input, a 60-second limit and a 64 KiB limit on what it prints; its error
  output is not kept. It runs again before a request once its token is two minutes old, so a long run keeps a valid
  token. A renewal that fails is tried three times in all, then the run stops as described under
  *Rules for `enrich-run`*. A token from `GOOGLE_OAUTH_ACCESS_TOKEN` is used as given.
- `--base-url` replaces the default host, for example with a private endpoint or a gateway; the path above is
  appended.
- `--region` applies to `bedrock` and `vertex` only, and `--project` to `vertex` only; any other combination is
  refused before anything is sent.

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

- A hosted API receives the export's domains, senders and subjects with their counts, never recipient addresses
  unless recipient masking is off (`--no-recipient-column`; the refusal without `--allow-external` then says so).
  `--allow-external` is required for every endpoint that is not on this machine (localhost). A model server on
  another machine counts as external, and plain `http://` to it is refused: use `https://`.
- Credentials are read from the environment only, and for Vertex AI also from `gcloud`: `ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, `VALKYRIE_LLM_API_KEY` for an OpenAI-compatible server that
  needs one, and the Bedrock and Vertex AI credentials above. Only the chosen provider's credentials are read.
  Request headers, which carry them, are never kept. A key or credential containing a line break, carriage return,
  tab, space, quote, backslash or non-ASCII character is refused (exit code 3) without being shown.
- One rule covers the API key, every Bedrock and Vertex AI credential and the signatures of the latest AWS requests:
  one of 12 characters or more is a secret. A reply that contains a secret is neither used nor kept (the request
  counts as failed, and with HTTP 401 or 403 the run stops). The reply is checked as written, once its JSON is
  decoded, in the model's text with its text parts joined, and in the answers' JSON in that text once decoded, so a
  secret split across parts or written with JSON escapes such as `\u0066` is found. The same texts are also read
  percent-decoded (twice), HTML-unescaped and JSON-unescaped, and the answers' values are read joined per answer and
  per field across the answers. In any of them, 12 letters and digits in a row of a secret (all of them, for a secret
  with fewer), ignoring case and every other character, refuse the reply, in the secret as written, reversed, or
  hex- or base64-encoded. So a secret that is re-encoded, broken up by line breaks, hyphens or zero-width
  characters, or split across answers is found as well. Error messages, the transcript
  and the audit log show `<api key>` (the API key) or `<credential>` (a cloud credential or signature) in place of a
  secret, so no secret is written to the case or printed. A shorter value, such as the placeholder
  `ollama` or `test` that local servers and stand-ins accept, is not a secret, so answers and the transcript that
  contain the same word keep it unchanged.
- Before anything is sent, the export is checked as `enrich-import` checks it (see below); an edited question file
  stops the run before the first request.
- `--base-url` also points a hosted provider at a gateway, proxy or private endpoint. A base URL with a user name,
  password, query or fragment, or one that holds the API key or a credential (as written or percent-decoded), is
  refused (exit code 3) before anything is sent or recorded, and it is not shown: it would otherwise be kept in the
  audit log and the transcript. Credentials come from the environment only. Redirects are never followed: a
  redirect stops the run, so the credentials and the questions go only to the base URL. It is reported with its
  target's host and port only, never its user name, password, path or query. The host is left out (`a location
  that contains a credential (not shown)` and similar) when the `Location` holds a secret, as written or
  percent-decoded, when the host shares 6 or more letters and digits in a row with one (case and other characters
  ignored), or when the URL or host is not valid.
- Every answer value is checked with the privacy gate before it is written: a value that holds a recipient address
  of the case, in any normalised form or written out (`hr[@]northgate[.]example`, `hr at northgate dot example`),
  rejects the answer, and the retry names the problem without the value; in the others text that looks like an
  e-mail address becomes `<email>` and recipient names are masked (see [Privacy](#privacy)). A wrong key or
  vocabulary value is not quoted in the retry either.
- Answers go to `filled/<domains|subjects>-<provider>-<time>.csv`. As in every CSV file `valkyrie-ir` writes, a
  value that a spreadsheet would read as a formula (one that starts with `=`, `+`, `-`, `@`, a tab or a carriage
  return, or has one of the first four after a comma or semicolon) gets an apostrophe in front of that character;
  the answer is imported and stored that way. Every request is kept in
  `llm-<time>/transcript.jsonl` in the export folder, its body as it was sent, with its response or its error,
  including requests that timed out or were interrupted and Vertex AI token renewals that failed (marked
  `not sent`). The response is kept with text that looks like an e-mail address as `<email>` and recipient names
  masked, also where the model wrote them with JSON escapes such as `\u0040`, and a value that still holds a
  recipient address as `<withheld: holds a recipient address>`; `response_masked` counts the values changed. The
  model's text is also read as the answers are read, with its text parts joined, as written and with its escapes
  decoded, and the answers' JSON in it decoded. The whole response is kept as `<withheld: holds a recipient
  address>`, and `response_withheld` says why, when a value of the answers holds a recipient address, when the
  joined text holds one, or when the parts as kept, joined, differ from the joined text cleaned or still show a
  recipient name: a name or address split across text parts, also in text before or after the answers' JSON or in a
  reply without any, cannot be masked where it is written. Everything kept is also read as an answer value is read,
  with control characters, line breaks and the line and paragraph separators as spaces, and the whole response is
  withheld when that reading still shows a recipient address or name: `Karin<DEL>Moreno`, and `karin` and
  `.moreno at harbourline.example` on two lines, read as a name and an address only that way. A response over 256K
  characters is kept as its start (64K characters of its JSON text), length and SHA-256: the part of the response
  that start comes from (at least its first 128K characters) is cleaned and checked as above, the start is taken from
  it as cleaned and checked again where it is cut, and a value of the answers that holds a recipient address that
  cannot be replaced withholds the whole response wherever it stands. A reply over 4 MB is refused unread. With
  recipient masking off (`--no-recipient-column`), every transcript record holds `recipient_masking` (`off` or
  `partial`) and `evidence_without_recipient_column`. The audit log records the provider, model, endpoint host and
  the question files sent, with their hashes, a `privacy` block (the number of recipient addresses the answers were
  checked for, the evidence without a recipient column and whether recipient masking was `on`, `off` or `partial`),
  and for Bedrock and Vertex AI also the region, the project (Vertex AI) and which kind of credential was used,
  never its value.
- Other options: `--only domains` or `--only subjects`; `--batch N` rows per request (default 25); `--timeout`
  seconds allowed for each request to any provider as a whole, connection and full reply included (more than 0, at
  most 3600; default 180), so a server that sends its reply slowly is cut off when the time is up; `--no-import` to
  write the answers without importing them (the command prints the `enrich-import ... --files NAMES` command that
  imports them later, with `--no-recipient-column` when the run was given it);
  `--enriched-by TEXT` to add, for example, the reviewer's name to the recorded provenance.
- A request is tried up to 3 times when the network fails or the time is up, and up to 5 times when the server
  answers HTTP 408, 409, 429, 500, 502, 503, 504 or 529, with increasing waits; any other status is not retried. A
  batch that still fails is recorded and the run goes on with the next one. The run stops after 3 failed batches in
  a row, a refused key or credential (HTTP 401 or 403), a redirect, or a Vertex AI access token that `gcloud` failed
  to renew 3 times in a row.
- The answers received before a stop, a failure or an interruption are always written to `filled/` and recorded in
  the audit log. After a stop (3 failed batches in a row, a refused key or credential, a redirect, or an access
  token that could not be renewed) they are imported as usual (without `--no-import`). After an interruption
  (Ctrl-C, SIGHUP or SIGTERM) or an unexpected error they are not imported: the command prints the transcript and
  answer files it kept and a `NOTE:` with the `valkyrie-ir sendgrid enrich-import ... --files NAMES --enriched-by
  ...` command that imports them (with `--no-recipient-column` when the run was given it), then exits with 130, 129
  or 143 (or the error's exit code). The command exits with code 1 when a request failed, an answer was rejected
  after its retry, no valid answer was given (then nothing is imported), or the evidence changed after the export
  (see below).
- The request formats are tested against a local stand-in server, not the live APIs. Check the transcript of your
  first run with each hosted provider.

### What the import checks

The import refuses all answers, and lists the problems, if any answer file has:

- a key that is not in the export, or a key answered twice;
- a sector or intent outside the lists in `vocabulary.json`, or a confidence other than `high`, `medium` or `low`;
- an answered row without a confidence;
- text longer than the limits in `vocabulary.json`;
- a value that holds a recipient address of the case, in any normalised form or written out as listed under
  [Privacy](#privacy) (the problem names the file, line and column, never the value);
- missing columns, or text that is not UTF-8.

A problem that quotes an unknown key or a value outside the vocabularies shows it with text that looks like an e-mail
address as `<email>` and recipient names masked, and shows nothing of a value that holds a recipient address.

It also refuses an export whose question files changed after `enrich-export` wrote them. Fix the rows it names and
run it again. Every value is read with its invisible and format characters removed (zero-width characters, the soft
hyphen, bidi controls) and with control characters and line breaks as spaces, before it is checked. In the answers it
imports, text that looks like an e-mail address is stored as `<email>` and recipient names are masked as the privacy
gate masks them; the import prints a `NOTE:` with the number of values changed.

When evidence was added (`intake`) or the case repaired (`case repair`) after the export, campaign keys and
organisation domains may have changed. The import then warns, names the audit entries and exits with code 1. An
answer whose key no longer exists is not shown in the report; section 9 counts it as unmatched. Run `enrich-export`
again and answer the new questions.

The import reads the answer files in `filled/` that no earlier import read with the same content, so a corrected
file is simply imported again; it lists the files it skipped, and with nothing new it stops with "nothing new to
import". `--files NAME ...` names the files to import instead. Each key may be answered once per import (a
duplicate names both files); when a key is answered in several imports, the latest import is used. A relative
export path that does not exist from the current folder is read from the case folder.

Valid answers go to `analysis/valkyrie/enrichment/import-<time>/` (with `_02` for a second import in the same
second) as they are stored, with byte copies of the answer files read in `answer-files/` and an `import.json`, which
also records the SHA-256 of the answers exactly as stored (`stored_sha256`) and a `privacy` block: the number of
recipient addresses the answers were checked for, the evidence without a recipient column and whether recipient
masking was `on`, `off` or `partial` (the audit log entry holds the same). All of them are hashed into the audit
log, and the answers are stored in the case. The byte copies hold the answer files as their author wrote them: a file
filled by hand or by the skill is not neutralised for spreadsheets. If the audit entry cannot be written,
the import is taken out of the store again.

### Enrichment in the report

The next report fills section 9, "Model-assisted enrichment (model-generated, unverified)". Subjects are written by
the sender and may try to steer a model. Check these values before relying on them, for example before notifying an
organisation.

The JSON report and the CSV tables carry the label too. In the JSON, `targeting.enrichment` starts with `label`
(`model-generated, unverified`) and a `note` naming the columns it covers; `imports` names who filled each import
(`enriched_by`). Every row of `enriched_domains.csv`, `enriched_campaigns.csv`, `sectors.csv` and `intents.csv`, and
of the same tables in the JSON, has a `source` column: `model-generated, unverified` for rows that hold or count
imported answers, `offline classification` for the consumer or ISP mailbox row of `sectors.csv` (valkyrie-ir's own
lists), and `none (not enriched)` for the rows that count what has no answer.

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
- that every file in `reports/` and `analysis/valkyrie/results/` is recorded in the audit log;
- the stored enrichment against each import's hashed `import.json`, `domains.csv` and `subjects.csv`, and exactly,
  character for character, against the SHA-256 of the stored answers that `import.json` records (an import made by
  an earlier version records none); and that every stored import has its audit entry and every audited import is in
  the store;
- that files deleted with `sendgrid recipients --delete` are gone: they are no longer expected, and one that is
  present again is reported.

It prints `PROBLEM:` lines and exits with code 1 when a check fails.

Section 12 of every report states the audit head it was made from. On a shared copy of the case, check that the log
was not cut short:

```bash
valkyrie-ir verify "$CASE" --expect-head HASH_FROM_THE_REPORT
```

Paths inside the case are recorded relative to the case directory, so a copied or moved case checks its own files. A
hand-edited `case.json` is refused in a copy as in the original. Evidence intaken from outside the case keeps its
absolute path, and `verify` says so when a copy points at the original's file.

## Sharing results

The full report and its tables are for the response team: they hold subjects, sender addresses, bounce reasons and
recipient domains (see [Privacy](#privacy)). For readers outside the team, write the shareable report:

```bash
valkyrie-ir sendgrid report "$CASE" --shareable
```

The command writes the full report as usual and, from the same analysis, a second report:

- `reports/sendgrid-shareable-<time>.md`: the report to share;
- `reports/sendgrid-shareable-<time>.json`: the same content as JSON, with the lists `holds` and `leaves_out`;
- `analysis/valkyrie/results/sendgrid-shareable-<time>/`: its CSV tables (below).

Both reports are recorded in one audit log entry with the SHA-256 of every file, and the privacy gate checks every
shareable file as it checks the full report: a recipient address in any spelling refuses the command with exit code 3
and deletes the files of both reports, and a recipient name outside a mask is masked in place (`NOTE: shareable
report: privacy gate ...`). Section 12 of the shareable report states how many recipient addresses the gate checked
every file for, and its JSON holds the same in a `privacy` block (`recipient_addresses_checked`,
`evidence_without_recipient_column`, `recipient_masking`). The command prints the three shareable paths after the
full report's.

The shareable report needs the recipients. When a parsed activity export has no `email` column, `sendgrid report`
(with or without `--shareable`) is refused with exit code 3 before anything is written, because the privacy gate
cannot look for those recipients' addresses and mailbox names and small organisations cannot be folded: a sender or
link domain could then be a recipient's own organisation. Map the recipient column with `--map COLUMN=email` in a
new case. To write the reports anyway, add `--no-recipient-column`: the shareable report then leaves out the
statement that every file was checked, and a
"Recipients unknown" paragraph at the top and the first line of section 1 name the exports without the column and
say that the check and the folding cover only the other exports' recipients, and that sender and link domains may be
recipients' own organisations (JSON: `recipients_unknown_in`, `recipients_unknown_in_every_export`). Section 12 then
says that recipient masking was off (no export has the column: the gate looked for no recipient address and no
organisation domain was folded) or partial (it names the exports without the column and gives the number of
addresses of the other exports that the gate checked), and the JSON `privacy` block has `recipient_masking` `off` or
`partial`.

**It holds:**

- coverage: for each export its evidence number, source type, SHA-256, records parsed and rejected, requested window,
  export cap, missing part and span; the other evidence (Stats API files, zip containers, members not parsed) by
  number, role and SHA-256; the time each export covers; duplicates across exports, minutes with no sends in any
  export, and section 1's coverage statements (with the evidence numbers, times and counts);
- totals (records, messages, send requests, recipients counted), records per SendGrid event type (`processed`,
  `dropped`, `delivered`, `deferred`, `bounce`, `blocked`, `open`, `click`, `spamreport`, `unsubscribe`,
  `group_unsubscribe`, `group_resubscribe`; any other value of the event column is counted in one row,
  `other values (N)`, and not shown), the first and last send (time and originating IP), the busiest minute,
  recipients per send request, and the timeline per hour or day and per minute with its coverage column;
- originating IPs with their class, sends, records, messages, send requests, API key counts, and first and last seen;
  a value of the `originating_ip` column that is not a plain IPv4 or IPv6 address (any character other than hex
  digits, `:` and `.`: an address with a zone suffix such as `fe80::1%eth0`, one in brackets, with a port or a prefix
  length, or text) is counted in one last row, `values that are not IP addresses (N)`, and not shown (also as a
  campaign's top originating IP or the IP of the first or last send, which then read `(not an IP address)`). The full
  report lists such values with e-mail-like text in them replaced with `<email>` (`fe80::<email>`);
- sender domains: the registrable domain of each From address, with recipient names masked as in the full report,
  with the number of From addresses, sends, records, recipients and campaigns. A From domain that is not a domain
  name (one label, or a character a domain name cannot hold, such as `/`, `?`, `#`, `%`, `&` or white space:
  `evil.example/reset?user=...`, `evil.example%20...`, or a label longer than 63 characters) is counted in one last
  row, `values that are not domain names (N)`, and not shown; a campaign whose only sender domain is one of them reads
  `(not a domain name)`. On a hosting platform the registrable
  domain keeps the tenant's label, so two tenants are two rows (`phish-kit.github.io`,
  `contoso-payroll.onmicrosoft.com`), in both reports: the platform suffixes are a dated, hand-compiled table in
  `src/valkyrie_ir/knowledge/platforms.py` (for example `github.io`, `netlify.app`, `web.app`, `herokuapp.com`,
  `azurewebsites.net`, `blob.core.windows.net`, `workers.dev`, `pages.dev` and `onmicrosoft.com`); a platform not in
  it folds its tenants into the platform's domain;
- link domains: the host of each clicked link as the full report shows it (recipient names and domains masked), in
  its IDNA ASCII and Unicode forms, with clicks and recipients; when several hosts share a row (`raw_forms`), each of
  their flags is named once. A host that is not a host name (it holds `/`, `?`, `#`, `%`, `@`, `:`, a backslash or
  white space, for example where a percent-encoded `%2F`, `%3F`, `%23` or `%20` in the host put a path, a query or a
  name into it, or it has a label longer than 63 characters or more than 253 characters in all) is counted in one
  last row, `values that are not host names (N)`, and not shown; the full report lists it;
- recipient domain types, organisation domains (with type, recipients, outcomes, country, mail host and an imported
  sector), consumer and ISP mailbox providers, countries and mail hosts;
- campaigns by ID (`C0001` ..., as in the full report of the same run) and key, with their sender domain (the
  registrable domain, `<rcpt-org-domain>` when it was each recipient's own organisation domain, or
  `<several domains>`), language guess, script, sends, recipients, recipient domains, outcomes, first and last send,
  and the intent and language of an enrichment import;
- languages, scripts and language by recipient country;
- from an enrichment import, only the labels from fixed lists: sector and intent, and a language name the language
  guesser knows; with the sectors and intents tables;
- the comparison with SendGrid's daily statistics for the global scope, and what the evidence cannot show.

**It leaves out:** subjects, subject templates and example subjects; From local parts, full From addresses and
display names; bounce, drop and deferral reasons; URLs beyond the host (paths and queries); recipient addresses (in
the spellings listed under [Privacy](#privacy), also in hex or base64 in a domain label) and recipient mailbox names
(in sender and link domains as described under **Personal names in domains** below); API key IDs, message IDs and
record IDs; evidence file names, export filters and
other text given at intake (custody, supplier, notes) and the column names of the exports; subuser names; and
free-text enrichment answers (organisation names, descriptions, countries, translations, brands, themes, notes).

**Small groups.** An organisation domain (a recipient domain that is not a consumer or ISP mailbox domain, with its
subdomains folded in) with fewer than 5 recipients could point to a person, so it is counted in one row,
`other (fewer than 5 recipients each)`, with the number of organisations it holds and no type, country, mail host or
sector; in the sectors table the small organisations are that one row too, whatever their imported sector, and every
other organisation is counted once, in the row of the sector the organisation table shows for it.
Recipients are counted by mailbox: addresses that differ only in a `+tag` (`anna+1@`, `anna+2@`) count once.
Domains are compared in one spelling (`xn--` labels decoded, Unicode NFKC, case folded, so `ß` reads as `ss` and `ς`
as `σ`, invisible characters such as ZWJ and ZWNJ removed, `。`, `．` and `｡` read as `.`, enclosing brackets and empty
labels dropped, a trailing dot dropped, and in the IDNA ASCII `xn--` form), so `bücher.example`,
`xn--bcher-kva.example`, `BÜCHER.example.`, `[bücher.example]` and `bücher..example` are one organisation, and so are
`großbau.example` and its IDNA 2008 form `xn--grobau-dta.example`, counted once in the folded row and in the organisation and sector tables (where an organisation with 5
or more recipients is shown in the spelling with the most recipients). A sender or link domain whose organisation
domain, in that spelling, is such a small organisation is shown as
`<a recipient organisation domain with fewer than 5 recipients>` (all such link hosts in one row). Inside any other
sender or link domain, in the labels in front of its public suffix, the small organisation's domain as a run of labels
(`tinyfive.example.evil.example`), joined with `-` or without separators (`tinyfive-example.sharepoint-docs.example`,
`tinyfive-example.com`), and its organisation label (`login-tinyfive.evil.example`; inside a longer word only when the
label has 5 or more characters, `securetinyfivelogin`) become `<rcpt-small-org>`:
`login-<rcpt-small-org>.evil.example`, flagged `recipient organisation masked` in the link table. Labels are compared
with `0` read as `o`, `1` and `l` as `i`, `3` as `e` and `5` as `s` (`tinyf1ve.evil.example`, `tinyfiv3.com`), and a
form of 5 or more characters is also found split over labels (`tiny.five.evil.example`). In the public suffix as the
tool reads it, a label that equals one of these forms (`intranet.tinyfive`) and one that is neither plain letters
`a` to `z` nor an `xn--` label (`evil.tinyfive-login`) are read the same way, and so is a domain of one label (`tinyfive`, `tinyfive-example`). An organisation label of 1
or 2 characters, or one that is a common word (`secure`, `mail`), is not looked for on its own. Other look-alikes of a
small organisation are shown: other letter swaps or typos (`tinyfvie`), and parts of its label (`tiny`, `five`).
Look-alike domains of organisations with 5 or more recipients stay readable: those organisations are named in the
organisation table anyway. Consumer and ISP mailbox domains are shown by provider.

The tables in `analysis/valkyrie/results/sendgrid-shareable-<time>/`:

| File | Contents |
|---|---|
| `exports.csv`, `covered_intervals.csv`, `empty_minute_ranges_all_exports.csv` | Coverage |
| `hourly.csv`, `daily.csv`, `minute_series.csv`, `events.csv` | The timeline as in the full report, and the records per SendGrid event type with other values in one row |
| `originating_ips.csv` | As in the full report, with the values that are not plain IP addresses in one last row |
| `sender_domains.csv`, `link_domains.csv` | Sender registrable domains with the values that are not domain names in one last row, and link hosts with `raw_forms` (how many hosts as read share the row) and the values that are not host names in one last row |
| `domain_types.csv`, `organisations.csv`, `mailbox_providers.csv`, `countries.csv`, `mail_hosts.csv` | Recipients by domain type, organisation (small ones folded), provider, country and mail host |
| `campaigns.csv` | Campaigns with `campaign_id`, `campaign_key`, `sender_domain`, language, script, counts and, after an enrichment import, `enriched_intent` and `enriched_language` |
| `languages.csv`, `scripts.csv`, `locales.csv` | Languages, scripts and language by recipient country |
| `sectors.csv`, `intents.csv` | After an enrichment import |
| `stats_reconciliation.csv` | The global rows of the comparison with SendGrid's statistics |

**Campaign keys.** The shareable report's campaign key is the first 12 hex digits (16, or all 64, for a key that
would collide) of an HMAC-SHA256 of the campaign's grouping under a secret kept in the case,
`analysis/valkyrie/shareable-key.secret` (64 hex digits, made on the first shareable report, readable by the owner
only, never in a shareable output). It differs from the key in the full report, identifies a campaign across the
shareable reports of this case only, and a reader cannot recompute it to test a guess of a hidden sender domain,
From local part or subject. Keep the secret with the case. When the file is not such a secret, the report is refused
with exit code 3 and nothing is kept; deleting the file starts new keys, which no longer match those of earlier
shareable reports.

**Personal names in domains.** Sender and link domains are indicators, so a domain the attacker registered is shown
as it is. Its labels are masked only where they hold a recipient's full name (the mailbox name of a local part of two
or more parts, such as `tina.turner`, in any of its spellings) or name pair, the names of the recipients the domain
was made for (every recipient who received or clicked it), as in the full report (see [Privacy](#privacy)), a
small organisation's domain or label (above), or an e-mail address in hex or base64 (`<email>`). Any other personal
name in a label is shown: `hans-muster.example` and
`dr-hans-muster.co.uk` stay readable when no recipient is called Hans Muster, and so do a recipient's first or last
name alone and a recipient's mailbox name of one part (`jsmith-docs.evil.example` clicked by recipients other than
`jsmith@...`). Read section 5 before sharing and leave out what should not go.

Share the shareable report's Markdown, its JSON and, when needed, its folder; nothing else from the case. Run
`valkyrie-ir verify` first.

## Reading the report

Conventions in the report:

- Strings shown as code (`like this`) come from the evidence and may be attacker-controlled. They are escaped,
  shortened, and stripped of control characters; domains are defanged (`example[.]com`).
- Every list says "Showing N of M". The full lists are in the CSV tables.
- `n/a` means the value needs a column that the exports do not have. It is never a zero. In the JSON it is `null`;
  in the CSV it is an empty cell under a header marked `(n/a: reason)`. When only some exports lack the column, the
  table says which, and its counts cover the others: a row whose records all come from exports without an event
  column shows `n/a` (an empty cell in the CSV), and a count from a row that also holds such records is a lower
  bound, shown as `≥ N`. Tables with event counts carry `records_without_event` for this.
- In the timeline and the comparison with SendGrid's statistics, `n/a` also marks a period that no export covers,
  and `≥ N` a period covered only in part ([section 4](#4-timeline)).
- "Not in this export" means the column is absent; "empty" means the column exists but holds nothing. Neither proves
  that something did not happen. A CSV column whose source column is empty in every record has a header marked
  `(empty: reason)`.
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
- **Copies counted more than once:** records of one message, event, second and recipient in several exports that
  hold different values, and, per export, records that may be copies of records in another export but could not be
  matched safely (see [Several exports](#step-3-intake-each-export)), each with how many records too many the counts
  can hold.
- **Other gaps:** no requested window recorded, an export with no records, zip members not parsed, repeated column
  names, click URLs whose host could not be read.
- **The comparison with SendGrid's daily counts**, per day, when Stats API output is in the case.
- **Information** (printed as `NOTE:`): records found in several exports and counted once, zip members identical to
  other evidence, recipient values with no domain, and days where the exports match the Stats API exactly.

### 2. Evidence

One row per evidence file: ID, file name, SHA-256, size, source, role, records parsed and rejected, the requested
window, the export filter and the custody line. In file names, filters and other text given at intake, e-mail-like
tokens are shown as `<email>`. The role is `parsed`, `container` (a zip), `member-not-parsed`,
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
matched (see [Several exports](#step-3-intake-each-export)) and lists the records that may be copies of records in
another export but could not be matched: the exports on each side, the time, the records concerned and how many
records too many the counts can hold. It then gives the result of the check for minutes with no send in any export,
the exports that are not evaluable, the gaps (longest first) and the time between requested windows.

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
- A per-hour table (records, sends, delivered, bounced or blocked, dropped, spam reports, coverage). Over 168 hours,
  the table is per day and the hourly series is in `hourly.csv`. The series runs over a span of at most 400 days:
  the requested windows together with the first and last timestamps, or, when that is longer, the requested windows
  alone, the first and last timestamps, or the 400-day stretch holding the most records. Outside that span only
  periods with records are listed, and section 1 says so.
- **Coverage** says whether the exports can show a period:
  - an export below the cap covers its requested window;
  - an export at or near the cap whose missing part is the end covers its window up to its last record, that
    instant excluded, because the cap can have cut off records of that instant (and at most up to one second after
    its last send); one whose missing part is the start covers it from just after its first record (and at least
    from one second before its first send);
  - any other export at or near the cap, and an export without a recorded window, covers the span from its first
    to its last send (from its first to its last record when it holds no send); for the capped one the counts are
    lower bounds, because the missing records cannot be placed;
  - records an export holds outside the part it covers (events that trail its window, such as deliveries, opens and
    clicks of its last sends, or a single stray record) never make that time covered.

  A period is `covered` when it lies wholly in covered time, `partly` when only some of it does, `not covered` when
  none of it does and it holds no record, and `not covered, has records` when none of it does but the exports hold
  records in it. A covered period without records shows zeros. A period no export covers, for example the hours
  after a capped export's last record, shows `n/a` for every count, never 0: no export can show what happened then.
  A `not covered, has records` period shows `n/a` for every count that would be 0 and a lower bound (`≥ N`) for the
  others: an hour of opens the day after the sends reads `≥ 20` records and `n/a` sends. The counts of a period that
  is not wholly covered are lower bounds (`≥ N`). Minutes without sends inside covered time are still zeros and are
  reported as gaps in section 1. The covered intervals are listed in `covered_intervals.csv`.

### 5. Sending sources

- **Originating IPs**: the clients that made the send requests, which is the abuser's infrastructure if the key was
  abused. Each row gives the IP class, sends, records, messages, send requests, API keys, and first and last seen.
  API keys reads `empty` when the `api_key_id` column exists but is empty in every record of the IP (the key is not
  recorded, which does not mean no key was used), and `n/a` when none of the IP's records comes from an export with
  the column. In `originating_ips.csv` the count is then an empty cell, `api_key_id_values` says `empty in every
  record`, `not in this export` or `recorded`, and when the column is empty in every record of the case the header
  reads `api_keys (empty: api_key_id is empty in every record)`.
- **API key IDs** seen in the rows, with sends, records, originating IPs, and first and last seen. When the column
  is empty in every record, the section says so instead of showing an empty table.
- **Recipients per send request**: minimum, median, 90th percentile and maximum. This shows how the sender batched
  its sends.
- **SendGrid outbound IPs** that carried the mail.

### 6. Content (attacker-controlled)

- **From addresses**, normalised: Unicode NFKC, case folded, a trailing dot and a `mailto:` removed, and `%40`,
  `%2540`, `(at)`, `[at]`, `{at}`, `<at>`, `[@]`, `&#64;`, `&#x40;` and `&commat;` read as `@`. A From address equal to the record's own recipient is withheld, and
  one that is a recipient address anywhere in the case (also with a `+tag` added) is shown as
  `<recipient address>@<domain>`. Recipient names in the local part are masked as in subjects, and in the domain
  full names, name pairs and the names of the recipients the domain was made for ([Privacy](#privacy)):
  `voicemail-<rcpt-mailbox>@vm.example`, `<rcpt-mailbox>@secure-mailer.example`,
  `alerts@<rcpt-name>-<rcpt-name>.secure-login.example`. When an export without a recipient column was let through
  with `--no-recipient-column`, every local part is `<masked>`. A display name, masked like a subject, is shown only
  when the address always uses the same one; otherwise the number of different display names is given.
- **Subjects**, masked as described under [Privacy](#privacy) before counting: one masked form per subject, the same
  in every row.
- **Domains of clicked links**, grouped on their IDNA ASCII form (Python's IDNA 2003 codec), so full-width spellings
  of one host count together. A non-ASCII host is shown as `xn--...` next to its Unicode form and flagged `IDN`,
  and flagged again when one label mixes scripts (for example Cyrillic and Latin), so look-alike hosts can be told
  apart. A host that spells out a recipient's full name or a name pair (an `xn--` label read in its Unicode form),
  or that holds the names or domain of every recipient who clicked it (a host made per recipient), is shown with
  `<rcpt-mailbox>`, `<rcpt-name>` and `<rcpt-domain>` in their place (`<rcpt-mailbox>.<rcpt-domain>.phish.example`)
  and flagged "recipient details masked". A host that only contains a word that is some recipient's mailbox name
  (`security-service.example`, clicked by many recipients, some of them `security@...`) is shown as it is. A label of
  a link host or From domain that holds an e-mail address in hex or base64 is shown as `<email>`
  (`<email>.evil.example`, see [Privacy](#privacy)).

Event counts in sections 5, 6 and 7 follow the `n/a` and `≥` rule above.

### 7. Recipients and outcomes (counts only)

Records per event type; recipient domains with recipients, sends, delivered, bounced or blocked, dropped, deferred
and spam reports (values with no readable domain are counted in the row `(no domain)`); and the bounce, drop and
deferral reasons, masked as subjects are (`550 5.1.1 <rcpt-mailbox>... User unknown`).

### 8. Targeting: who was sent to

Present when the case holds a parsed activity export. A summary comes first: recipients and domains, the share at
mailbox domains and at organisation domains, the share held by the 10 largest domains, outcomes per recipient,
personalisation, the number of campaigns and the subject languages. Then:

- **8.1 Recipient domain types.** The type comes from the domain alone: a known consumer or ISP mailbox domain, or a
  registry suffix such as `.edu`, `.ac.uk`, `.gov`, `.gob.es` or `.mil`. Everything else is "organisation or other".
- **8.2 Organisations targeted.** Organisation domains by recipients, excluding mailbox domains, with outcomes,
  openers and clickers, the country (with its basis) and the mail host. Subdomains are folded into the registrable
  domain, and the Domains column counts the recipient domains folded into each (the registrable domain included, so
  an organisation without subdomains shows 1). The folding uses hand-compiled public-suffix rules (`co.uk`, `com.br`, `k12.ca.us`, `ca.us`, `jus.br`, `hs.kr`,
  `osaka.jp` ...), not the full Public Suffix List; a subdomain of a mailbox provider's domain counts as that
  provider. Under a hosting-platform suffix from the dated table in `src/valkyrie_ir/knowledge/platforms.py`
  (`github.io`, `onmicrosoft.com`, `blob.core.windows.net` ...), the tenant's label is kept: `contoso.onmicrosoft.com`
  and `fabrikam.onmicrosoft.com` are two organisations, and two senders.
- **8.3 Consumer and ISP mailbox providers**, when any recipient uses one.
- **8.4 Countries.** From a country-code TLD (`.de`, `.co.uk`), the home country of a national mailbox provider
  (`web.de`, `mail.ru`), or the US-only `.gov` and `.mil`. Generic TLDs (`.com`, `.org`), international providers
  (`gmail.com`) and country codes sold for generic use (`.io`, `.co`, `.me` ...) give no country, and the report says
  so instead of guessing. Internationalised country codes (`.рф`, `.укр` ..., also in their `xn--` form) map to their
  country; any other TLD missing from the table is labelled "TLD not in the table". A domain's country is where its
  registry or provider is, not where the recipient lives.
- **8.5 Mail hosting**, when the exports have an `mx` column: the provider of the most common MX host recorded per
  recipient domain. For an organisation, Google means Google Workspace and Microsoft 365 means Exchange Online.
- **8.6 Campaigns.** A campaign is the set of messages with the same normalised From address and subject template.
  It is a heuristic, not a SendGrid object.
  - **From:** recipient names in the local part and the domain are masked ([Privacy](#privacy)), so a sender
    personalised per recipient (`voicemail-anna.k@vm.example` to `anna.k@...`, `voicemail-bob.m@vm.example` to
    `bob.m@...`) is one campaign from `voicemail-<rcpt-mailbox>@vm.example`, and a registrable From domain that spells
    a recipient's full name is masked in the key too (`hr@<rcpt-name>-<rcpt-name>.example`). Digit runs become `#`
    (`notify7` and `notify9` give `notify#`), and a word that looks like an ID (8 or more hex characters, 20 or more characters, or two or more digit
    runs, such as `x7k2m9q`) becomes `#` as a whole. Subdomains fold into the registrable domain. A From domain that
    is each recipient's own organisation domain becomes `<rcpt-org-domain>` (for example
    `it-support@<rcpt-org-domain>`); consumer and ISP mailbox domains shared by sender and recipient are not counted
    as impersonation. A From address equal to the recipient's own address is withheld, and a subject sent to each
    recipient from its own address is one campaign from `<withheld: same address as the recipient>`, also when some
    of those addresses share a local part. One that is also a recipient address anywhere in the case becomes
    `<recipient address>@<domain>`, or `<recipient address>@<several domains>` when such addresses at several domains
    send one subject. A subject sent to recipients at two or more organisations, each from a recipient address in
    the recipient's own organisation (a colleague's), and from no recipient address outside it, is one campaign from
    `<recipient address>@<rcpt-org-domain>`.
  - **Spoofed and rotated senders:** a subject sent from three or more From addresses that each sent it at most
    twice, from three or more addresses none of which sent more than a third of its messages (senders rotated across
    throwaway domains), or from three or more addresses at one domain none of which sent most of them, is one
    campaign from `<various From addresses>@<domain>`, or `@<several domains>` when they span domains. Senders that
    already share one normalised address (`notify#@x.example`) keep it. A From address that is a recipient address
    joins such a campaign only when it sent the subject at most twice; otherwise it keeps its own
    `<recipient address>@<domain>` campaign. The note next to the sender gives the number of From addresses, the
    most messages any one of them sent, and how many are also recipient addresses.
  - **Subject:** the masked subject ([Privacy](#privacy)), normalised: NFKC, invisible characters removed, case
    folded. Recipient mailbox names are `<rcpt-mailbox>` and names read from them `<rcpt-name>`
    (`scan_<rcpt-mailbox>_#.pdf`, "dear <rcpt-name> <rcpt-name>, your payslip is ready"); addresses are `<email>`.
    The recipient's domain and organisation name (the label of its registrable domain, also read with `-` as a space
    or as nothing, `Acme Corp` and `AcmeCorp` for `acme-corp.example`, and the part before the first `-`) become
    `<rcpt-domain>` and `<rcpt-org>` when the word differs between the campaign's messages; a word that is the same
    in all of them, such as a brand, is kept. A name before a Japanese, Chinese or Korean honorific (`様`, `さん`,
    `先生`, `님` ...) becomes `<rcpt-name>`. Numbers in any script become `#`. A word that varies between otherwise
    identical subjects also becomes `#` (random codes: "document # is ready for signature", "invoice inv-# overdue"):
    in every subject that fills that place when five or more different words fill it and none of them holds more than
    5% of their messages, and otherwise in the subjects sent at most twice when five or more of those fill it. A
    frame filled by a few words, each sent often, keeps one campaign per word ("your invoice is ready", "your parcel
    is ready"). A name that cannot be read from the mailbox name ("Dear Kenji Chen" to `kchen@...`) does not become
    `<rcpt-name>`; such a message joins the campaign of the same sender whose template it matches word for word,
    with one word (or `<rcpt-mailbox>`) in place of each `<rcpt-name>`, when it matches exactly one such template.
    Two words that vary in one subject are not merged. Two templates that differ only where one has
    `<rcpt-mailbox>` are joined in two cases. When the other holds a recipient name, `<rcpt-mailbox>` or
    `<rcpt-name>` there (a short mailbox name masked only in subjects sent to that recipient or its colleagues:
    "hello <rcpt-mailbox>, a statement from <rcpt-mailbox>" next to "hello <rcpt-mailbox>, a statement from jo") and
    one sender used both, they all take the form of the template sent most (of two sent as often, the one with more
    masks), for every sender, so senders rotated per message keep one campaign and a mask is never carried from a
    few subjects to a frequent template. This join is made before the variable-word rule above and again after it.
    When the other holds `#` there and is sent more than twice, and the masked one at most twice (a random code that
    equals a mailbox name), the masked one takes the other's form. An ordinary word is not joined: "your netflix
    account is suspended" stays apart from "your <rcpt-mailbox> account is suspended" when a recipient's mailbox is
    named `paypal`.
  - **Personalised** counts a message whose subject names its own recipient's address, domain, organisation or
    name. A recipient name counts only when every recipient of that subject has their own name in it, so a word that
    equals one recipient's mailbox name ("<rcpt-mailbox> you join the call", masked because `will@...` is a
    recipient) is not counted.
  - **IDs and keys:** campaign IDs (`C0001` ...) are numbered by first send and change when evidence is added.
    `campaign_key` is the first 12 hex digits of a SHA-256 of the campaign's grouping sender and its template, joined
    by a line break. The grouping sender is `sender_key` in `campaigns.csv`: the From address with numbers as `#`,
    subdomains folded and recipient details masked (`notify#@x.example` for notify7@x.example), which can differ from
    the sender shown. `template_key` holds all 64 digits. The key reveals nothing that `campaigns.csv` does not show. It
    stays the same unless added evidence changes the grouping, and only a key that would collide with another
    campaign's takes 16 (then 64) digits.
  - Without `message_id`, a message is counted once per 'processed' record, or once per record when the export has
    no event column, and the report says which. When no record of a campaign can be counted as a message (only
    other events, without `message_id`), its messages and personalised counts are n/a, and the sender note counts
    records.
- **8.7 Languages, scripts and locales.** The script is exact. The language is a heuristic guess from
  script-specific letters, common words and diacritics, with a confidence; short subjects are often
  "undetermined". A language-by-country table shows locale targeting.
- **8.8 Trends.** Outcomes per recipient (needs the event column): recipients never delivered (a bounce, block or
  drop and no delivery); a high never-delivered share suggests a scraped or bought list. Recipients sent more than one
  message, counted per message ID (or per 'processed' record without one, or per record when an export has neither
  column, which the section then says), so exports without an event column count too; addresses sent to many times
  can be the sender's own monitoring or test inboxes, and the recipients sent the most messages are listed by domain
  only. The earliest sends (often the sender's test addresses) need 'processed' events: without an event column the
  section says they cannot be listed, and it names the exports without one whose records are left out.

When only some exports have an event or `mx` column, the counts of section 8 that need it are n/a or lower bounds
marked `≥`, the tables carry `records_without_event`, and the mail host reads "not in this export". A campaign's
originating IPs, link domains, template IDs and send requests are n/a (`null` in the JSON, an empty cell under a
header marked `(n/a: ...)` in `campaigns.csv`) when no export has the column they need, and cover the other exports
only when some lack it. Without an `email` column, a campaign's recipients, recipient domains, failed recipients,
openers, clickers, personalised messages and senders in the recipient's domain are n/a as well, and so are the
recipients per language and per locale (`languages.csv`, `locales.csv`).

### 9. Model-assisted enrichment (model-generated, unverified)

Until an enrichment import exists, this section says how to make one
([step 8](#step-8-enrich-with-a-language-model-optional)). After an import it shows:

- the imports and who filled them, with the hashes of the answer files;
- coverage: how many organisation domains and campaigns have answers, and how many imported answers match no campaign
  or organisation domain of this analysis (their keys were exported before the evidence or the grouping changed);
  such answers are not shown, section 1 lists them, and a new `enrich-export` gives the current questions;
- a stored value that holds a recipient address of the case (from an import made before answers were checked) is
  shown as `<withheld: holds a recipient address>`; section 1 names its import, key and column, and the report exits
  with code 1. Import a corrected answer for the key: the latest import wins;
- **9.1 Sectors**: recipients, sends and clickers by sector;
- **9.2 Organisations**, with their descriptions;
- **9.3 Intent**: campaigns and sends by intent;
- **9.4 Campaign subjects, translated**, with intent, impersonated brand and theme.

In the JSON and in `enriched_domains.csv`, `enriched_campaigns.csv`, `sectors.csv` and `intents.csv`, `label` and
the `source` column mark the same values ([step 8](#enrichment-in-the-report)).

Sends and clickers follow the `n/a` and `≥` rule: `n/a` when none of the rows' records has an event column, `≥ N`
when some of them come from exports without one (`records_without_event` in `sectors.csv`, `intents.csv` and
`enriched_domains.csv`).

Everything here is context for the analyst, not evidence.

### 10. Reconciliation with SendGrid statistics

Until Stats API output is in the case, this section says how to pull it
([step 4](#step-4-add-sendgrids-daily-counts-recommended)). After an intake it shows one row per day and scope:

- SendGrid's processed count and request count;
- the exports' processed messages: distinct message IDs with a send event that UTC day;
- the delta;
- a comparison note: how many of the day's 1,440 minutes the exports cover, whole or in part (see
  [Coverage](#4-timeline)), and how many of them have sends in the exports. Only covered intervals count as
  covered minutes; records outside them do not.

A day that no export covers, and on which the exports hold no send, reads `n/a` for the exports' figure and
"not covered: no activity export covers this UTC day" in the note (`activity_count_is` = `not covered` in
`stats_reconciliation.csv`), never 0. This holds when the exports hold other records on that day, such as opens and
clicks of the previous day's sends; the note then gives their number and says they show nothing about how many
messages were sent. Section 1 says how many messages SendGrid processed that day and that none of them is in the
evidence. For a day the exports cover only in part, section 1 gives the share of SendGrid's count the exports hold
and how many of the day's 1,440 minutes they cover.

The exports' figure is a lower bound (`≥ N`) and the delta an upper bound (`≤ N`) when some exports' sends cannot
be counted (no event or `message_id` column, or no send events), when an export at or near the cap whose missing
part cannot be placed covers part of the day, when lines were accepted at intake as not accounted for, when the
day holds sends but no export covers it (a wrongly recorded window, for example), or when some of the day's sends
lie outside the time the exports cover (for example at the last instant of an export cut off by the cap). A table of
values that differ between pulls follows, then notes on the comparison.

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
| `reports/sendgrid-shareable-<time>.md`, `.json`, `analysis/valkyrie/results/sendgrid-shareable-<time>/` | `sendgrid report --shareable` | The shareable report and its tables ([Sharing results](#sharing-results)) |
| `analysis/valkyrie/restricted/recipients-<time>/` | `sendgrid recipients` | Recipient addresses ([step 7](#step-7-list-the-recipients-restricted)); removed by `sendgrid recipients --delete` |
| `analysis/valkyrie/enrichment/export-<time>/` | `enrich-export`, `enrich-run` | Questions, `filled/` answers and `llm-<time>/transcript.jsonl` |
| `analysis/valkyrie/enrichment/import-<time>/` | `enrich-import`, `enrich-run` | The validated answers, `import.json` and `answer-files/` (copies of the answer files read) |

Folders made in the same second get `_02`, `_03` ... Output folders must be real directories: a symbolic link
anywhere from `analysis/valkyrie` down is refused.

The CSV tables in `analysis/valkyrie/results/sendgrid-<time>/`:

| File | Contents |
|---|---|
| `minute_series.csv` | Per minute: records, sends, delivered, bounced or blocked, dropped, deferred, opens or clicks, spam reports, and `coverage` (`covered`, `partly`, `not covered` or `not covered, has records`; counts of a minute no export covers are empty, never 0, except the non-zero counts of a minute that holds records, which are lower bounds) |
| `hourly.csv`, `daily.csv` | The same counts (without deferred and opens or clicks) and `coverage` per hour and per day |
| `events.csv` | Records per event type |
| `empty_minute_ranges_per_export.csv` | Minutes without sends, per export |
| `empty_minute_ranges_all_exports.csv` | Minutes without a send in any export |
| `field_population.csv` | Per export, event type and field: filled, empty or absent |
| `rejected_records.csv` | Rejected records by line, with the error types |
| `implausible_timestamps.csv` | Records with an implausible timestamp |
| `stats_reconciliation.csv` | The section 10 table, when Stats API output is in the case, with `activity_minutes_covered` and `activity_count_is` (`exact`, `lower bound` or `not covered`) |
| `originating_ips.csv`, `api_keys.csv`, `outbound_ips.csv` | Sending sources |
| `senders.csv`, `subjects.csv`, `link_domains.csv` | Content |
| `recipient_domains.csv`, `reasons.csv` | Recipient domains with outcomes; bounce, drop and deferral reasons |
| `recipient_domains_classified.csv` | Every recipient domain with its type, organisation domain, country, mail host and outcomes |
| `domain_types.csv`, `organisations.csv`, `mailbox_providers.csv`, `countries.csv` | Targeting tables |
| `mail_hosts.csv` | Mail hosting, when the exports have an `mx` column |
| `campaigns.csv`, `campaign_hourly.csv`, `campaign_link_domains.csv` | Campaigns (with `campaign_key`, `sender_note`, `sender_key`, `from_addresses`, `units_without_message_id` and the full `template_key`), their sends per hour and their clicked link domains (masked as in `link_domains.csv`) |
| `languages.csv`, `scripts.csv`, `locales.csv` | Subject languages and scripts, and language by recipient country |
| `earliest_sends.csv`, `repeat_recipients_by_rank.csv` | The first 1,000 sends in time order, sends at the same instant in order of record ID (event and recipient columns needed), and every recipient sent more than one message, by rank, with messages, campaigns, first send and first record, and `records_without_event` (recipient column needed); by domain only |
| `enriched_domains.csv`, `enriched_campaigns.csv`, `sectors.csv`, `intents.csv` | Enrichment, after an import; each row has a `source` column (`model-generated, unverified`, `offline classification` or `none (not enriched)`) |

Apart from `earliest_sends.csv` (the first 1,000 sends), every table holds all rows, not just the `--top` rows
shown in the report. Tables that count events carry `records_without_event` (the series, senders, subjects,
recipient domains, originating IPs, API keys and every targeting and enrichment table); a count that none of a
row's records allows (they all come from exports without an event column) is empty, never 0, and a count next to a
non-zero `records_without_event` is a lower bound.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Done, but something needs attention; the warnings are printed. `intake`: a warning about a file (for example no window or filter recorded, rejected records, a zip member not parsed). `sendgrid report`: section 1 lists a problem (a zip member not parsed counts until it is acknowledged with `evidence annotate --acknowledge-not-parsed`), or no activity was analysed. `verify`: a check failed. `sendgrid inspect`: no timestamp column was recognised. `case repair`: it changed the case, or with `--dry-run` it found something to repair. `sendgrid enrich-run`: a request failed, the run stopped early (a refused key or credential, a redirect, an access token that could not be renewed, or three failed batches in a row), an answer was rejected after its retry, no valid answer was given (then nothing is imported), or the evidence changed after the export. `sendgrid recipients --delete`: a deleted file had changed since it was recorded. `sendgrid enrich-import`: the evidence changed after the export. |
| 2 | Usage error: a missing or unknown option. |
| 3 | Error. The failing step changed nothing. In a multi-file intake, the files before it stay in the case and are listed; running the same command again skips them. A refusal by the privacy gate also exits with 3, after deleting the files it refused, and so does an `enrich-import` whose answers hold a recipient address, and a `sendgrid report`, `enrich-export`, `enrich-run` or `enrich-import` on a case with an activity export that has no recipient column (without `--no-recipient-column`). |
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

This section covers the shareable outputs: the report's Markdown, JSON and CSV files (the full report and the
shareable report of [Sharing results](#sharing-results)), the enrichment exports
(questions, answers and model transcripts), the enrichment imports, and the question rows `enrich-run` sends to a
model.

**No recipient address appears in them.** Recipients appear as counts and domains, never the recipient column.
Text that looks like an e-mail address becomes `<email>`, whatever the address: written with `@`, `＠`, `﹫`, `%40`,
`%2540` or `=40`, as `at` or `@` in round, square, curly or angle brackets (`(at)`, `[at]`, `{at}`, `<at>`, `[@]`,
`(@)`, `<@>`), or as an HTML character reference (`&#64;`, `&#x40;`, `&commat;`), with `.` written as `.`, `。`, as
`.`, `dot`, `punto`, `punkt` or `point` in brackets (`[.]`, `(.)`, `<.>`, `(dot)`, `<dot>`, `(punto)`), as ` dot `,
as an HTML character reference (`&#46;`, `&#x2e;`, `&period;`), or as `%2e`, `%252e` or `=2e`. A recipient address
of the case also becomes `<email>` when written with spaces around `@` or `.` (`jo @ harbourline . example`), with
`at` as a word (`jo at harbourline.example`), or spelled out (`karin dot moreno at harbourline dot example`), and
where it ends a longer local part after `%`, `=`, `/`, `?`, `~` or `#` or after a percent-encoded or
quoted-printable byte (`fe80::4%jo@harbourline.example`, `u=jo@harbourline.example`, `x%2Fjo@harbourline.example`).
In a From domain or a link host, in both reports, a label that holds an e-mail-like address written in hex or in
base64 or base64url (a run of 12 or more such characters, read in any letter case, since host names are
case-insensitive), such as `6b6172696e2e6d6f72656e6f40626967636f72702e6578616d706c65.evil.example`, becomes
`<email>` (`<email>.evil.example`), whatever the address. An encoding split over labels in front of the public
suffix (DNS limits a label to 63 characters) is read over up to 4 consecutive labels joined, and the run becomes one
`<email>`, with the labels after it that hold more of the same encoding while the label before them has 32 or more
characters (an encoding cut into labels of one length), but never the label in front of the public suffix; a label of
fewer than 16 characters in front of the run that the run does not need (`cdn`) is kept. The address needs a local
part and a first domain label of 2 or more characters, and a later label that starts with 2 letters. Other ways of writing an address are not read. A value of
the `originating_ip` column that is not a plain IP address
is shown with e-mail-like text replaced (`fe80::<email>`) in the full report, and not at all in the shareable report.
A From address equal to the record's own recipient is
withheld, and one that is also a recipient address anywhere in the case is shown as `<recipient address>@<domain>`.
Evidence file names, export filters, notes and other text given at intake or with `evidence annotate` (also the
earlier values kept in the annotation history) are shown with those forms as `<email>`; a value that still holds a
recipient address is shown as `<withheld: holds a recipient address>`, and section 1 names the evidence and the field
in a note (it does not refuse the report). A value is also withheld when it holds a recipient address only as an
output shows it: in the Markdown report, where a line break, a control character or an invisible format character
(such as a soft hyphen) between the parts reads as a space (`jo at` and a line break before `harbourline.example`),
or where the value is cut to the length shown (a file name at 60 characters, an export filter at 80 in section 2 and
200 in section 3) right after the recipient's domain (`jo at harbourline.examplezz` cut to
`jo at harbourline.example …[truncated]`), or in the JSON report, where control characters are written as escapes.

The privacy gate enforces this: before a report or an enrichment export is hashed and recorded, and before
`enrich-run` sends anything, every file (or question row) is searched for every recipient address of the case in any
of those forms and in any normalised form (any case or width, invisible characters, `mailto:`, a `+tag`, a Unicode
domain with its accents or its `xn--` form: `jd@bücher.example` is `jd@xn--bcher-kva.example`). One found refuses the
command with exit code 3: the files just written are deleted, and the message names the file and where in it (the
JSON field, such as `evidence[0].annotations[1].changes.note.new`, the CSV data row and column, or the Markdown line
and the heading above it), never the value. The report's opening paragraph states how many recipient addresses the
gate checked every output against, and its JSON holds the same in a `privacy` block; the shareable report states it
in section 12 and in its own `privacy` block.

**The recipient column is required.** The recipient name set and the gate are built from the recipient addresses in
the column mapped to `email`. When a parsed activity export has no such column, its recipients are unknown, so
`sendgrid report`, `sendgrid enrich-export`, `sendgrid enrich-run` and `sendgrid enrich-import` stop with exit code 3,
naming the evidence: map the column at intake (`sendgrid inspect` lists the columns; intake the file into a new case
with `--map 'COLUMN=email'`). `--no-recipient-column` lets these commands run anyway. Then that export's recipients
are neither masked nor looked for by the gate, every From local part is shown as `<masked>` (a From address there may
be a recipient's own address), the command prints a `WARNING:`, and the report's opening paragraph says that
recipient masking was off for that evidence (in the JSON `privacy` block, `recipient_masking` is `off`, or `partial`
when other exports have the column). Subjects, display names, bounce reasons and link hosts can then hold those
recipients' names and addresses.

`enrich-run` and `enrich-import` with `--no-recipient-column` say so in their outputs too: every record of the
transcript holds `recipient_masking` (`off` or `partial`) and `evidence_without_recipient_column`, and the audit log
entry of the run and of the import, and the import's `import.json`, hold a `privacy` block with the same and the
number of recipient addresses the answers were checked for (also when masking is on). Without `--allow-external`,
the refusal to send the questions to a hosted endpoint says that recipient masking is off for that evidence, so they
can hold recipient addresses and names. Without `--no-recipient-column`, the refusals say what did not happen:
`enrich-export` wrote no export, `enrich-run` sent nothing and `enrich-import` imported nothing.

Answers are checked the same way before they are written or imported. A model answer value in `enrich-run` that holds
a recipient address in any of the forms above is rejected, and the retry names the problem without the value; a key
or a vocabulary value the model got wrong is not quoted either ("an answer has a key that is not one of the rows
sent", "intent is not one of the allowed values"), so nothing the model wrote is sent back to it. An answer file
value in `enrich-import` that holds a recipient address refuses the import (exit code 3, naming the file, line and
column). In the other values, text that looks like an e-mail address becomes `<email>` and recipient names are masked
as the gate masks them (below). Every answer value is read with its invisible and format characters removed, as the
gate reads text (below), and with control characters and line breaks as spaces, so a name written with a soft hyphen
or a zero-width space inside is masked as the name. Model replies kept in a transcript are checked as written and
with their JSON string escapes decoded (`\u0040` for `@`): e-mail-like text and names are replaced the same way (in
the decoded text when that is where they stand), and a reply or value that still holds a recipient address is kept
as `<withheld: holds a recipient address>`. A reply is withheld whole when its answers, read decoded, hold a recipient
address, or when its text, with its parts joined, holds a recipient address or a recipient name that cannot be
masked where it is written (split across text parts, inside or outside the answers' JSON, or with a control
character or a line break inside it, which an answer value is read with as a space). A stored answer that
holds a recipient address, from an import made before answers were checked, is shown as `<withheld: holds a recipient
address>` in the report, which names its import and key in section 1.

**Recipient mailbox names are masked by lookup.** Each case has a recipient name set, built from the recipient local
parts, each also in its German spellings (`jürgen` also as `juergen`, and `juergen` also as `jurgen`; `ä`, `ö` and
`ü` likewise), with each part in each of its spellings (`Juergen Schäfer` and `Jürgen Schaefer` are spellings of
`jürgen.schäfer`):

- mailbox names: every local part, and the same without its `+tag`;
- joined names, for a local part with `.`, `_`, `-` or `+`: its parts joined with a space and without separators,
  and for two parts also reversed without separators (`tina.turner` gives `tina turner`, `tinaturner` and
  `turnertina`);
- name pairs, for a local part whose parts are all letters: two neighbouring parts in either order with one
  separator between them (`.`, `_`, `-`, `+`, `/`, a space, a comma or a full stop with or without a space:
  `tina_turner`, `Turner, Tina`, `turner/tina`), also with one initial (`Tina M. Turner`) or one word of two or more
  letters that is not a common word of a language the guesser knows (`Tina Marie Turner`, `Tina-Marie Turner`)
  between them. For a part of one letter between two longer parts, the parts around it and the part before it with
  the letter joined to the part after it by an apostrophe, a hyphen, a space or nothing (`anna.o-brien`:
  `Anna Brien`, `Anna O'Brien`, `O'Brien, Anna`, `Anna O-Brien`, `Anna OBrien`). For a local part of two parts, the
  first letter of the first part before the second, after a full stop, a space, `-` or `_` (`T. Turner`,
  `K-Tanaka`), or after it (`Turner T.`). A pair needs 5 or more letters and a part that is not a common word of a
  language the guesser knows, and is masked whole or not at all;
- full names: the mailbox name of a local part of two or more parts, and its joined names without separators, when
  the parts are not all in the tool's list of common words (role names such as `info` and `billing`, lure vocabulary,
  and the common words of the languages the guesser knows);
- pieces: the parts themselves (`tina`, `turner`; in a part with digits also its letters, `garcia` in
  `maria.garcia5`), kept apart (see below).

Text is compared after normalisation: Unicode NFKC (full-width letters read as ASCII), invisible and format characters
removed (zero-width characters, bidi controls, the soft hyphen, variation selectors, the combining grapheme joiner,
the Hangul fillers, the blank Braille pattern), case folded, accents and enclosing marks ignored (`José` matches
`jose`), white space read as one space, Unicode hyphens and dashes read as `-`, and a short hand-made table of
look-alike letters read as the Latin letter they imitate (Cyrillic `а`, `о`, `р` ..., Greek `ο`, `ν` ..., Cyrillic and
Greek capitals that look like a Latin capital, such as `Т`, `М`, `Н`, `В`, `Ν` and `Τ`, Latin small capitals such as
`ʙ`, and `ǫ` for `q`). Addresses and domains are read with their accents. Text is split into tokens (runs of letters,
runs of digits, and every other character on its own), and every run of tokens is looked up; letters written apart
with single spaces (`j s m i t h`) are also read joined. In subjects, bounce and deferral reasons, From local parts and
From display names:

- a mailbox name or joined name of 3 or more characters, and a name pair, is masked wherever it appears
  (`voicemail-<rcpt-mailbox>`, `<rcpt-mailbox>-docs@...`, `Scan_<rcpt-mailbox>_20261009.pdf`, "<rcpt-mailbox> shared
  an invoice with you", "<rcpt-name>, <rcpt-name> sent you an invoice", "<rcpt-name> M. <rcpt-name> sent you a
  document");
- a full name joined without separators of 8 or more characters is also masked inside a longer word
  (`noreply<rcpt-name>` for `noreplytinaturner`);
- the names of each record's own recipient are masked whatever their length or kind (a role name such as `info`, a
  common word such as `mark`, one or two characters, a number), its mailbox and joined names of 5 or more characters
  also inside a longer word (`noreply<rcpt-mailbox>`), and its pieces ("Dear <rcpt-name>");
- in text sent to an organisation domain, the mailbox names and joined names of 3 or more characters of recipients
  there are also found inside a word written in camel case, split where a lower-case letter is followed by a capital
  (`VoicemailFrom<rcpt-mailbox>.wav`, `<rcpt-mailbox>Docs@...`); so are the own recipient's names;
- in text sent to at most three organisation domains (not consumer or ISP mailbox domains such as `gmail.com`), a lure
  naming a colleague: the pieces of 2 or more letters of recipients at those domains that are not common words of a
  language the guesser knows ("<rcpt-name> shared a file with you" sent to a colleague of `tina.turner@...`), and
  their mailbox and joined names of 5 or more characters that are not in the list of common words, also inside a
  longer word (`<rcpt-mailbox>ceo@gmail.com` and "<rcpt-mailbox>docs: new shared folder" sent to a colleague of
  `jsmith@...`);
- a mailbox name of 1 or 2 characters is also masked in text sent to a colleague at the same organisation domain
  (not at a consumer or ISP mailbox domain); one that is also a common word of a language the guesser knows (`a`,
  `is`, `on`) only when the text was sent to at most three organisation domains. For subjects this is decided over
  every subject that is the same with its numbers read as one, so "Invoice 1001 from jo" to a customer is masked like
  "Invoice 1000 from jo" to jo's colleague;
- every name and piece of a recipient whose domain the text names is masked, whatever the spelling of the domain
  (Unicode with its accents or `xn--`, any case, `[.]`, `(.)`, `(dot)` or ` dot ` for `.`, a trailing dot, a
  subdomain such as `mail.example.com` for `example.com`); the recipient domain itself is left as it is;
- a name before a Japanese, Chinese or Korean honorific (`様`, `さま`, `さん`, `殿`, `先生`, `君`, `女士`, `님`,
  `씨`), after the start of the text or a character that is not a letter or digit, becomes `<rcpt-name>`: one to four
  Han characters, two to eight katakana or two to four Hangul syllables (`<rcpt-name>様 お支払いのご確認`), in the
  subject as shown and in its template alike.

In a domain (a From domain or a link host) only the labels in front of the public suffix are looked up, an `xn--`
label in its Unicode form, and only these are masked: a full name or name pair of a recipient
(`<rcpt-name>-<rcpt-name>.files.example`), and the names (and, in link hosts, the domain, as `<rcpt-domain>`) of the
recipients whose records hold the domain, when the domain holds them for every one of those recipients (a domain made
per recipient: `<rcpt-mailbox>-docs.example` clicked only by `jsmith@...`). A piece that holds no letter (the `2` of
`anna-2@...`, the `1985` of `tom.1985@...`) is not looked up in a domain, so `secure-login2.example` and
`office1985.example` stay two readable hosts. A label that equals some other recipient's
mailbox name, or the names of only some of the recipients who received or clicked it, does not mask a domain, so
indicator domains stay readable (`security-service.example` and `accounts-payable.example` in a case with
`security@...`, `service@...` and `billing@...` recipients).

A mailbox name becomes `<rcpt-mailbox>`; a piece or a joined name without separators `<rcpt-name>`; a joined name and
a name pair one `<rcpt-name>` per part, with the separators kept; letters written apart take one placeholder for the
name they spell. The masks of a text are decided once, over every record that holds it, and the same masked text is
shown in every row. After the outputs are written, the privacy gate searches them again for names of 4 or more
characters, with a letter, from the name set, for name pairs, and for full names joined without separators of 8 or
more characters inside a longer word that is not a word the tool writes, and masks any it finds outside a mask in
place before the outputs are hashed. The words the tool writes itself (column names, fixed report text,
vocabularies), the domains of recipients and their organisations, the registrable sender domains that hold no
recipient name, MX hosts, and the From domains, their registrable domains and the link hosts as the outputs show them
are not counted; the other labels of a sender domain are. `sendgrid report` and `sendgrid enrich-export` print what
the gate masked as a `NOTE:`, and an enrichment export's `export.json` records it.

**Lookup can mask ordinary words.** It does not know what a word means: a word that equals a recipient's mailbox
name is masked in every subject, reason, From local part and display name, whoever it was sent to ("<rcpt-mailbox>
you join the call on Friday?" when `will@...` is a recipient; the sender `info@shop.example` shown as
`<rcpt-mailbox>@shop.example` when `info@...` is a recipient), and in a lure sent to few organisations a word that
equals a piece of a colleague's name is masked too ("<rcpt-name> your calendar" when `mark.lee@...` works there). The
restricted `senders.csv` lists every From address as it is, next to the form the reports show.

**What lookup does not mask:**

- a mailbox name of 1 or 2 characters in text sent neither to that recipient nor to its colleagues ("al has shared a
  file with you" sent to `jo@gmail.com` when `al@gmail.com` is a recipient), and in a subject that differs in a word
  from the ones sent to its colleagues: rows of such subjects can show the name in one and mask it in another;
- a piece (a first or last name alone) in text sent to more than three organisation domains, or to a recipient at
  another organisation than the piece's owner ("Dear Kenji" to `kchen@...`, when `kenji.sato@...` works elsewhere);
- a mailbox name or a piece inside a longer word, other than the cases above (the own recipient's names, a
  colleague's in a lure, a full name of 8 or more characters, a word written in camel case);
- in a domain, a recipient's single mailbox name or piece, unless the domain was made for that recipient (see
  above);
- look-alike letters that are not in the short table (the Unicode confusables data is not used);
- a name pair with more than one word between its parts, or with a comma or another character before a middle word
  (`Tina, Marie Turner`), and a name with a part of one letter that is first or last in the local part
  (`o.brien` gives no pair for `O'Brien`);
- the recipients of an export let through with `--no-recipient-column`;
- anything else the sender wrote into a subject or display name that is not a name from the set: a person's name
  that is not a recipient's name, a phone number, a street address. Treat subjects as personal data;
- a person's name in a sender or link domain that is not a recipient's full name or name pair
  (`hans-muster.example` when no recipient is called Hans Muster; see
  [Sharing results](#sharing-results)).

Campaign keys in the full report are hashes of the masked grouping sender and template (`sender_key` and `template`
in `campaigns.csv`), so they reveal nothing that `campaigns.csv` does not show and cannot be used to test guesses of a
masked address. The shareable report, which leaves the grouping out, has keys made with a secret kept in the case
instead ([Sharing results](#sharing-results)). Link domains are shown, never full URLs.

These hold personal data and need the same care as the exports:

- `analysis/valkyrie/evidence.duckdb`, which keeps every row verbatim;
- `analysis/valkyrie/restricted/`, which holds recipient addresses after `sendgrid recipients
  --include-personal-data`;
- the output of `valkyrie-ir show`.

Enrichment exports hold domains, senders and subjects as the report shows them, with the same masking, and no
recipient addresses. `enrich-run` checks every question row with the privacy gate before the first request: a
recipient address refuses the run before anything is sent, and a name outside a mask is masked in what is sent (for
example when evidence added after the export holds new recipients). It sends the rows to the model you choose; with a
local model they stay on the machine. The model transcript (`llm-<time>/transcript.jsonl`) holds the questions as
sent and the model's replies, checked as described above, and `filled/` the checked answers. `enrich-import` keeps a
byte copy of each answer file it read (`import-<time>/answer-files/`): an analyst's file is copied as written, after
the check that refuses recipient addresses.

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
| A zip member `was not parsed` | Intake the same zip again with the options that fit that member. For a member that is `not a CSV` (a README or other document) that is not needed, run `evidence annotate CASE N --acknowledge-not-parsed`. |
| A zip member `was not parsed: another delimiter` | The member is an export with another separator, or saved by Excel as "Unicode Text". Intake the same zip again with the `--delimiter` (and `--encoding utf-16`) the message names. Do not acknowledge it: it holds records. |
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
| `enrich-run`: `no AWS region` or `no Google Cloud region` | Pass `--region`, or set `AWS_REGION` (Bedrock) or `CLOUD_ML_REGION` (Vertex AI). |
| `enrich-run`: `no Google Cloud project` | Pass `--project`, or set `GOOGLE_CLOUD_PROJECT`. |
| `enrich-run`: `no AWS credentials` | Export `AWS_BEARER_TOKEN_BEDROCK`, or `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (with `AWS_SESSION_TOKEN` for temporary credentials). |
| `enrich-run`: `gcloud was not found on PATH`, `'gcloud auth print-access-token' failed`, `did not finish` or `printed more than 64 KiB`, or `stopped: could not renew the Google Cloud access token` | Install the Google Cloud CLI and run `gcloud auth login`, or export `GOOGLE_OAUTH_ACCESS_TOKEN`. Run `gcloud auth print-access-token` yourself to see gcloud's message. After a stop, the answers received before it are kept and, without `--no-import`, imported. |
| `enrich-run`: `bedrock refused the credentials ...` or `vertex refused the credentials ...` | Check that the credentials are valid and not expired, and that the account or project has access to the model in that region. The transcript holds the service's reply. |
| `enrich-run`: `--model is required` | Name the model; only `anthropic` has a default. For `bedrock`, a model ID or inference profile ID as the Bedrock console lists it; for `vertex`, the model ID as Vertex AI Model Garden lists it. |
| `enrich-run`: `URLError ... Connection refused`, or `no complete reply within N seconds (--timeout)` | Start the model server, check `--base-url`, or raise `--timeout` (at most 3600). |
| `enrich-run`: `... contains a character an API key cannot hold` or `... a credential cannot hold` | Set the key or credential again without the line break or space, for example `export VAR="$(tr -d '[:space:]' < key-file)"`. |
| `enrich-run`: `the reply ... contains the API key` or `... contains a credential` | The server sent back the key, a cloud credential or a request signature, as written or re-encoded, broken up or split across answers; the reply was not kept. With HTTP 401 or 403 the credentials were refused (see above); otherwise check what `--base-url` points at. |
| `enrich-run`: `--base-url must not hold a user name, password, query or fragment` or `--base-url contains the API key` | Give the base URL without them and put the key in its environment variable. |
| `enrich-run`: `NOTE: these answers were not imported` | The run was interrupted or failed unexpectedly. Run the `enrich-import` command printed with the note to import the answers it wrote. |
| `enrich-run`: `stopped: the server answered HTTP 3xx with a redirect to ...` | The server at `--base-url` redirects, and redirects are not followed. Set `--base-url` to the URL that answers without a redirect. When the message says `(not shown)`, the redirect's `Location` held a key or credential, or part of one, or was not a valid URL or host name. |
| `enrich-import`: `nothing new to import` | Every answer file was already imported with this content. Change or add a file, or name files with `--files`. |
| `enrich-import`: `... changed after it was exported` | The question files were edited. Run `enrich-export` again and fill the new export. |
| `enrich-import`: `the answers were not imported` | Fix the rows the message names and run the import again. For `... holds a recipient address`, remove the address from that value. |
| `enrich-import`: `the evidence changed after this export` | Run `enrich-export` again and answer the new questions; answers whose key no longer exists are counted as unmatched in section 9. |
| `privacy gate: FILE (WHERE) holds a recipient address` | A recipient address reached an output; the outputs were deleted (for `enrich-run`, nothing was sent). WHERE is the JSON field, the CSV data row and column, or the Markdown line and heading. This is a bug in the masking: report it, without the file. For `enrich-run` after new evidence, run `enrich-export` again. |
| `evidence N has no column mapped to the recipient field 'email'` | Map the recipient column: `valkyrie-ir sendgrid inspect FILE` lists the columns; intake the file into a new case with `--map 'COLUMN=email'`. Give `--no-recipient-column` only to accept outputs without recipient masking for that export. |
| `Evidence details hold a recipient address and are shown as '<withheld: ...>'` | A note, filter or other evidence detail (or an earlier value in its annotation history) names a recipient address. Correct the current value with `evidence annotate`; earlier values stay withheld. |
| `... imported answer value(s) hold a recipient address and are shown as '<withheld: ...>'` | An earlier import stored a value with a recipient address. Write a corrected answer for the named key into `filled/` and import it with `enrich-import ... --files NAME`. |
| Exit code 4 | Run `valkyrie-ir verify` on the case. To see the traceback, run the command again with `VALKYRIE_DEBUG=1`. |
