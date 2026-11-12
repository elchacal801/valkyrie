# Getting started

`valkyrie-ir` is the command-line tool of VALKYRIE, an offline, evidence-preserving toolkit for incident response and
threat-intelligence analysis on evidence already collected. Its available source pack reads SendGrid evidence: Email
Activity exports in CSV or JSON, Stats API JSON, Email Logs API JSON, Event Webhook batches and account configuration
snapshots. Every other source is planned, most for a target release and the rest by demand (see the
[roadmap](roadmap.md)).

Install `valkyrie-ir`, run a first case on a synthetic SendGrid export, and read the report.

## 1. What you need

- Python 3.10 or later. Check with `python3 --version` (on Windows, `py --version`). If it shows 3.9 or older,
  which is common on macOS, install a newer Python from <https://www.python.org/downloads/> or with Homebrew
  (`brew install python@3.12`). Then create the virtual environment in section 2 with that version, for example
  `python3.12 -m venv .venv`.
- git, to clone the repository. You can also download the repository as a zip file from GitHub (**Code**, then
  **Download ZIP**) and unpack it. The folder is then called `valkyrie-master`: use that name in place of
  `valkyrie`.
- Linux or macOS. The Windows commands are given as well, but Windows is not covered by the automated tests and has
  two limits, listed in section 3.
- About 150 MB of disk space for the clone and its virtual environment, plus room for your cases. A case holds the
  exports and a database of every record: the demo case below takes about three times the size of its export.

No API key, model or network connection is needed after installation.

## 2. Install

### Linux and macOS

```bash
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
```

On Debian and Ubuntu, if `python3 -m venv` fails, install the venv module first: `sudo apt install python3-venv`.

### Windows (PowerShell)

```powershell
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
```

If PowerShell refuses to run `Activate.ps1`, allow local scripts for your user once with
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again.

### Alternative: pipx

[pipx](https://pipx.pypa.io/) installs the command in its own environment without a clone:

```bash
pipx install "git+https://github.com/elchacal801/valkyrie@master"
```

The repository has no tagged releases: `@master` installs the latest code, and a commit hash in place of `master`
installs a fixed version. A pipx install has the `valkyrie-ir` command only. To run the demo in section 4, download
the generator script first:

```bash
curl -O https://raw.githubusercontent.com/elchacal801/valkyrie/master/examples/sendgrid/make_synthetic_export.py
```

Then run `python3 make_synthetic_export.py demo-export.csv` in place of the first command of section 4.

### Installing on a machine without internet access

On a machine with internet access and the same operating system and Python version, open a terminal in the folder
that holds `valkyrie` and download the dependencies into a `wheels` folder:

```bash
python3 -m pip download -d wheels pip 'duckdb>=1.4.4,<2' 'setuptools>=68' wheel
```

Copy the `wheels` and `valkyrie` folders to the offline machine. Create and activate the virtual environment as
above, then run these commands in the `valkyrie` folder:

```bash
python -m pip install --no-index --find-links ../wheels --upgrade pip
pip install --no-index --find-links ../wheels -e .
```

### Check the install

```bash
valkyrie-ir --version
```

This prints `valkyrie-ir 0.3.0.dev1`. `valkyrie-ir --help` lists the commands, the usual order to run them in, and
the exit codes.

Each new terminal needs the virtual environment again: run `source .venv/bin/activate` (Windows:
`.venv\Scripts\Activate.ps1`) from the `valkyrie` folder before using `valkyrie-ir`. To update, run `git pull` and
then `pip install -e .` in that folder.

## 3. How a case works

A case is one folder per incident. `valkyrie-ir case init` creates it:

```text
CASE_DIR/
  case.json                     the manifest: evidence files, hashes, requested windows and filters
  evidence/                     put the exports here and make them read-only
  analysis/valkyrie/            the record store (evidence.duckdb), result tables, extracted zip members,
                                and the restricted and enrichment folders
  reports/                      the reports
  logs/valkyrie-audit.jsonl     the hash-chained audit log
  logs/manifests/               the last recorded version of case.json, used by case repair
```

Rules that keep the evidence sound:

- **Start each case in a new, empty folder.** `case init` refuses a folder that already holds other files; an
  existing `evidence/` folder is allowed.
- **Copy the exports into `evidence/`, then make them read-only:** `chmod -R a-w CASE_DIR/evidence` on Linux and
  macOS. On Windows, in PowerShell:
  `Get-ChildItem CASE_DIR\evidence -Recurse -File | ForEach-Object { $_.IsReadOnly = $true }`. Intake warns about
  any activity export or zip file that is still writable.
- **Work as your normal user, not as root.** Read-only permissions do not stop root, so run `valkyrie-ir` and the
  other tools you use on the case without `sudo`.
- **Keep the original download.** Record its SHA-256 when you download it (`sha256sum FILE`, or
  `Get-FileHash FILE` on Windows) and pass it to intake with `--expected-sha256`; intake stops if the copy differs.
- **Never edit `case.json` by hand.** Commands refuse to run after a change made outside `valkyrie-ir`. Use
  `valkyrie-ir evidence annotate` to correct an export's window, filter or source.
- **`valkyrie-ir` writes only `case.json` and files under `analysis/`, `reports/` and `logs/`.** It refuses any
  output path inside an evidence folder, on an evidence file or on a link to one.
- **Run one command at a time per case.** On Linux and macOS, a second command on the same case stops at once with
  an error.

On Windows, two of these protections are missing. There is no case lock, so never run two `valkyrie-ir` commands on
the same case at the same time. The restricted recipient folder (`sendgrid recipients`) is not owner-only: it keeps
the access rights it inherits from the case folder. Keep each case in a folder only you can open, such as one under
your user profile.

## 4. Your first case

The repository includes a script that writes a synthetic SendGrid Email Activity export: about 3,000 phishing
messages sent from four IP addresses in 30 minutes, to recipients at made-up organizations and at public mailbox
providers. It contains no real people's data. Run these commands from the `valkyrie` folder:

```bash
python3 examples/sendgrid/make_synthetic_export.py demo-export.csv
valkyrie-ir case init ~/cases/DEMO-001
cp demo-export.csv ~/cases/DEMO-001/evidence/
chmod -R a-w ~/cases/DEMO-001/evidence
valkyrie-ir sendgrid inspect ~/cases/DEMO-001/evidence/demo-export.csv
valkyrie-ir intake ~/cases/DEMO-001 ~/cases/DEMO-001/evidence/demo-export.csv \
  --source sendgrid-activity-csv \
  --requested-start 2026-09-15T13:58:00Z --requested-end 2026-09-15T14:30:00Z \
  --filter "all activity for API key demo-key (synthetic)"
valkyrie-ir sendgrid report ~/cases/DEMO-001
valkyrie-ir verify ~/cases/DEMO-001
```

To delete the demo case afterward: `chmod -R u+w ~/cases/DEMO-001 && rm -rf ~/cases/DEMO-001`.

On Windows, in PowerShell, with the virtual environment active:

```powershell
python examples\sendgrid\make_synthetic_export.py demo-export.csv
valkyrie-ir case init $HOME\cases\DEMO-001
Copy-Item demo-export.csv $HOME\cases\DEMO-001\evidence\
Get-ChildItem $HOME\cases\DEMO-001\evidence -Recurse -File | ForEach-Object { $_.IsReadOnly = $true }
valkyrie-ir sendgrid inspect $HOME\cases\DEMO-001\evidence\demo-export.csv
valkyrie-ir intake $HOME\cases\DEMO-001 $HOME\cases\DEMO-001\evidence\demo-export.csv `
  --source sendgrid-activity-csv `
  --requested-start 2026-09-15T13:58:00Z --requested-end 2026-09-15T14:30:00Z `
  --filter "all activity for API key demo-key (synthetic)"
valkyrie-ir sendgrid report $HOME\cases\DEMO-001
valkyrie-ir verify $HOME\cases\DEMO-001
```

To delete the demo case afterward: `Remove-Item -Recurse -Force $HOME\cases\DEMO-001`.

What each command does:

1. The script writes `demo-export.csv` and prints `Wrote 7,289 events for 3,053 messages to demo-export.csv
   (synthetic data).`
2. `case init` creates the case folder.
3. `sendgrid inspect` reads only the header line and shows which column holds which field. All 18 columns are
   recognized.
4. `intake` hashes the file, parses it into the case, and prints its SHA-256, the number of records parsed and
   rejected, the time span and the column mapping. `--requested-start`, `--requested-end` and `--filter` record what
   the export was asked for, so the report can tell whether part of the window is missing.
5. `sendgrid report` prints the paths of the report, its JSON twin and the CSV tables.
6. `verify` re-hashes everything and ends with `Verification passed`.

Most commands end with a line such as `Audit head: entry 3, f33eaa8c…` (the full 64-character hash is printed): the
position and hash of the latest entry in the case's audit log.

The [example walkthrough](../examples/sendgrid/README.md) shows each command's output and goes on to the restricted
recipient list and enrichment.

## 5. Reading the report

Open `reports/sendgrid-triage-<time>.md` in any Markdown viewer or text editor. Text shown `like this` comes from the
evidence and may be written by the attacker: it is escaped and shortened, and domains are defanged (`example[.]com`).
`n/a` means the value needs a column the export does not have, or (in the timeline) a period no export covers; it
never means zero.

| Section | What it tells you |
|---|---|
| 1. Read this first | Every coverage problem found. Read it before anything else. |
| 2. Evidence | Each file with its SHA-256, size, requested window, filter and custody note. |
| 3. Coverage per export | Records parsed and rejected, time span, missing parts of the window, minutes without sends, and how often each key field is filled per event type. |
| 4. Timeline | First and last send with the cited record, the busiest minute, and volume per hour (or per day) with its coverage: `n/a` for time no export covers, `≥` for time covered only in part or for records (such as late opens) in time no export covers. |
| 5. Sending sources | Originating IPs (the clients that made the send requests), API key IDs (`empty` when the column holds none), recipients per request, SendGrid's outbound IPs. |
| 6. Content | From addresses, subjects, and the domains of clicked links, with look-alike domains flagged. |
| 7. Recipients and outcomes | Event counts and recipient domains with their outcomes. Addresses are never listed. |
| 8. Targeting | Domain types, organizations, mailbox providers, countries, mail hosting, campaigns, languages and trends. |
| 9. Model-assisted enrichment | How to add enrichment; after you import answers, those answers, labeled "model-generated, unverified". |
| 10. Reconciliation | SendGrid's own daily counts compared with the exports, when you intake Stats API JSON, and the messages in Email Logs searches per day, when you intake those. |
| 11. Account configuration | The state of the account in configuration snapshots, leads to check and the differences between snapshots; a sentence saying so when the case holds none. |
| 12. What the evidence cannot show | The limits of this evidence. |
| 13. Method | How the numbers were produced, and the audit head to check a shared copy against. |

With Email Logs responses, Event Webhook batches or configuration snapshots in the case, sections 1, 3, 4 and 5 gain
their parts; [Reading the report](sendgrid-triage.md#reading-the-report) in the SendGrid guide describes each.

The full tables behind every list are CSV files in `analysis/valkyrie/results/sendgrid-<time>/`. The JSON report holds
the same data for scripts.

`sendgrid report` exits with 0 when section 1 lists no problem, and with 1 when it does or when the case holds
nothing to analyze. The problems are also printed as `WARNING:` lines. For example, had the demo been intaken with
a window from 12:00 to 16:00, the report would print:

```text
WARNING: Evidence 1: The 'processed' (send) events start or end well inside the requested window. Either nothing was sent at the edges or the export is incomplete; this file alone cannot tell which.
WARNING: Evidence 1: 208 minute(s) between 2026-09-15T12:00:00Z and 2026-09-15T15:59:59Z have no 'processed' (send) events, in 2 gap(s).
WARNING: Across all exports, 208 minute(s) between 2026-09-15T12:00:00Z and 2026-09-15T16:00:00Z (bounded by the requested windows) have no 'processed' (send) events, in 2 gap(s); the longest is 2026-09-15T12:00:00Z to 2026-09-15T13:58:00Z (118 min). Missing slices show up here.
```

A warning is a question to answer, not a failure: here, either nothing was sent outside 13:58 to 14:30, or the export
is missing those hours. Section 1 says which file and which minutes to check.

To look at a record the report cites, give `show` the first characters of its `record_id` (at least 8):
`valkyrie-ir show ~/cases/DEMO-001 629a9a52`. It prints the row as stored at intake, which contains personal data.

## 6. Running on real exports

1. Export the Email Activity CSV from SendGrid
   ([how](reference/sendgrid-evidence-sources.md#email-activity-csv-export)), or ask SendGrid support for a bulk
   export. Note the time window you asked for and the exact filter. SendGrid keeps activity data for a limited time,
   as little as 3 days on some plans, so collect early: see
   [SendGrid evidence sources](reference/sendgrid-evidence-sources.md) for retention and what to request.
2. Create a new case, copy the exports into `evidence/` and make them read-only.
3. Run `valkyrie-ir sendgrid inspect` on each file. If a column is not recognized, map it at intake, for example
   `--map "Event Time=ts"`.
4. Intake each export with its own window and filter. Files that share a window and filter can go in one command:
   `valkyrie-ir intake CASE_DIR CASE_DIR/evidence/*.csv --source sendgrid-activity-csv ...`. Zip and `.gz` files are
   accepted.
5. Optionally, intake SendGrid's daily statistics with `--source sendgrid-stats-json` so section 10 can compare
   them with the exports. Email Logs responses (`--source sendgrid-email-logs`), Event Webhook batches
   (`--source sendgrid-webhook`) and account configuration snapshots (`--source sendgrid-config`) go into the same
   case: [Other SendGrid sources](sendgrid-triage.md#other-sendgrid-sources) says how to pull and intake them.
6. Run `sendgrid report`, read section 1, and resolve each warning: request a missing slice, record a forgotten
   window with `valkyrie-ir evidence annotate`, or note the limitation.
7. Run `verify` before you share any output, and see section 7 for what to share.

The [SendGrid triage guide](sendgrid-triage.md) covers every step and option in detail.

## 7. Sharing the results

Share the report (`reports/sendgrid-triage-<time>.md` and `.json`) and, when needed, the CSV tables in
`analysis/valkyrie/results/sendgrid-<time>/`. They contain no recipient addresses: before the report is kept, a privacy
gate searches every file for each recipient address of the case in the spellings the guide lists, and refuses the report
(exit code 3, its files deleted) if it finds one. The report's opening paragraph states how many recipient addresses
that was. Recipient mailbox names are masked by lookup: in subjects, bounce reasons, From local parts and display names,
a recipient's mailbox name becomes `<rcpt-mailbox>` and a name read from one `<rcpt-name>`; in From domains and link
hosts, a recipient's full name or the names of the recipients a domain was made for. The lookup does not know what a
word means, so an ordinary word that equals a mailbox name is masked too. A sender address that is also a recipient
address becomes `<recipient address>@<domain>`.

Masking needs the recipient column. If an export has none (step 2 of the guide shows how to check), the report stops
with exit code 3; map the column with `--map 'COLUMN=email'` at intake. With `--no-recipient-column` the report is
written anyway, and its opening paragraph says that recipient masking was off for that export.

The outputs do contain sender addresses, subjects, originating IPs, link domains and recipient domains. A subject can
hold other personal data the sender wrote into it, such as a person's name that is not a mailbox name or a phone
number. Treat the outputs as personal data and share them only with people working on the incident. The
[Privacy](sendgrid-triage.md#privacy) section of the SendGrid guide gives the rules in full.

For readers outside the response team, such as partners, a regulator or other organizations, write the shareable
report as well:

```bash
valkyrie-ir sendgrid report CASE_DIR --shareable
```

Next to the full report, the command writes `reports/sendgrid-shareable-<time>.md` and `.json` and the tables in
`analysis/valkyrie/results/sendgrid-shareable-<time>/`, from the same analysis, recorded in the audit log and checked
by the privacy gate in the same way. The shareable report holds the coverage of the exports, the totals, the
timeline, the originating IPs, the registrable sender domains, the link domains (hosts only), the recipient domain
types, organization domains, countries and mail hosts, the campaigns by ID and key with their language, script,
volumes and outcomes, and the sector and intent labels of an enrichment import. It never holds subjects, From
local parts or display names, bounce reasons, URL paths, recipient addresses (in the spellings the guide lists, also
hex or base64 in a domain label), recipient mailbox names outside sender and link domains, file names, export
filters, or free-text enrichment answers. It folds every organization domain with fewer than 5 recipients into one
row and shows such an organization's domain as a placeholder where it stands in a sender or link domain. Its campaign
keys are made with a secret kept in the case (`analysis/valkyrie/shareable-key.secret`), so a reader cannot test
guesses against them. A person's name in a domain the attacker registered is shown unless it is a recipient's full
name or the domain was made for that recipient: read its sender and link domains before you share it. It is refused,
with nothing written, when an export has no recipient (`email`) column, because the privacy check and the folding
need the recipients; `--no-recipient-column` writes it anyway and states that in it, also in its method section.
[Sharing results](sendgrid-triage.md#sharing-results) in the SendGrid guide lists exactly what it holds and leaves
out.

Do not share `evidence/`, `analysis/valkyrie/evidence.duckdb`, `analysis/valkyrie/extracted/`,
`analysis/valkyrie/restricted/` or the output of `valkyrie-ir show`: they hold the stored records, the recipient
addresses and, with configuration snapshots, the account's personal data and secrets. `logs/valkyrie-audit.jsonl`
records each command line in full, so it contains the case path and with it your home folder name.

Run `valkyrie-ir verify CASE_DIR` before you share anything. When you hand the whole case to someone, for example
another investigator, they can check it with `valkyrie-ir verify CASE_DIR --expect-head HASH`, using the audit head
in section 13 of the report.

## 8. Troubleshooting

Errors start with `error:` and exit with code 3: the failing step changed nothing, unless the message says
otherwise.

**`the first line does not look like a header (column 1 is a number such as a timestamp; ...)`**
The file starts with data, usually because it was split or trimmed. Copy the original header line onto the top of a
copy of the file and intake the copy.

**`N line(s) inside a value look like the start of a separate record ... An unclosed quote probably merged those records into another one.`**
or **`... line(s) of the file are not accounted for ...`**
A quote character that is never closed has merged several records into one. Nothing was stored. Open the file at the
line number given (the header is line 1) and check it against the original download. To store what parses anyway,
run the intake again with `--accept-unaccounted-lines`; intake then warns how many records the file may hold.

**`N record(s) are not valid UTF-8 ... The file was probably re-saved by Excel or another Windows program.`**
Run the intake again with `--encoding cp1252` (or `--encoding latin-1`). For a file saved as "Unicode text", the
error is `UTF-16 encoded; intake it with --encoding utf-16`: use that option.

**`no timestamp column found among [...]; name it with --map COLUMN=ts`**
The time column has an unusual name. Pass `--map "COLUMN NAME=ts"`. `valkyrie-ir sendgrid inspect FILE` shows how
every column maps; add `--map` there to try a mapping first. When none of the header cells names a column the tool
recognizes, the message gives only the number of columns, not the line, since the line may be text.

**`WARNING: evidence N (....zip!README.txt) was not parsed: not a CSV ...`**
A zip from SendGrid support can hold a README or other document next to the export. It is kept in the case, unparsed,
and its text is not shown. If it is not needed, record that with
`valkyrie-ir evidence annotate CASE N --acknowledge-not-parsed`: later reports list it as a `NOTE:` and no longer
exit with code 1 for it.

**`WARNING: evidence N (....zip!activity.tsv) was not parsed: another delimiter ...`**
The member is an export saved with another separator, or by Excel as "Unicode Text" (UTF-16). Intake the same zip
again with the options the message names, for example `--delimiter $'\t' --encoding utf-16`; only members not yet
parsed are read. Do not acknowledge such a member: it holds records.

**`WARNING: Evidence N: ... timestamp(s) carry no time zone and were read as UTC; confirm the export's time zone.`**
The export's times have no zone, so they were read as UTC. If the export used another zone, create a new case and
intake the file with `--assume-tz`, for example `--assume-tz Europe/Berlin`. For dates such as `15/09/2026 14:00`,
add `--ts-format '%d/%m/%Y %H:%M'`.

**`... is already in the case as evidence N (...); to correct its window or filter use 'valkyrie-ir evidence annotate'`**
The same file is already in the case. To change its window or filter, use
`valkyrie-ir evidence annotate CASE N --requested-start ... --requested-end ... --filter "..."`. To parse it with
different options (another time zone, encoding or mapping), create a new case.

**`.../case.json changed outside valkyrie-ir since the last command recorded it.`**
`case.json` no longer matches the audit log, usually because an intake was killed or the machine lost power. Run:

```bash
valkyrie-ir case repair CASE_DIR --dry-run   # shows what it would change
valkyrie-ir case repair CASE_DIR
```

Repair restores the last recorded version, removes data from the interrupted intake, records what it did, and tells
you which files to intake again. It never touches evidence files. If it answers `case.json differs from the last
recorded version in ways an interrupted intake cannot explain`, someone edited `case.json`: compare it with the
recorded copy whose path the error prints and copy that back, or create a new case.

**`another valkyrie-ir command is running on this case; wait for it to finish`**
Another command is working on the case. Wait until it ends, then run yours again. The lock disappears when that
command exits.

**`the evidence store .../evidence.duckdb is missing although the manifest lists parsed evidence`**
The database file was deleted or moved. Put it back if you have it; otherwise create a new case and intake the same
files to rebuild it.

**`DuckDB ... is installed; valkyrie-ir needs DuckDB 1.4.4 or later`** The Python environment holds an older
DuckDB, a pre-release or development build of 1.4.4, or DuckDB 2.0 or later (the message then says `before
2.0`). Run `pip install 'duckdb>=1.4.4,<2'` in the virtual environment, then run the command again. Every
command checks this except `references check` and `references list`, which open no evidence store.

**`... is not a VALKYRIE case (no case.json)`** The path is not a case folder: check it, or create the case with
`valkyrie-ir case init`.

**`... already holds a case`** or **`... is not empty`** from `case init`: choose a new folder name.

**`WARNING: ... is writable; make evidence read-only (chmod a-w)`** Make the file read-only as in section 3. The
intake itself succeeded.

**Exit code 4: `error: unexpected ...: .... This is a bug or an environment problem (for example memory or disk space).`**
Something failed that `valkyrie-ir` did not expect. Run `valkyrie-ir verify CASE_DIR` before continuing. Check free
disk space and memory; on a machine short of memory, set a limit such as `export VALKYRIE_MEMORY_LIMIT=8GB`. To see
the full error, run the command again with `VALKYRIE_DEBUG=1` set, for example
`VALKYRIE_DEBUG=1 valkyrie-ir sendgrid report CASE_DIR`, and include that traceback, without case data, in a
[bug report](https://github.com/elchacal801/valkyrie/issues). In PowerShell, set these variables with
`$env:VALKYRIE_MEMORY_LIMIT = "8GB"` and `$env:VALKYRIE_DEBUG = "1"`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Done, but something needs attention: read the `WARNING:` lines. Also returned when `verify` finds a problem, when `sendgrid report` finds nothing to analyze, when `sendgrid inspect` finds no timestamp column, and when `case repair` changes a case (or, with `--dry-run`, finds something to repair). |
| 2 | Usage error: a missing or wrong option. `--help` shows the right form. |
| 3 | Error. The failing step changed nothing. In a multi-file intake, the files before it stay in the case and are listed; running the same command again skips them. |
| 4 | Unexpected error (a bug, or a problem such as memory or disk space). Run `verify` on the case. |
| 130 | Interrupted by Ctrl-C (129 by SIGHUP, 143 by SIGTERM). An interrupted intake discards what it had parsed from the current file and records the failure; run the same command again. |
