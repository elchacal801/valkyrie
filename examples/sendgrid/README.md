# SendGrid example: a synthetic phishing run

Every `valkyrie-ir` step on a synthetic SendGrid export, from generating the file to the restricted recipient list
and enrichment, with what each command prints. Install `valkyrie-ir` first (see
[Getting started](../../docs/getting-started.md)), then run the commands from the repository folder with the virtual
environment active.

In the sample outputs below, `/home/you` stands for your home folder, and long hashes and paths are shortened with
`…` or `...`. Your output prints them in full. The audit hashes and the times in file names differ on every run.

## The synthetic export

`make_synthetic_export.py` writes a SendGrid Email Activity CSV with the 18 columns that SendGrid's help article
lists for that export, in the same order, one row per event. It uses only the Python standard library and a fixed
seed, so every run writes the same file (SHA-256
`fabba9d8f9833a48ec8eba1930b1138d730b98321739809561ca1e173390cbe8`).

The data imitates an API key used to send phishing on 15 September 2026:

- 3,053 messages from 13:58 to 14:30 UTC, sent from four IP addresses, with the `api_key_id` column empty;
- three test sends to the sender's own addresses, then six campaigns in English, German, Spanish, Japanese and
  Russian;
- subjects that name the recipient's organization or contain the recipient's own address, and From addresses in
  the recipient's own domain;
- recipients at 18 made-up organizations and at five public mailbox providers: gmail.com, web.de, qq.com,
  mail.ru and yahoo.co.jp;
- delivered, bounce, deferred, open, click and spamreport events, the receiving mail server of each delivery, and
  one clicked link domain that uses a Cyrillic letter to look like a Latin one.

It contains no real people's data. Organization, sender and link domains end in `.example`, a name reserved for
examples that holds no real mailboxes or websites. Addresses at the public mailbox providers have generated names
such as `synthetic-1006`; never send mail to them. Every IP address comes from the ranges reserved for
documentation (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24).

## 1. Generate the file

```bash
python3 examples/sendgrid/make_synthetic_export.py demo-export.csv
```

```text
Wrote 7,289 events for 3,053 messages to demo-export.csv (synthetic data).
```

Without a file name, the script writes `sendgrid-activity-synthetic.csv`. It never overwrites an existing file.

## 2. Create the case and protect the evidence

```bash
valkyrie-ir case init ~/cases/DEMO-001
cp demo-export.csv ~/cases/DEMO-001/evidence/
chmod -R a-w ~/cases/DEMO-001/evidence
```

```text
Case DEMO-001 created at /home/you/cases/DEMO-001
Next: copy the exports into /home/you/cases/DEMO-001/evidence, make them read-only (chmod -R a-w ...), then run 'valkyrie-ir sendgrid inspect FILE' and 'valkyrie-ir intake ... FILE --source sendgrid-activity-csv ...'.
Audit head: entry 1, 71354ed6…
```

The case ID is the folder name unless you pass `--case-id`. The audit head is the position and hash of the latest
entry in `logs/valkyrie-audit.jsonl`; it differs on every run because entries carry the time.

## 3. Check the columns

```bash
valkyrie-ir sendgrid inspect ~/cases/DEMO-001/evidence/demo-export.csv
```

```text
/home/you/cases/DEMO-001/evidence/demo-export.csv  (uncompressed; 18 columns; values are not read)
  'processed'                              mapped to ts
  'message_id'                             mapped to message_id
  'event'                                  mapped to event
  ...
  'url'                                    mapped to url
Fields not found: category, subuser, user_agent
```

For a CSV, `inspect` reads only the header line, so its output is safe to share. Every column is recognized. The
fields not found are optional ones this export does not have.

## 4. Intake

```bash
valkyrie-ir intake ~/cases/DEMO-001 ~/cases/DEMO-001/evidence/demo-export.csv \
  --source sendgrid-activity-csv \
  --requested-start 2026-09-15T13:58:00Z --requested-end 2026-09-15T14:30:00Z \
  --filter "all activity for API key demo-key (synthetic)"
```

```text
Evidence 1: evidence/demo-export.csv [parsed]
  SHA-256 fabba9d8f9833a48ec8eba1930b1138d730b98321739809561ca1e173390cbe8  (2,169,032 bytes)  pre-intake custody unverified: no collection-time hash was supplied
  7,289 records parsed, 0 rejected, 0 without a parseable timestamp, 0 with an implausible one
  time span 2026-09-15T13:58:14.000000Z to 2026-09-15T15:19:27.000000Z
  columns mapped: processed->ts, event->event, message_id->message_id, ...
Next: intake further slices, then 'valkyrie-ir sendgrid report /home/you/cases/DEMO-001'.
Audit head: entry 2, b2ee0cfb…
```

The window and filter record what the export was asked for. Here the filter is the only evidence that ties the rows
to a key, because `api_key_id` is empty in every row. "Custody unverified" means no hash from the time of download
was given; with a real export, pass it with `--expected-sha256`.

## 5. Report

```bash
valkyrie-ir sendgrid report ~/cases/DEMO-001
```

```text
Report: /home/you/cases/DEMO-001/reports/sendgrid-triage-20261009T173332Z.md
JSON:   /home/you/cases/DEMO-001/reports/sendgrid-triage-20261009T173332Z.json
Tables: /home/you/cases/DEMO-001/analysis/valkyrie/results/sendgrid-20261009T173332Z
Audit head: entry 3, f33eaa8c…
```

The file names carry the time the report was made. The command exits with 0: section 1 found no problem. Open the
Markdown report. Text shown `like this` comes from the evidence, and domains are defanged (`gmail[.]com`).

### §1 Read this first

```text
- No coverage problems were detected. That is not proof of completeness: see §12.
```

With a real export, this is where a truncated export, a missing part of the window or minutes without sends appear.

### §2 Evidence

One row per file: its SHA-256, size, records parsed and rejected, the requested window, the filter and the custody
note.

### §3 Coverage per export

The sends span 13:58:14 to 14:29:57, inside the requested window, so the missing part is "none detected". The field
population table counts, per event type, how many rows fill each key field. Here `api_key_id` and `credential_id`
are empty on every event, and `originating_ip` is filled on `processed`, `delivered`, `bounce` and `deferred` rows.

### §4 Timeline

3,053 messages to 2,991 recipients in 1,044 send requests. The first send is at 13:58:14 from `203.0.113.77`, with
its `record_id` for `valkyrie-ir show`. The busiest minute is 14:10 with 199 sends. An hourly table follows; the
per-minute series is in `minute_series.csv`. The requested window covers 13:58 to 14:30 only, so the coverage column
reads `partly` for 13:00 and 14:00, with the counts shown as lower bounds (`≥`). The 15:00 hour holds only the
deliveries, opens and clicks that trail the last sends: it reads `not covered, has records`, with `≥ 50` records and
`n/a` for sends, because no export covers that hour.

### §5 Sending sources

Four originating IPs, the clients that made the send requests: `203.0.113.77` (1,330 sends), `198.51.100.23`
(1,050), `192.0.2.10` (500) and `203.0.113.78` (173), each with first and last time. Their API keys read `empty`:
`api_key_id` is empty in every row, and the API key section says so.
Each request carried 1 to 5 recipients (median 3). SendGrid's own outbound IPs are listed last.

### §6 Content

21 From addresses and 19 subjects, with addresses inside subjects replaced by `<email>` and recipients' mailbox
names by `<rcpt-mailbox>`. Before the report was kept, the privacy gate searched every file it wrote for the
recipient addresses of the case; it found none, so the command printed no `NOTE:` or error about it. The clicked link
domains
include `xn--ccount-notice-v1k[.]example`, shown next to its Unicode form `аccount-notice[.]example` and flagged
"mixed scripts in one label (CYRILLIC+LATIN)": a look-alike of `account-notice.example`.

### §7 Recipients and outcomes

Event counts (3,053 processed, 2,801 delivered, 196 bounced, 147 deferred, 791 opens, 267 clicks, 34 spam reports)
and the 26 recipient domains with their outcomes. Addresses are never listed.

### §8 Targeting: who was sent to

The summary at the top of the section:

```text
- Recipients: 2,991 distinct addresses in 26 domains; 50.8% at consumer or ISP mailbox domains and 49.2% at organization, education, government or other domains. ...
- Personalization: 3,050 of 3,053 messages (99.9%) had a subject naming the recipient's address, domain, organization, mailbox or first name; 1,253 used a From address in the recipient's own organization domain (impersonating the recipient's organization); and 0 used the recipient's own address as From.
- Subject languages (heuristic): English 1,500 sends, German 700 sends, Spanish 350 sends, Japanese 250 sends, Russian 250 sends.
```

- **8.1 Domain types**: 5 consumer mailbox domains and 21 "organization or other" domains (the 18 organizations,
  two of their subdomains and the sender's test domain).
- **8.2 Organizations**: 19 organization domains by recipients (the 18 organizations and the test domain), with
  opens, clicks, country and mail host. Subdomains such as `uk.harbourline.example` are folded into
  `harbourline.example`.
- **8.3 Mailbox providers**: Google, WEB.DE, Mail.ru, Yahoo Japan and Tencent.
- **8.4 Countries**: Germany, Russia, Japan and China, from the national mailbox providers. The `.example`
  organizations and gmail.com give no country, and the table says why ("generic TLD", "international mailbox
  provider") instead of guessing.
- **8.5 Mail hosting**: from the MX hosts SendGrid recorded for deliveries, for example Microsoft 365 for 10
  recipient domains and Mimecast for 2.
- **8.6 Campaigns**: seven campaigns, numbered by first send, each with a campaign key that stays the same when
  more evidence is added. C0001 is the three test sends. C0002 is the English password lure, From
  `it-support@<rcpt-org-domain>` ("From domain was each recipient's own organization domain; 12 From addresses")
  with the subject template `action required: <rcpt-org> password for <email> expires today`: the placeholders show
  it was personalized for each recipient and sent from each recipient's own domain.
- **8.7 Languages**: English, German and Spanish from common words, Japanese from kana, Russian from Cyrillic
  letters and common words, each with a confidence; the one-word test subject stays "undetermined". A
  language-by-country table shows, for example, the German subjects going to a German mailbox provider and the
  Japanese ones to a Japanese provider.
- **8.8 Trends**: the first sends went to `bulkmailer-ops[.]example`, the sender's own test domain, before the
  campaigns started; 61 recipients were sent more than once.

### §9 to §13

- **§9 Model-assisted enrichment** says how to add enrichment (step 9 below).
- **§10 Reconciliation** says how to add SendGrid's daily statistics; the demo has none.
- **§11 Account configuration** says that the case holds no account configuration snapshot; the demo has none.
- **§12 What the evidence cannot show** lists the limits of the evidence, including that `api_key_id` is empty in every row.
- **§13 Method** explains how the numbers were made and gives the audit head, so a shared copy can be checked with
  `valkyrie-ir verify CASE --expect-head HASH`.

The JSON report has the same content. The CSV tables in the results folder hold every row behind each list, for
example `campaigns.csv`, `organizations.csv` and `originating_ips.csv`.

A real case can hold more than activity exports: SendGrid's daily statistics, Email Logs responses, Event Webhook
batches and account configuration snapshots go into the same case and the same report. The
[SendGrid triage guide](../../docs/sendgrid-triage.md#other-sendgrid-sources) says how to pull and intake them.

## 6. Look at a cited record

```bash
valkyrie-ir show ~/cases/DEMO-001 629a9a52
```

```text
WARNING: 'record' below is the CSV row as stored at intake: a JSON object of each column name (a repeated name with _2, _3 ...) and the cell's text as read, not the line as written in the file. The evidence file itself is unchanged (its SHA-256 is in the manifest). It may contain personal data.
{
  "evidence_id": 1,
  "parsed_record": 1,
  "record_id": "629a9a526fc3417c3da8cacefb8ad11ce5627a13f4f6234b4fb66eb87de1d724",
  "record": {"processed":"1789480694","message_id":"jEL0M7EdpphRHJl16lNk2E.filterdrecv-1008eb7e86-bgsey-1-A9294110-0.0","event":"processed", ...}
}
```

This is the first send cited in §4: each cell of its row, as intake read and stored it.

## 7. Verify

```bash
valkyrie-ir verify ~/cases/DEMO-001
```

```text
Audit log: 4 entries, chain intact
Audit head: entry 4, …
Evidence 1: ok  /home/you/cases/DEMO-001/evidence/demo-export.csv
Verification passed
```

`verify` re-hashes the export and every output, checks each stored record against its record ID and hash, derives
its stored columns again, and checks the audit chain. Run it before sharing anything.

## 8. The full recipient list (restricted)

Reports never list recipient addresses. When you need them, for example to notify the people targeted:

```bash
valkyrie-ir sendgrid recipients ~/cases/DEMO-001 --include-personal-data
```

```text
WARNING: these files hold personal data of third parties (recipient e-mail addresses); README.txt in the folder lists what each file holds. Keep them inside the case and share them only with people who need them.
Restricted folder (owner-only): /home/you/cases/DEMO-001/analysis/valkyrie/restricted/recipients-20261009T173649Z
  recipients.csv
  clicked.csv
  campaign_recipients.csv
  earliest_recipients.csv
  repeat_recipients.csv
  senders_also_recipients.csv
  senders.csv
  README.txt
Audit head: entry 5, …
```

On Linux and macOS only you can open the folder (permissions 0700, files 0600). On Windows these permissions are
not applied: the folder keeps the access rights it inherits from the case folder. `recipients.csv` has one row per address with its
sends, outcomes, opens, clicks and campaign IDs; `clicked.csv` lists everyone who clicked; `earliest_recipients.csv`
shows the first sends, here the `qa1@` and `qa2@` test addresses. `senders_also_recipients.csv` lists From
addresses that also received mail in the case; the demo has none, so it holds only its header. `senders.csv` lists
the 21 From addresses as they are, each next to the form the report shows. The command refuses
to run without `--include-personal-data`. When the list is no longer needed,
`valkyrie-ir sendgrid recipients ~/cases/DEMO-001 --delete FOLDER` deletes the folder and records the deletion in the
audit log.

## 9. Enrichment (optional)

Enrichment adds what the exports cannot: who each organization is, its sector, an English translation of each
subject, and the likely intent of each campaign. First, write the questions:

```bash
valkyrie-ir sendgrid enrich-export ~/cases/DEMO-001
```

```text
Questions: /home/you/cases/DEMO-001/analysis/valkyrie/enrichment/export-20261009T173656Z
  19 of 19 organization domains, 7 of 7 campaigns; no recipient addresses.
Next, either:
  - in Claude Code, run /sendgrid-enrich ..., then 'valkyrie-ir sendgrid enrich-import ... --enriched-by "..."'; or
  - 'valkyrie-ir sendgrid enrich-run ... --provider ...' (a model API, Amazon Bedrock, Google Vertex AI or a local model).
Audit head: entry 6, …
```

The folder holds `domains.csv` and `subjects.csv` (the questions), `vocabulary.json` (the allowed sectors and
intents), a `README.md` with the rules, `export.json` (the hashes the import checks) and an empty `filled/` folder
for the answers.

The folder name carries the time of the export, so keep its path in a variable for the next commands:

```bash
EXPORT=$(ls -d ~/cases/DEMO-001/analysis/valkyrie/enrichment/export-* | tail -n 1)
echo "$EXPORT"
```

Then answer the questions in one of two ways.

The demo's organizations are made up, so a good answer for every `.example` domain is "not recognized" with low
confidence. That makes the demo a quick test that a model does not invent organizations.

### With Claude Code

From the repository folder, start [Claude Code](https://code.claude.com/docs/en/overview) with `claude` and run
`/sendgrid-enrich` followed by the path that `echo "$EXPORT"` printed:

```text
/sendgrid-enrich /home/you/cases/DEMO-001/analysis/valkyrie/enrichment/export-20261009T173656Z
```

Claude Code finds the skill through the symbolic link `.claude/skills/sendgrid-enrich`. Git for Windows checks out
symbolic links as plain text files unless they are enabled, so on Windows either clone with
`git clone -c core.symlinks=true ...` (this needs Developer Mode or administrator rights), or delete the file
`.claude\skills\sendgrid-enrich` and copy the folder `skills\sendgrid-enrich` in its place.

The skill reads the questions and writes its answers to `filled/domains-01.csv` and `filled/subjects-01.csv` in that
folder. It has no pre-approved tools, so its file writes go through your normal Claude Code permission settings.
Review the answers, then import them:

```bash
valkyrie-ir sendgrid enrich-import ~/cases/DEMO-001 "$EXPORT" \
  --enriched-by "Claude Code (sendgrid-enrich skill), reviewed by A. Analyst"
```

```text
Imported 19 domain and 7 subject answers from 2 file(s) (import 1); they appear in the next report, labeled model-generated and unverified. For a key answered in several imports, the latest import is used.
Audit head: entry 7, …
```

The counts are the answer rows with at least one answer column filled; empty rows are not imported.

### With a local model

A model served on the same machine through an OpenAI-compatible API keeps the data on the machine and needs no
`--allow-external`. With [Ollama](https://ollama.com/), which serves that API on port 11434:

```bash
ollama pull llama3.1
valkyrie-ir sendgrid enrich-run ~/cases/DEMO-001 "$EXPORT" \
  --provider openai-compatible --base-url http://localhost:11434/v1 --model llama3.1
```

```text
domains: 19 of 19 rows sent, 19 answered
subjects: 7 of 7 rows sent, 7 answered
Answers: domains 19, subjects 7; rejected after one retry: domains 0, subjects 0. Transcript: .../export-20261009T173656Z/llm-20261009T173656Z/transcript.jsonl
Imported 19 domain and 7 subject answers from 2 file(s) (import 1); they appear in the next report, labeled model-generated and unverified. For a key answered in several imports, the latest import is used.
Audit head: entry 8, …
```

`enrich-run` sends the questions in batches of 25, checks every answer against the allowed values and with the privacy
gate (an answer holding a recipient address is rejected; other text that looks like an e-mail address becomes
`<email>`), asks once more for
rejected answers, keeps every request with its response or error in `transcript.jsonl`, and imports the result. The numbers
answered depend on the model. LM Studio, llama.cpp and vLLM serve the same API; change `--base-url` to match. For a
hosted API (`--provider anthropic`, `openai` or `gemini`), set the provider's API key in the environment and add
`--allow-external` (and `--model` for `openai` and `gemini`); see the
[SendGrid triage guide](../../docs/sendgrid-triage.md).

### See the answers

Run `valkyrie-ir sendgrid report ~/cases/DEMO-001` again. The new report has a §9 "Model-assisted enrichment
(model-generated, unverified)" with who filled the answers, recipients by sector, the organizations with their
descriptions, the intent of each campaign, and each subject with its English translation. The JSON report
(`label` under `targeting.enrichment`) and the enrichment CSV tables (a `source` column) mark the same values. Treat
them as context to check, not as evidence.

## Clean up

The evidence folder is read-only, so make the case writable before deleting it:

```bash
chmod -R u+w ~/cases/DEMO-001 && rm -rf ~/cases/DEMO-001
rm demo-export.csv
```
