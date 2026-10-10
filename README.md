<p align="center">
  <img src="docs/images/valkyrie-banner-v2.jpeg" alt="VALKYRIE" width="100%"/>
</p>

<h1 align="center">VALKYRIE</h1>

<p align="center">
  <strong>Offline, evidence-preserving incident response on evidence you have already collected.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-pre--release-orange?style=flat-square" alt="Status: pre-release"/>
  <a href="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml"><img src="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square" alt="Python 3.10 or later"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache--2.0-blue?style=flat-square" alt="Licence: Apache-2.0"/></a>
</p>

VALKYRIE is an offline incident-response toolkit that works on evidence you have already collected. Today it reads
one service: **SendGrid**. Its command, `valkyrie-ir`, turns SendGrid Email Activity exports and Stats API JSON into a
triage report. It never changes the evidence, and it records every command that changes a case in a hash-chained audit
log. VALKYRIE is pre-release. Entra ID and Microsoft 365 come next, then Windows host forensics, Okta, AWS, Azure and
the other email and SMS sending platforms for v1.0 in late 2027, and AI-agent investigations, open-directory threat
intelligence, endpoints, network devices and more SaaS in the 1.x releases: see [Roadmap](#roadmap).

- **Reads:** SendGrid Email Activity CSV exports (plain, `.gz` or `.zip`) and Stats API JSON that you have already
  downloaded. It does not collect logs and never connects to SendGrid.
- **Needs:** Python 3.10 or later. No API key, no language model and no network connection after installation.
- **Evidence:** never written to. Each export is hashed before it is read, and `valkyrie-ir verify` checks the
  hashes again.
- **Runs on:** Linux and macOS. Windows has two limits; see the [FAQ](#faq).

## What it tells you about a SendGrid incident

Point `valkyrie-ir` at the Email Activity exports from a SendGrid account (for example one whose API key leaked and
was used to send phishing). It writes a report that answers:

- **Is the evidence complete?** Whether an export hit SendGrid's 1,000,000-event export cap, which part of the time
  window you asked for is missing, minutes with no sends, rows that could not be read, and columns that are empty.
- **When?** First and last send, the busiest minute, and volume per hour and per minute.
- **From where?** The IP addresses that made the send requests, the API key IDs in the rows, and how many recipients
  each request carried.
- **What was sent?** From addresses, subjects, and the domains of links people clicked, with look-alike domains
  flagged.
- **What happened to it?** Delivered, bounced, deferred, dropped, opened, clicked and reported as spam.
- **Who was targeted?** Recipient domains and their type (consumer mailbox, organisation, education, government),
  the organisations hit, countries, who hosts their mail (Google, Microsoft 365 and others), campaigns, subject
  languages, and trends such as personalised subjects, senders posing as the recipient's own domain, and test sends
  before the main run.

Optionally, a language model can add company descriptions, sectors, subject translations and the likely intent of
each campaign. Those answers stay in their own report section, labelled "model-generated, unverified".

What the exports cannot show, and so neither can `valkyrie-ir`:

- **Message bodies.** Exports hold subjects and senders, not the body, so intent is judged from those.
- **API calls that send no mail**, such as key validation, key creation, contact exports or settings changes. Ask
  SendGrid support for key audit records. See [SendGrid evidence sources](docs/reference/sendgrid-evidence-sources.md).
- **Whether delivered mail reached the inbox.** "Delivered" means the receiving server accepted it.

## Quick start (about five minutes)

You need Python 3.10 or later (check with `python3 --version`; for an older version, see
[Getting started](docs/getting-started.md#1-what-you-need)) and git. These commands are for Linux and macOS; for
Windows, see [Getting started](docs/getting-started.md).

**1. Install.**

```bash
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
valkyrie-ir --version
```

The last command prints `valkyrie-ir 0.2.0.dev1`.

**2. Make a demo export.** The script writes a synthetic SendGrid export: about 3,000 phishing messages sent in
30 minutes, with no real people's data.

```bash
python3 examples/sendgrid/make_synthetic_export.py demo-export.csv
```

**3. Create a case and add the export as read-only evidence.**

```bash
valkyrie-ir case init ~/cases/DEMO-001
cp demo-export.csv ~/cases/DEMO-001/evidence/
chmod -R a-w ~/cases/DEMO-001/evidence
```

**4. Intake the export**, with the time window and filter it was exported with.

```bash
valkyrie-ir intake ~/cases/DEMO-001 ~/cases/DEMO-001/evidence/demo-export.csv \
  --source sendgrid-activity-csv \
  --requested-start 2026-09-15T13:58:00Z --requested-end 2026-09-15T14:30:00Z \
  --filter "all activity for API key demo-key (synthetic)"
```

**5. Write the report and check the case.**

```bash
valkyrie-ir sendgrid report ~/cases/DEMO-001
valkyrie-ir verify ~/cases/DEMO-001
```

`sendgrid report` prints the path of the report, `~/cases/DEMO-001/reports/sendgrid-triage-<time>.md`. Open it and
read section 1 first. `verify` ends with `Verification passed`.

The [example walkthrough](examples/sendgrid/README.md) explains what each step prints and every section of the
report. To delete the demo case afterwards: `chmod -R u+w ~/cases/DEMO-001 && rm -rf ~/cases/DEMO-001`.

## Running it on your own exports

1. Export the Email Activity CSV from SendGrid (the console, the API, or a bulk export from SendGrid support; see
   [how](docs/reference/sendgrid-evidence-sources.md#email-activity-csv-export)). Write down the time window you
   asked for and the exact filter you used.
2. Create a new case, copy the exports into its `evidence/` folder and make them read-only.
3. Run `valkyrie-ir sendgrid inspect FILE` to check that the columns are recognised. It reads no values.
4. Intake each export with its own `--requested-start`, `--requested-end` and `--filter`.
5. Optionally, add SendGrid's daily statistics (Stats API JSON) so the report can check the exports against them.
6. Run `sendgrid report`, read section 1, then run `verify` before you share anything. See
   [Sharing the results](docs/getting-started.md#7-sharing-the-results) for what is safe to share.

The [SendGrid triage guide](docs/sendgrid-triage.md) covers each step, zip files, Excel-saved files, time zones and
every option.

## Commands

| Command | What it does |
|---|---|
| `valkyrie-ir case init CASE_DIR` | Create a case: `evidence/`, `analysis/`, `reports/`, `logs/` and `case.json` |
| `valkyrie-ir sendgrid inspect FILE` | Show how an export's columns map, without reading any values |
| `valkyrie-ir intake CASE_DIR FILE... --source ...` | Hash and parse exports into the case |
| `valkyrie-ir evidence annotate CASE_DIR ID ...` | Record or correct an export's requested window, filter or source, or acknowledge a zip member that is not needed (`--acknowledge-not-parsed`) |
| `valkyrie-ir sendgrid report CASE_DIR` | Write the triage report (Markdown, JSON and CSV tables) |
| `valkyrie-ir sendgrid report CASE_DIR --shareable` | Also write a shareable report for readers outside the response team: coverage, totals, timeline, originating IPs, sender and link domains, recipient domain types, organisation domains, countries, mail hosts and campaigns, without subjects, local parts or other personal text |
| `valkyrie-ir show CASE_DIR RECORD_ID` | Print one original record cited in a report (contains personal data) |
| `valkyrie-ir verify CASE_DIR` | Re-hash evidence and outputs, re-check the stored records and the audit log |
| `valkyrie-ir case repair CASE_DIR` | Recover a case after an intake was killed or the machine lost power |
| `valkyrie-ir sendgrid recipients CASE_DIR --include-personal-data` | Write every recipient address to a restricted folder |
| `valkyrie-ir sendgrid enrich-export CASE_DIR` | Write enrichment questions: organisation domains and campaign subjects |
| `valkyrie-ir sendgrid enrich-run CASE_DIR EXPORT_DIR --provider ...` | Answer the questions with a model API or a local model, then import |
| `valkyrie-ir sendgrid enrich-import CASE_DIR EXPORT_DIR --enriched-by "..."` | Check answers filled in elsewhere and import them |
| `/sendgrid-enrich EXPORT_DIR` (in Claude Code, started from the repository folder) | Answer the questions in Claude Code, without a separate API key |

`valkyrie-ir --help` and `valkyrie-ir COMMAND --help` list every option. Exit code 0 means done, 1 means done with
warnings to read (or verification failed), 2 a usage error, 3 an error that changed nothing, and 4 an unexpected
error.

## Where the outputs go

Everything `valkyrie-ir` writes stays inside the case folder:

```text
CASE_DIR/
  case.json                     the manifest: evidence files, their hashes, what each export was asked for
  evidence/                     your exports, read-only; valkyrie-ir never writes here
  reports/                      sendgrid-triage-<time>.md (the report) and .json; with --shareable also
                                sendgrid-shareable-<time>.md and .json
  analysis/valkyrie/
    evidence.duckdb             every parsed record, verbatim
    results/sendgrid-<time>/    the full CSV tables behind each report
    results/sendgrid-shareable-<time>/  the tables of a shareable report
    extracted/                  members of intaken zip files (read-only)
    restricted/                 recipient lists, only when you ask for them
    enrichment/                 enrichment questions, answers and model transcripts
  logs/valkyrie-audit.jsonl     hash-chained log of every command that changed the case
  logs/manifests/               each recorded version of case.json, used by case repair
```

A new report never overwrites an earlier one.

## Privacy and safety

- **Offline by default.** Every command works without a network connection. Only `sendgrid enrich-run` connects,
  and only to the model endpoint you name. With Vertex AI, the `gcloud` command it runs for an access token may
  contact Google itself.
- **Evidence is read-only.** `valkyrie-ir` writes only `case.json` and files under `analysis/`, `reports/` and
  `logs/`. It refuses any output path inside an evidence folder, on an evidence file or on a link to one. It hashes
  each export before reading it, and `verify` re-checks the hashes.
- **No recipient addresses in shareable outputs.** Reports, tables, enrichment exports and model requests show
  recipients as counts and domains. E-mail addresses inside subjects, bounce reasons and sender display names are
  replaced with `<email>` (also when written as `name[@]domain[.]tld`, `name (at) domain.tld`, `%40` or `=40`, and a
  recipient's address written as `name at domain dot tld`), and a From address that is also a recipient address with
  `<recipient address>@<domain>`. A label of a From domain or link host that holds an e-mail address in hex or base64
  becomes `<email>`. A privacy gate searches every report and enrichment export before it is kept, and
  every row before it is sent to a model, for the case's recipient addresses in the spellings listed in the guide,
  and refuses the command (exit code 3) when it finds one; the report states how many addresses it checked against.
  Model and analyst answers are checked the same way before they are written or imported. An export with no
  recipient column stops the report and the enrichment commands (exit code 3) unless `--no-recipient-column` accepts
  outputs without recipient masking for it.
- **Recipient mailbox names are masked by lookup.** In subjects, bounce reasons, display names and From local parts,
  a recipient's mailbox name becomes `<rcpt-mailbox>` and a name read from one `<rcpt-name>`, the same way in every
  row. In From domains and link hosts only full names and the names of the recipients a domain was made for are
  masked, so indicator domains stay readable. The lookup also masks an ordinary word that equals a mailbox name, and
  it does not find other personal data a sender wrote into a subject, such as a person's name that is not a
  recipient's name. Treat subjects as personal data.
- **A shareable report for outsiders.** `sendgrid report --shareable` adds a second report that holds only
  coverage, totals, the timeline, originating IPs, sender registrable domains, link hosts, recipient domain types,
  organisation domains, countries, mail hosts, campaigns by ID and key, and enrichment labels from fixed lists. It
  never holds subjects, From local parts, display names, bounce reasons, URL paths, recipient addresses or mailbox
  names, file names, export filters or free-text enrichment answers. It folds organisation domains with fewer than 5
  recipients into one row and hides them in sender and link domains, and its campaign keys are made with a secret
  kept in the case. A person's name in an attacker's domain is shown unless it is a recipient's full name or the
  domain was made for that recipient. The privacy gate checks it like the full report. Like the full report, it is
  refused when an export has no recipient (`email`) column, unless `--no-recipient-column` is given.
- **The full recipient list is opt-in.** Only `sendgrid recipients --include-personal-data` writes addresses. On
  Linux and macOS it writes them to a folder only you can open. On Windows the folder keeps the access rights it
  inherits from the case folder, so keep the case in a folder only you can open, such as one in your user profile.
- **Model enrichment is optional and labelled.** The report is built without any model. Model answers appear only
  in their own section, marked "model-generated, unverified".
- **Hosted model APIs need `--allow-external`.** A local model on the same machine does not. Case data is never
  sent over plain `http` to another machine.
- **Credentials come only from environment variables** (and, for Vertex AI, from `gcloud`). Request headers are
  never kept, and a reply that contains a key or credential of 12 characters or more is refused, so no such key or
  credential is written to the case.
- **Treat the case folder like the evidence.** `evidence.duckdb` and `restricted/` hold the original rows and
  addresses.

## FAQ

**Do I need an API key or a paid model?** No. Everything except the optional enrichment step runs offline with no
model. For enrichment you can use Claude Code (your Claude Code login, no separate API key), a local model through
an OpenAI-compatible server such as Ollama, a hosted API with your own key, or Claude through your organisation's
own AWS or Google Cloud account (Amazon Bedrock or Vertex AI).

**Which model does `enrich-run` use, and where do the credentials come from?** With `--provider anthropic`,
`claude-sonnet-5-5` unless `--model` names another, and the key from `ANTHROPIC_API_KEY`. Every other provider
needs `--model`. Amazon Bedrock (`--provider bedrock --region ...`) reads a Bedrock API key from
`AWS_BEARER_TOKEN_BEDROCK`, or AWS access keys from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN`. Vertex AI (`--provider vertex --project ... --region ...`) reads an access token from
`GOOGLE_OAUTH_ACCESS_TOKEN` or asks `gcloud auth print-access-token`. OpenAI, Gemini and OpenAI-compatible servers
read `OPENAI_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, and `VALKYRIE_LLM_API_KEY`. See
[Step 8 of the SendGrid guide](docs/sendgrid-triage.md#step-8-enrich-with-a-language-model-optional).

**Which operating systems does it run on?** Linux and macOS, with Python 3.10 or later. The automated tests run on
Linux (Ubuntu, Python 3.10 to 3.12). Windows is not covered by the tests, and it has two limits: `valkyrie-ir`
cannot lock a case there, so never run two commands on the same case at the same time; and Windows does not apply
the owner-only permissions of the restricted recipient folder, so keep the case in a folder only you can open.

**How large an export can it handle?** One Email Activity CSV export holds at most 1,000,000 events (SendGrid's
cap), and `valkyrie-ir` flags a file at that count as truncated. A case can hold many exports; events that appear
in more than one export are counted once, with each field taken from the copy that fills it, whatever order the
exports were intaken in, and copies that cannot be matched safely are counted in the report's first section. The
records are kept in a DuckDB database file inside the case. By default DuckDB may use up to half of the machine's
memory (4GB on Windows); set `VALKYRIE_MEMORY_LIMIT` (for example `8GB`) to change that.

**Can it change my evidence?** No. It only reads and hashes the exports, and it refuses to write into an evidence
folder. Make the exports read-only anyway (`chmod -R a-w`): intake warns about any activity export or zip file
that is still writable.

**Does it contact SendGrid?** No. `valkyrie-ir` reads files you have already exported. It never connects to
SendGrid or uses your SendGrid API keys.

## Host-forensics agent

The repository also holds a host-forensics agent for the SIFT Workstation: an MCP server that wraps disk, memory
and timeline tools for Claude Code, the `/investigate` Claude Code skill, evidence-protection hooks and an
installer (`install.sh`). It receives security and correctness fixes only, and its MCP tool wrappers are removed at
v1.0. See [Host-forensics agent](docs/host-forensics-agent.md).

A host-forensics pack for `valkyrie-ir` (disk-image registration, and import of forensic tool output and Mulder case
files) is planned, with its first release in v0.3.x: see the [roadmap](docs/roadmap.md#host-forensics-track).

## Roadmap

VALKYRIE is pre-release. Dates after v0.2.0 are targets, re-planned at each release. The [roadmap](docs/roadmap.md)
lists every planned source by kind of case, with the release it lands in.

| Release | Target | Main content |
|---|---|---|
| v0.2.0 | 2026-11-06 | The full SendGrid pack |
| v0.3.0 | About January 2027 | Entra ID and Microsoft 365, and a findings ledger that accepts approval only from a person |
| v0.3.x | About March 2027 | The first host release: disk-image registration and Windows event-log import |
| v0.4 to v0.6 | May to September 2027 | Okta; AWS; Azure and Microsoft Graph activity logs; Mailgun, Twilio, Brevo, Mailchimp Transactional, Postmark and Amazon SES sending analyses; Defender XDR exports; the rest of the Windows host pack, including import of Mulder case files; one timeline across host and cloud |
| v1.0 | Late 2027 | The first wave complete, with stable schemas, signed releases and packaging for the SIFT Workstation |
| 1.x | Quarterly from 2028 | In order: AI-agent investigations, open-directory threat intelligence and Velociraptor and UAC collections; KAPE collections, Linux, ESXi and edge appliances; GitHub, Google Workspace and Google Cloud, Salesforce and email files; breach scoping, extortion claims, custody packages, multi-analyst cases, OpenRelik workers and DFIR-IRIS payloads; more cloud, identity, SaaS and AI-provider sources; macOS, mobile and other EDR exports, backup and virtualisation, email gateways and network sensors. The order follows demand |

## Documentation

The [documentation index](docs/README.md) lists every guide. Start with [Getting started](docs/getting-started.md).

## Contributing, security and licence

- [CONTRIBUTING.md](CONTRIBUTING.md): set up a development environment, run the tests and propose changes.
- [SECURITY.md](SECURITY.md): the threat model and how to report a vulnerability privately.
- [CHANGELOG.md](CHANGELOG.md): changes by version.
- Licence: [Apache License 2.0](LICENSE). Copyright and third-party notices are in [NOTICE](NOTICE): parts of
  `skills/ir-analysis/SKILL.md` and `skills/ir-analysis/protocols/orchestrator.md` are derived from
  [Blevene/structured-analysis-skill](https://github.com/Blevene/structured-analysis-skill) (Apache License 2.0),
  and each of those files says so in a header comment.

Maintained by Diego Parra / [CrimsonVector Security](https://crimsonvector.com/).
