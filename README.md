<p align="center">
  <img src="docs/images/valkyrie-banner-v2.jpeg" alt="VALKYRIE" width="100%"/>
</p>

<h1 align="center">VALKYRIE</h1>

<p align="center">
  <strong>Offline, evidence-preserving incident response and threat-intelligence analysis on evidence already
  collected.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-pre--release-orange?style=flat-square" alt="Status: pre-release"/>
  <a href="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml"><img src="https://github.com/elchacal801/valkyrie/actions/workflows/tests.yml/badge.svg" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square" alt="Python 3.10 or later"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License: Apache-2.0"/></a>
</p>

VALKYRIE is a toolkit for incident response and threat-intelligence analysis on evidence that has already been
collected: host and endpoint evidence, identity, cloud, SaaS and AI-service logs, email and messaging records, network
and edge device logs, and captures of attacker infrastructure. It works offline by default, never writes to the
evidence, keeps the provenance of every record it parses, states what the evidence covers before it draws
conclusions, and records every command that changes a case in a hash-chained audit log. Its command-line tool is
`valkyrie-ir`. VALKYRIE is pre-release (0.3.0.dev1). This development build takes in SendGrid evidence (the
SendGrid pack), IP intelligence the analyst states (`ip-intel`) and, as development work toward v0.3.0, the
Microsoft 365 Unified Audit Log (`m365-ual`), Entra ID sign-ins and directory audit records from Microsoft Graph
lists (`entra-signins`, `entra-audit`), the Exchange Online message trace Enhanced summary report
(`exo-message-trace`) and coverage-input snapshots of licenses, the tenant, its domains, the audit log configuration
and mailbox audit settings (`m365-snapshot`), whose parsers are built from Microsoft's documentation and not yet
compared with real exports. The other sources are planned, most for a target release up to v1.0 in late 2027 or in the
quarterly 1.x releases after it, and the rest by demand.

## What VALKYRIE covers

The [roadmap](docs/roadmap.md) lists every planned source by track, with its release or "By demand". Target dates
for each release are under [Roadmap](#roadmap).

| Status | Track | What it covers |
|---|---|---|
| Planned: v0.3.x (first host release) to v0.6, then v1.1 to v1.6 | [Host and endpoint](docs/roadmap.md#host-and-endpoint) | Windows hosts: disk images registered by hash, event logs (EvtxECmd and Hayabusa output), plaso, MFTECmd and Volatility 3 output, and Mulder case files; Defender for Endpoint exports. Then Velociraptor, UAC and KAPE collections, Linux, macOS and mobile, browser and infostealer artifacts, CrowdStrike FDR, ESXi and backup systems |
| Available separately (SIFT Workstation, `install.sh`); security and correctness fixes only; MCP wrappers removed at v1.0 | [Host and endpoint](docs/roadmap.md#host-and-endpoint) | Host-forensics agent: an MCP server that runs SIFT Workstation tools for Claude Code, the `/investigate` skill and evidence-protection hooks ([guide](docs/host-forensics-agent.md)) |
| In this development build (0.3.0.dev1), not released; parsers schema-derived | [Identity](docs/roadmap.md#identity) | Entra ID sign-ins and directory audit records from Microsoft Graph `signIns` and `directoryAudits` list responses, v1.0 and beta (`entra-signins`, `entra-audit`) |
| Planned: v0.3.0 and v0.3.1 (Entra ID), v0.4 (Okta), v0.5, v1.3, v1.5 | [Identity](docs/roadmap.md#identity) | Entra ID sign-in and audit logs, Entra ID Protection and tenant snapshots; Okta; Microsoft Graph activity logs; Google Workspace; AD FS and hybrid identity, Duo, secret stores and help-desk tickets |
| Planned: v0.3.x (Azure), v0.4 (AWS), v1.3 (Google Cloud), v1.5 | [Cloud platforms](docs/roadmap.md#cloud-platforms) | AWS CloudTrail, GuardDuty and IAM snapshots; the Azure Activity log; Google Cloud Audit Logs; OCI Audit; Kubernetes audit logs and container registries |
| In this development build (0.3.0.dev1), not released; parsers schema-derived | [SaaS](docs/roadmap.md#saas) | Microsoft 365 Unified Audit Log: `Search-UnifiedAuditLog` CSV, Purview portal CSV, Management Activity API content and Graph `auditLogQuery` records (`m365-ual`), with the cap check of each export path and the AuditData keys of the security record types 28, 29, 40, 41, 47, 51, 61, 64 and 65; coverage-input snapshots (`m365-snapshot`): Graph `subscribedSkus`, users with `assignedLicenses`, `organization` and `domains` responses and `Get-AdminAuditLogConfig` and `Get-Mailbox` output; Hawk and DFIR-O365RC output recognized, not parsed |
| Planned: v0.3.0 and v0.3.1 (Microsoft 365), v0.6, v1.3, v1.5 | [SaaS](docs/roadmap.md#saas) | Microsoft 365 Unified Audit Log and Exchange Online configuration; Defender XDR exports; GitHub and GitHub Actions; Salesforce; Snowflake, npm and PyPI; Workday, MOVEit and integration inventories |
| Planned: v0.4 (Bedrock), v0.5, v1.1 (AI-agent investigations), v1.3, v1.5 | [AI](docs/roadmap.md#ai) | Amazon Bedrock, Azure OpenAI, Vertex AI, OpenAI and Anthropic logs and Microsoft 365 Copilot records; AI-agent investigations from the stores of Claude Code, Codex CLI, Gemini CLI, OpenClaw, Hermes Agent and other agents |
| Available now | [Email and messaging](docs/roadmap.md#email-and-messaging) | SendGrid: Email Activity exports in CSV or JSON, Stats API JSON, Email Logs API JSON, Event Webhook batches and account configuration snapshots ([guide](docs/sendgrid-triage.md), [evidence sources](docs/reference/sendgrid-evidence-sources.md)) |
| In this development build (0.3.0.dev1), not released; parser schema-derived | [Email and messaging](docs/roadmap.md#email-and-messaging) | Exchange Online message trace: the EAC Enhanced summary report CSV (`exo-message-trace`), with its result and file size caps; `Get-MessageTraceV2` and `Get-MessageTraceDetailV2` output and the Summary and Extended reports are refused, since no checked page gives their columns |
| Planned: v0.3.0, v0.6, v1.3, v1.6 | [Email and messaging](docs/roadmap.md#email-and-messaging) | Exchange Online message trace (the other shapes); Mailgun, Twilio (SMS), Brevo, Mailchimp Transactional, Postmark and Amazon SES; EML and MSG files, Gmail logs and DMARC reports; Proofpoint and Mimecast |
| Planned: v1.2, v1.5, v1.6 | [Network and edge](docs/roadmap.md#network-and-edge) | FortiGate, PAN-OS, Cisco ASA, Ivanti, NetScaler and SonicWall logs; output of appliance check tools; web server access logs; Cloudflare; cloud flow logs; Zeek, Suricata and PCAP |
| In this development build (0.3.0.dev1), not released | [Threat intelligence](docs/roadmap.md#threat-intelligence) | IP intelligence the analyst states: a CSV of networks with their ASN, organization and country (`ip-intel`) |
| Planned: v0.3.0 (IP-to-ASN data from a CSV, for Microsoft 365), v0.4 (IP-to-ASN databases), v0.6 (IOC lists), v1.1 | [Threat intelligence](docs/roadmap.md#threat-intelligence) | Open-directory captures (WARC files and mirrors), attacker-side agent stores, STIX 2.1 and MISP intake and export, IOC lists and IP-to-ASN databases supplied by the analyst |
| Planned: v0.4, v0.5, v1.4 | [Interop and reporting](docs/roadmap.md#interop-and-reporting) | Log Analytics and Sentinel exports, a Sigma rule pack and Timesketch export; breach scoping, extortion-claim checks, chain-of-custody packages and multi-analyst cases; OpenRelik, DFIR-IRIS, OCSF and ATT&CK Navigator |

Every `valkyrie-ir` source pack shares one core, available now: case folders, hashing before reading, record
provenance, the hash-chained audit log and `verify` (see [How it works](#how-it-works)). From v0.3.1 the core adds a
findings ledger that re-checks every citation against the cited records and accepts approval only from a person.

## How it works

A case is one folder per incident. `valkyrie-ir case init` creates it in a new, empty folder, and every output stays
inside it:

```text
CASE_DIR/
  case.json                     the manifest: evidence files, their hashes, what each export was asked for
  evidence/                     the evidence, read-only; valkyrie-ir never writes here
  reports/                      the reports (Markdown and JSON); a new report never overwrites an earlier one
  analysis/valkyrie/
    evidence.duckdb             every parsed record as stored at intake, with its provenance
    results/                    the full CSV tables behind each report
    extracted/                  members of intaken zip files (read-only)
    restricted/                 recipient lists and account data of configuration snapshots, written only on request
    enrichment/                 enrichment questions, answers and model transcripts
  logs/valkyrie-audit.jsonl     hash-chained log of every command that changed the case
  logs/manifests/               the last recorded version of case.json, used by case repair
```

These rules hold for every source, the planned ones included:

- **Offline by default.** Every command runs without a network connection, except `sendgrid enrich-run`, which
  connects only to the model provider chosen with `--provider`, or to the `--base-url` given (with Vertex AI, `gcloud`
  may also contact Google for an access token). VALKYRIE does not collect evidence: it reads exports and collections
  that have already been made, and never connects to the service whose records it reads.
- **Evidence is read-only.** `valkyrie-ir` writes only `case.json` and files under `analysis/`, `reports/` and
  `logs/`. It refuses any output path inside an evidence folder, on an evidence file or on a link to one.
- **Every record keeps its provenance.** Each evidence file is hashed (SHA-256) before it is read, and
  `--expected-sha256` checks it against a hash recorded at collection. Each parsed record is stored with its evidence
  ID, its position in the file, a record ID and a hash of the record as stored at intake; reports cite record IDs,
  and `valkyrie-ir show` prints the stored record. `valkyrie-ir verify` re-hashes the evidence and outputs, checks
  every stored record against its record ID and hash, derives the stored fields again, reads the files of the other
  source types again, and checks the audit chain, also against a head recorded elsewhere (`--expect-head`).
- **Coverage comes before conclusions.** Intake records the time window and filter each export was made with. Each
  report opens with what the evidence covers: export caps, missing parts of the requested window, gaps, rows that
  could not be read, and how often each field is filled. A value that needs a column the export lacks reads `n/a`,
  never zero.
- **Personal data stays out of shareable outputs.** Reports and tables show the recipients and other targets of an
  incident only as counts and domains, and their addresses are written only on request, into
  `analysis/valkyrie/restricted/`. In the SendGrid pack, a privacy gate refuses any report or enrichment export that
  holds a recipient address of the case, and `sendgrid report --shareable` writes a report for readers outside the
  response team.
- **Model output is kept apart and labeled.** Reports are built without a language model. Optional enrichment
  answers are validated, hashed, stored with who produced them, and shown in their own report section, labeled
  "model-generated, unverified". Text from the evidence is treated as untrusted data, never as instructions.

## Install

You need Python 3.10 or later (check with `python3 --version`) and git. On Linux and macOS:

```bash
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
valkyrie-ir --version
```

The last command prints `valkyrie-ir 0.3.0.dev1`. For an older Python, see
[What you need](docs/getting-started.md#1-what-you-need); for Windows, pipx or a machine without internet access, see
[Install](docs/getting-started.md#2-install) in Getting started. After installation, no network connection, API key
or language model is needed.

## Try it

The demo runs the case workflow (create, intake, report, verify) on a synthetic SendGrid Email Activity export: about
3,000 phishing messages sent in 30 minutes, with no real people's data. It takes about five minutes. Run the commands
from the `valkyrie` folder with the virtual environment active.

**1. Make the demo export.**

```bash
python3 examples/sendgrid/make_synthetic_export.py demo-export.csv
```

**2. Create a case and add the export as read-only evidence.**

```bash
valkyrie-ir case init ~/cases/DEMO-001
cp demo-export.csv ~/cases/DEMO-001/evidence/
chmod -R a-w ~/cases/DEMO-001/evidence
```

**3. Intake the export**, with the time window and filter it was exported with.

```bash
valkyrie-ir intake ~/cases/DEMO-001 ~/cases/DEMO-001/evidence/demo-export.csv \
  --source sendgrid-activity-csv \
  --requested-start 2026-09-15T13:58:00Z --requested-end 2026-09-15T14:30:00Z \
  --filter "all activity for API key demo-key (synthetic)"
```

**4. Write the report and check the case.**

```bash
valkyrie-ir sendgrid report ~/cases/DEMO-001
valkyrie-ir verify ~/cases/DEMO-001
```

`sendgrid report` prints the path of the report, `~/cases/DEMO-001/reports/sendgrid-triage-<time>.md`. Open it and
read section 1 first: it lists every coverage problem found. `verify` ends with `Verification passed`.

The [example walkthrough](examples/sendgrid/README.md) shows what each step prints, explains every section of the
report, and goes on to the restricted recipient list and enrichment. To delete the demo case afterward:
`chmod -R u+w ~/cases/DEMO-001 && rm -rf ~/cases/DEMO-001`.

For real exports, follow [Running on real exports](docs/getting-started.md#6-running-on-real-exports): record the
window and filter of each export, run `sendgrid inspect` on each file before intake, and run `verify` before sharing
anything.

## Commands

### Case and evidence

| Command | What it does |
|---|---|
| `valkyrie-ir case init CASE_DIR` | Create a case: `case.json`, `evidence/`, `analysis/`, `reports/` and `logs/` |
| `valkyrie-ir intake CASE_DIR FILE... --source ...` | Hash and parse evidence files into the case, with the window and filter each was exported with. `--source` is `sendgrid-activity-csv`, `sendgrid-activity-json`, `sendgrid-stats-json`, `sendgrid-email-logs`, `sendgrid-webhook` or `sendgrid-config`. `--source ip-intel` takes a CSV of networks with their ASN, organization and country, as the analyst states them; a case that holds it needs valkyrie-ir 0.3.0 or later to open it (a development build of 0.3.0, such as this one, opens it). `--source m365-ual` takes a Microsoft 365 Unified Audit Log export: `Search-UnifiedAuditLog` output saved as CSV with its `ResultIndex` and `ResultCount` columns, with `--shape ual.purview_csv` a Purview portal CSV export, a Management Activity API content blob, or the records of a Graph `auditLogQuery` (`--query-object FILE` names the saved query object, whose `isRecordCountLimitExceeded` decides the cap); `--source entra-signins` and `--source entra-audit` take Microsoft Graph `signIns` and `directoryAudits` list responses (v1.0 or beta; `--request` records the request line, `--prefer-header` whether the request carried `Prefer: include-unknown-enum-members`); `--source exo-message-trace` takes the Exchange admin center's message trace Enhanced summary report CSV (`--assume-tz ZONE` names the time zone of its times without an offset, default UTC, since the report is in the zone chosen in the EAC); `--source m365-snapshot` takes one saved Graph `subscribedSkus`, `users` (with `assignedLicenses`), `organization` or `domains` list response with its request line (`--request`), or one `Get-AdminAuditLogConfig` or `Get-Mailbox` output saved with `ConvertTo-Json` or `Export-Csv` with its command line (`--command`, recorded with addresses masked), needs `--collected-utc`, takes `--snapshot LABEL`, and records the completeness of its kind (`complete`, `incomplete` or `not_evaluable`). Each file is checked against the caps of its export path (`cap_state` `capped`, `not_capped` or `not_evaluable`); a file whose records name a tenant other than the case's is refused unless `--allow-other-tenant REASON` is given; Hawk and DFIR-O365RC output is recorded as `recognized` and not parsed (a file with a generic Hawk file name only next to `Hawk.log` or in a Hawk output folder). These parsers are built from Microsoft's schema pages and not yet compared with real exports, and a case that holds such evidence needs valkyrie-ir 0.3.0 or later to open it |
| `valkyrie-ir evidence annotate CASE_DIR ID ...` | Record or correct an export's requested window, filter, supplier, collection time or note, or acknowledge a zip member that is not needed (`--acknowledge-not-parsed`); `--user-filter` states that the filter of an `m365-ual` file selects users |
| `valkyrie-ir show CASE_DIR RECORD_ID` | Print one record cited in a report, as stored at intake (contains personal data) |
| `valkyrie-ir verify CASE_DIR` | Re-hash evidence and outputs, check the store against the evidence and check the audit chain (`--expect-head HASH` checks the chain against a head recorded elsewhere) |
| `valkyrie-ir case repair CASE_DIR` | Recover a case after an intake was killed or the machine lost power (`--dry-run` shows what it would change) |
| `valkyrie-ir references check` | Verify the vendored reference records and every vendor-documentation reference a detection or playbook declares: playbook P0 of the Microsoft 365 pack, with 26 references (see [vendor-documentation references](docs/reference/vendor-references.md)) |

### Source packs

| Command | What it does |
|---|---|
| `valkyrie-ir m365 declare CASE_DIR ...` | Record the analyst's statements about a Microsoft 365 case (`--tenant-id`, `--cloud`, `--entra-edition`, `--audit`, `--auditing-on-since`, `--incident-start`, `--remediated-utc`, `--note`) in `case.json`, each labeled "stated by analyst, not reproduced" with its time. A later statement of the same fact replaces the earlier one, which stays recorded. A statement that evidence in the case contradicts is kept, both are shown, and the exit code is 1; a statement that no evidence in the case states is reported as not compared (a declared tenant ID is compared with the tenant IDs of the UAL evidence). The declared tenant ID is the case's tenant for intake. A case with statements needs valkyrie-ir 0.3.0 or later to open it |
| `valkyrie-ir m365 coverage CASE_DIR [--json] [--by source\|user\|day]` | Print the coverage cells of the case's incident window (per source family, export path, record class, principal set and UTC day: the code, its cause, the qualifiers and the claim tags), the retention deadlines computed against the time it runs, what the evidence cannot show and the snapshots and declarations it read, and write `analysis/valkyrie/results/coverage-<time>.json`. It names no user: a filtered file's cells are those of its filter (`filter.e<evidence id>`), and each user of a license snapshot has its own cells, named by its pseudonym. Exit code 0 only when every cell is covered without qualifiers, 1 otherwise, 3 when the case has no incident window (nothing written) |
| `valkyrie-ir m365 report CASE_DIR [--shareable]` | Write the coverage-centered report of the case's Microsoft 365 evidence with the P0 checklist (`reports/m365-<time>.md` and `.json`); `--shareable` also writes a shareable report and its CSV tables, without the tenant ID or any pseudonym |
| `valkyrie-ir m365 timeline CASE_DIR [--from ISO] [--to ISO] [--family F]... [--identity X] [--limit N] [--format text\|jsonl] [--include-personal-data]` | Print the case's Microsoft 365 records in time order with their time fields, operations and identities, and the coverage of each family over the span (a day that is not covered reads "not evaluable", never "none"). `--format jsonl` writes a pseudonymized export Timesketch can import to `analysis/valkyrie/results/`; with `--include-personal-data` it goes in clear to a restricted folder. Exit code 0 only when every family asked is covered without qualifiers |
| `valkyrie-ir m365 pivot CASE_DIR (--identity X \| --session ID \| --token ID \| --ip IP \| --app ID \| --device ID \| --message-id ID) [--from ISO] [--to ISO] [--json]` | Print every Microsoft 365 record that holds the value, by family, with the basis of each link (`same_value`, `same_record`, `documented_field`, and `heuristic` matches apart, never merged), and the coverage of each family over the span; `--json` writes a pseudonymized result file |
| `valkyrie-ir m365 inspect FILE` | Show how intake would read a UAL export, a Graph sign-in or directory audit list or a message trace report: family, shape, collector, the columns or keys mapped, field states, records, span and the cap check. It shows no value of a record; for the records of an `auditLogQuery` it shows the query id and the query object's status and `recordCountLimit`, escaped (needs no case, writes nothing; it refuses the options intake refuses, with the same exit code; exit code 1 with a warning or for recognized Hawk or DFIR-O365RC output, 3 when the file cannot be read) |
| `valkyrie-ir sendgrid inspect FILE` | Show how the columns of a CSV export, or the keys of an export in JSON, map, without showing any values |
| `valkyrie-ir sendgrid report CASE_DIR` | Write the triage report (Markdown, JSON and CSV tables) |
| `valkyrie-ir sendgrid report CASE_DIR --shareable` | Also write a shareable report for readers outside the response team (see [Sharing the results](docs/getting-started.md#7-sharing-the-results)) |
| `valkyrie-ir sendgrid recipients CASE_DIR --include-personal-data` | Write the personal data and secrets that other outputs leave out to a restricted folder: recipient addresses and, from configuration snapshots, the account's users, sender identities and secrets (`--delete DIR` deletes such a folder and records the deletion) |
| `valkyrie-ir sendgrid enrich-export CASE_DIR` | Write enrichment questions: organization domains and campaign subjects |
| `valkyrie-ir sendgrid enrich-run CASE_DIR EXPORT_DIR --provider ...` | Answer the questions with a model API or a local model, then import |
| `valkyrie-ir sendgrid enrich-import CASE_DIR EXPORT_DIR --enriched-by "..."` | Check answers filled in elsewhere and import them |
| `/sendgrid-enrich EXPORT_DIR` (in Claude Code, started from the repository folder) | Answer the questions in Claude Code, without a separate API key |

`valkyrie-ir --help` and `valkyrie-ir COMMAND --help` list every option. Exit code 0 means done, 1 means done with
warnings to read (or verification failed), 2 a usage error, 3 an error that changed nothing, and 4 an unexpected
error.

## Privacy and safety

- **Model endpoints.** Enrichment with a hosted model API needs `--allow-external`; a local model on the same machine
  does not. Case data is never sent over plain `http` to another machine. With Vertex AI, the `gcloud` command run
  for an access token may contact Google itself.
- **Credentials come only from environment variables** (and, for Vertex AI, from `gcloud`). Request headers are
  never kept, and a reply that contains a key or credential of 12 characters or more is refused, so no such key or
  credential is written to the case.
- **Text from the evidence is untrusted.** Subjects, sender names and other values from the evidence are escaped in
  every output, and nothing from the evidence is followed as an instruction. The Markdown reports defang domains
  (`example[.]com`); the JSON reports and the CSV tables keep them as found.
- **Treat the case folder like the evidence.** `evidence.duckdb`, `extracted/` and `restricted/` hold the stored
  records and addresses, and with configuration snapshots the account's personal data and secrets; the audit log
  records each command line in full, case path included.
- **Each source pack has its own personal-data rules.** For SendGrid, the privacy gate, recipient masking, the
  shareable report and the opt-in recipient list are set out under [Privacy](docs/sendgrid-triage.md#privacy) and
  [Sharing results](docs/sendgrid-triage.md#sharing-results) in the SendGrid guide.

[Sharing the results](docs/getting-started.md#7-sharing-the-results) lists what is safe to share.

## FAQ

**Do I need an API key or a language model?** No. Everything except the optional enrichment step runs offline with
no model. For enrichment, use Claude Code (your Claude Code login, no separate API key), a local model through an
OpenAI-compatible server such as Ollama, a hosted API with your own key, or Claude through your organization's own
AWS or Google Cloud account (Amazon Bedrock or Vertex AI). With `--provider anthropic` the default model is
`claude-sonnet-5-5`; every other provider needs `--model`.
[Step 8 of the SendGrid guide](docs/sendgrid-triage.md#step-8-enrich-with-a-language-model-optional) lists the
environment variable each provider reads its credentials from.

**Which operating systems does it run on?** Linux and macOS, with Python 3.10 or later. The automated tests run on
Linux (Ubuntu, Python 3.10 to 3.12). Windows is not covered by the tests, and it has two limits: `valkyrie-ir`
cannot lock a case there, so never run two commands on the same case at the same time; and Windows does not apply
the owner-only permissions of the restricted folder, so keep the case in a folder only you can open.

**Does it use the network?** Installation downloads the dependencies from PyPI, unless they are copied in as
described in [Installing on a machine without internet access](docs/getting-started.md#installing-on-a-machine-without-internet-access).
After that, only `sendgrid enrich-run` connects, and only to the model endpoint you name. VALKYRIE never connects to
the service whose exports it reads and never uses its API keys.

**Can it change my evidence?** No. It only reads and hashes the evidence, and it refuses to write into an evidence
folder. Make the evidence read-only anyway (`chmod -R a-w`): intake warns about any activity export or zip file that
is still writable.

**How large a case can it handle?** A case can hold many evidence files. The records are kept in a DuckDB database
inside the case. By default DuckDB may use up to half of the machine's memory (4GB on Windows); set
`VALKYRIE_MEMORY_LIMIT` (for example `8GB`) to change that.

**How do I ask for a source that is not available?** Open an issue with the **Log source / format support**
template on [GitHub Issues](https://github.com/elchacal801/valkyrie/issues), with links to the source's
documentation. The [roadmap](docs/roadmap.md) lists the planned sources by track.

## Host-forensics agent

The host-forensics agent runs on a SIFT Workstation and is not installed by `pip install`. It consists of an MCP
server whose tools run disk, memory, timeline, registry, YARA and strings tools for Claude Code, the `/investigate`
Claude Code skill, evidence-protection hooks and an installer (`install.sh`). It receives security and correctness
fixes only. Its deprecated `analyze_cloud_logs` tool leaves it at v0.3.1, and its MCP tool wrappers are removed at
v1.0. See [Host-forensics agent](docs/host-forensics-agent.md).

Host forensics in `valkyrie-ir` is the planned host pack: disk-image registration and import of forensic tool output
and Mulder case files, with its first release in v0.3.x (see the
[host-forensics track](docs/roadmap.md#host-forensics-track)).

## Roadmap

The dates are targets. The [roadmap](docs/roadmap.md) lists every planned source by track, with its release or "By
demand".

| Release | Target | Main content |
|---|---|---|
| v0.2.0 | Available now in the development version 0.3.0.dev1 | The full SendGrid pack: Email Logs API, Event Webhook batches, account configuration snapshots and activity exports in JSON |
| v0.3.0 | About January 2027 | Entra ID and Microsoft 365 intake and coverage, with a Microsoft 365 timeline and pivots; coverage codes, field states, the time model and snapshot intake in the core |
| v0.3.1 | After v0.3.0 | Entra ID and Microsoft 365 detections and playbooks; a findings ledger that accepts approval only from a person; a Claude Code plugin and a published evaluation |
| v0.3.x | About March 2027 | The first host release, after v0.3.1: disk-image registration and Windows event-log import; the Azure Activity log |
| v0.4 | About May 2027 | Okta; AWS CloudTrail, GuardDuty and IAM snapshots; Bedrock rules; Log Analytics and Sentinel exports; a Sigma rule pack; generic field-map ingest; the credential registry |
| v0.5 | About July 2027 | Microsoft Graph activity logs; one timeline across host and cloud; plaso, MFTECmd and Volatility 3 imports; Mulder case import |
| v0.6 | About September 2027 | Mailgun, Twilio, Brevo, Mailchimp Transactional, Postmark and Amazon SES sending analyses; Defender XDR exports; vendor-request and manual-capture intake; IOC lists |
| v1.0 | Late 2027 | The first wave complete, with stable schemas, signed releases and packaging for the SIFT Workstation |
| v1.1 to v1.6 | Quarterly, about Q1 2028 to Q2 2029 | AI-agent investigations and open-directory threat intelligence (v1.1); KAPE, Linux, ESXi and edge appliances (v1.2); GitHub, Google Workspace, Google Cloud and Salesforce (v1.3); breach scoping, custody packages and interop (v1.4); more cloud, identity, SaaS and AI-provider sources (v1.5); macOS, mobile and network sensors (v1.6) |

## Documentation

- [Getting started](docs/getting-started.md): install on Linux, macOS or Windows, a first case, reading the report,
  sharing results and troubleshooting.
- [Roadmap](docs/roadmap.md): every planned source by track, with its release or "By demand", the host-forensics
  track, model providers, the design principles and what is out of scope.
- Source guides: the [SendGrid triage guide](docs/sendgrid-triage.md),
  [SendGrid evidence sources](docs/reference/sendgrid-evidence-sources.md) and the
  [SendGrid example](examples/sendgrid/README.md).
- [Microsoft 365 example](examples/m365/README.md): a synthetic, schema-derived tenant generator whose bundles
  `valkyrie-ir` reads, each with the entry keys intake records for every file.
- [SaaS evidence sources](docs/reference/saas-evidence-sources.md): per SaaS platform, whether its logs name the
  credential and client IP, audit-log plans, retention, export caps and what to request from the vendor.
- [Host-forensics agent](docs/host-forensics-agent.md): the MCP server, the `/investigate` skill, the hooks and
  `install.sh`.
- The [documentation index](docs/README.md) lists every document.

## Contributing, security and license

- [CONTRIBUTING.md](CONTRIBUTING.md): set up a development environment, run the tests and propose changes.
- [SECURITY.md](SECURITY.md): the threat model and how to report a vulnerability privately.
- [CHANGELOG.md](CHANGELOG.md): changes by version.
- License: [Apache License 2.0](LICENSE). Copyright and third-party notices are in [NOTICE](NOTICE): parts of
  `skills/ir-analysis/SKILL.md` and `skills/ir-analysis/protocols/orchestrator.md` are derived from
  [Blevene/structured-analysis-skill](https://github.com/Blevene/structured-analysis-skill) (Apache License 2.0),
  and each of those files says so in a header comment.

Maintained by Diego Parra / [CrimsonVector Security](https://crimsonvector.com/).
