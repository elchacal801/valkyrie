# VALKYRIE documentation

VALKYRIE is an offline, evidence-preserving toolkit for incident response and threat-intelligence analysis on
evidence already collected. The [project README](../README.md) gives an overview, the sources it covers with their
status, and a five-minute demo.

## For analysts

| Document | What it covers |
|---|---|
| [Getting started](getting-started.md) | Installing `valkyrie-ir` on Linux, macOS or Windows, a first case, reading the report, sharing the results, and fixing common errors. |
| [Roadmap](roadmap.md) | Every planned source by track, with its release or "By demand", the host-forensics track, model providers, the design principles every source follows, and what is out of scope. |
| [Host-forensics agent](host-forensics-agent.md) | The MCP server, the `/investigate` skill, the hooks and `install.sh` for the SIFT Workstation (security and correctness fixes only), and how they protect evidence. |

## Source guides

| Document | What it covers |
|---|---|
| [SendGrid triage guide](sendgrid-triage.md) | The full workflow for SendGrid evidence: activity exports in CSV or JSON, zip files, statistics, Email Logs responses, account configuration snapshots, Event Webhook batches, every option, the report section by section, enrichment, verification and privacy. |
| [SendGrid example](../examples/sendgrid/README.md) | Every step on a synthetic SendGrid export, with what each command prints, including the recipient list and enrichment. |
| [SendGrid evidence sources](reference/sendgrid-evidence-sources.md) | What SendGrid keeps and what each source records, export caps and retention, and what to request from SendGrid support. |
| [SaaS evidence sources](reference/saas-evidence-sources.md) | For each SaaS platform (sending, CRM, collaboration, developer and data, AI providers, payments and edge): whether logs name the credential and client IP, audit-log plans, retention, export caps and traps, and what to ask vendors for. |

## For contributors

| Document | What it covers |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, the code layout, adding a data source, the development rules, and reporting issues. |
| [Vendor-documentation references](reference/vendor-references.md) | The reference grammar, the vendored reference records, `valkyrie-ir references check` and its exit codes, and how to vendor a new edition and move a reference forward. |
| [SECURITY.md](../SECURITY.md) | The threat model, how `valkyrie-ir` handles data, the host-forensics protection layers, and private vulnerability reports. |
| [CHANGELOG.md](../CHANGELOG.md) | Changes by version. |
| [CLAUDE.md](../CLAUDE.md) | Instructions for Claude Code sessions working on the repository. |
