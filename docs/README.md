# VALKYRIE documentation

Start with the [project README](../README.md) for an overview and a five-minute quick start.

## For analysts

| Document | What it covers |
|---|---|
| [Getting started](getting-started.md) | Installing `valkyrie-ir` on Linux, macOS or Windows, a first case, reading the report, and fixing common errors. |
| [SendGrid example](../examples/sendgrid/README.md) | Every step on a synthetic SendGrid export, with what each command prints, including the recipient list and enrichment. |
| [SendGrid triage guide](sendgrid-triage.md) | The full workflow for real SendGrid exports: every option, zip files, statistics, enrichment, verification and privacy. |
| [SendGrid evidence sources](reference/sendgrid-evidence-sources.md) | What SendGrid keeps, export caps and retention, and what to request from SendGrid support. |
| [SaaS evidence sources](reference/saas-evidence-sources.md) | For each SaaS platform (sending, CRM, collaboration, developer and data, AI providers, payments and edge): whether logs name the credential and client IP, audit-log plans, retention, export caps and traps, and what to ask vendors for. |
| [Roadmap](roadmap.md) | Planned sources and milestones, the host-forensics track, and the design principles every source follows. |
| [Host-forensics agent](host-forensics-agent.md) | The MCP server, the `/investigate` skill, the hooks and `install.sh` for the SIFT Workstation (security and correctness fixes only), and how they protect evidence. |

## For contributors

| Document | What it covers |
|---|---|
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, the code layout, adding a data source, the development rules, and reporting issues. |
| [SECURITY.md](../SECURITY.md) | The threat model, how `valkyrie-ir` handles data, the host-forensics protection layers, and private vulnerability reports. |
| [CHANGELOG.md](../CHANGELOG.md) | Changes by version. |
| [CLAUDE.md](../CLAUDE.md) | Instructions for Claude Code sessions working on this repository. |
