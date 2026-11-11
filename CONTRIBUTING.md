# Contributing to VALKYRIE

VALKYRIE is an offline, evidence-preserving toolkit for incident response and threat-intelligence analysis on
evidence already collected. Contributions are welcome: bug reports, fixes, test data, detection logic and new
evidence sources for any track in the [roadmap](docs/roadmap.md). For a large change, open an issue first to agree
the approach before writing it.

## Development setup

You need Python 3.10 or later and git.

```bash
git clone https://github.com/elchacal801/valkyrie.git
cd valkyrie
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest tests/ -q
```

The `dev` extra installs pytest, pytest-asyncio and the MCP SDK, which the host-forensics tests need. The editable
install (`-e`) makes the `valkyrie-ir` command run your working copy. `make test` runs the suite verbosely.

The tests need no internet access, no forensic tools and no model. `tests/conftest.py` puts `src/` and `mcp-server/`
on the import path, so the suite also runs with only `pip install -r requirements.txt`, as the CI does.

## Code layout

`valkyrie-ir` lives in `src/valkyrie_ir/`:

| Path | What it holds |
|---|---|
| `cli.py` | Every command, its options and exit codes (`build_parser`), and the audit entry each command writes |
| `case.py` | The case layout, the manifest (`case.json`) and the evidence write guard `Case.guard_output` |
| `audit.py` | The hash-chained audit log `logs/valkyrie-audit.jsonl` |
| `store.py` | The per-case DuckDB store and its tables |
| `hashing.py` | File and record hashing |
| `intake.py` | The intake driver, independent of the source type: hashing before reading, `.gz` and `.zip` handling with size limits, the files read with an evidence file (`read_sidecar`), retries of zip members not parsed, manifest entries, and the removal of working copies (`remove_work_files`, `remove_extraction_leftovers`). What depends on the source type comes from a reader object |
| `registry.py` | The source-type registry: every source type (`SourceType`) and pack (`Pack`: its ID, table prefix, interface module and catalog module), read by the reader check, the store and `catalog.SOURCE_PACKS` |
| `catalog.py` | The `Reference`, `Detection`, `PlaybookStep` and `Playbook` types and the registry of what source packs declare (empty) |
| `references.py` | The reference grammar, the loader of the vendored reference records, the check behind `valkyrie-ir references check`, and the vendor-documentation block for reports |
| `sendgrid/schema.py` | SendGrid column names, the fields they map to, and the export cap |
| `sendgrid/sources.py` | The SendGrid pack's interface to the registry: its source types (`--source` values), the options each reads, the pack modules and the functions a pack defines |
| `sendgrid/ingest.py` | The parsing of SendGrid shapes (activity CSV exports and Stats API JSON), and the SendGrid reader for `intake.py`, whose names it re-exports |
| `sendgrid/activity_json.py` | Activity exports in JSON or JSON Lines (`sendgrid-activity-json`) |
| `sendgrid/emaillogs/` | The Email Logs pack (`sendgrid-email-logs`): reader, query, intake, store, checks, analysis, windows and report |
| `sendgrid/config/` | The account configuration pack (`sendgrid-config`): endpoint catalog, intake, store, state, leads, analysis, shown values and report |
| `sendgrid/webhook/` | The Event Webhook pack (`sendgrid-webhook`): reader, signature check, intake, store, analysis and report |
| `sendgrid/analyze.py` | Coverage, timeline, sources, content and outcome analyses, and the cross-source checks |
| `sendgrid/privacy.py`, `sendgrid/shareable.py` | Recipient masking and the privacy gate; the shareable report |
| `sendgrid/targeting.py`, `sendgrid/targeting_report.py` | Who was targeted: domains, organizations, countries, mail hosting, campaigns, languages, trends |
| `sendgrid/report.py` | The Markdown, JSON and CSV outputs |
| `sendgrid/recipients.py` | The restricted folder, the only place recipient addresses are written (the packs add their restricted files through it) |
| `sendgrid/enrich.py`, `sendgrid/llm.py`, `sendgrid/cloud_auth.py` | Enrichment export and import, the model calls of `enrich-run`, and its Amazon Bedrock and Google Vertex AI endpoints, credentials and request signing |
| `sendgrid/legacy_names.py` | Former names (British spellings) that builds before the change to American spelling wrote in enrichment files and the case store, read as the current names |
| `knowledge/` | Dated reference tables (mailbox providers, country-code domains, domain suffixes, mail hosts, sectors, intents) and the offline language guesser |
| `knowledge/reference/` | Vendored reference records (`<pack_id>/<edition_id>.json`): unchanged copies of ir-reference-packs history records, with their hashes and origin in `SOURCES.json` |

The tests for `valkyrie-ir` are `tests/test_valkyrie_ir_*.py` and `tests/test_examples.py`; `tests/test_spelling.py`
checks the spelling of every tracked text file, and `tests/test_invisible_characters.py` that none holds a literal
invisible or bidirectional control character. The host-forensics
components (`mcp-server/`, `.claude/hooks/`, `skills/ir-analysis/`, `install.sh`) are described in
[docs/host-forensics-agent.md](docs/host-forensics-agent.md); they accept security and correctness fixes only.

## Adding a data source

Planned sources are listed in the [roadmap](docs/roadmap.md). Open an issue with the **Log source / format support**
template before you start, with links to the source's documentation and, if you can, a sanitized sample.

A new source follows the same pattern as SendGrid:

1. **Its own package**, `src/valkyrie_ir/<service>/`, split like `sendgrid/`: a schema module (column names, export
   caps), intake, analysis and report.
2. **Source types and commands.** Register each source type as `sendgrid/sources.py` does (`SOURCE_TYPES`, and
   `PACKS` for a module with store tables and report parts of its own): `intake --source` lists what is registered.
   Add any new commands to `build_parser` in `cli.py`. A
   command that changes a case takes the case lock, writes through `Case.guard_output`, and records its inputs and
   outputs with an audit entry.
3. **Provenance for every record.** Hash each file before reading it, record it in the manifest, and store each
   record with its evidence ID, its position in the file, a record ID and a hash of the record as stored, as the
   `sg_event` table in `store.py` does. Give `valkyrie-ir verify` the checks of the new tables (`verify_store`).
4. **Coverage before conclusions.** The report starts with what the evidence covers: caps, missing parts of the
   requested window, gaps and field population. A value that needs a missing column is "n/a" or "not in this
   export", never zero.
5. **Privacy.** Keep personal data of third parties out of shareable outputs, and treat every value from the
   evidence as untrusted text.
6. **Fixtures and tests.** Add fixtures that are real captures (sanitized) or follow the source's documented schema,
   with a README saying which, as `tests/fixtures/sendgrid/README.md` does. Test the parser, the coverage checks and
   the report.
7. **Documentation.** A user guide in `docs/`, an evidence-sources reference in `docs/reference/`, an entry in
   `docs/README.md` and the roadmap, and a line in `CHANGELOG.md`.

## Development rules

[CLAUDE.md](CLAUDE.md) holds the full rules. In brief:

- **No silent failures.** A missing binary, a non-zero exit, unparseable input or a truncated view is an error or an
  explicit flag, never an empty result.
- **Filter before truncating.** Search and filter the full data, then cap what is returned.
- **Evidence is read-only.** Every output path, including final file paths, goes through the write guard
  (`Case.guard_output` in `valkyrie-ir`, `denylist.check_write_path` in the MCP server).
- **Real or schema-accurate fixtures**, labeled as such. Never present hand-written output as a capture.
- **Docs describe what the code does.** No unverifiable statistics or marketing language.
- **American English spelling** everywhere, identifiers included. `tests/test_spelling.py` checks it; its
  documented exceptions are in `tests/spelling_allowlist.txt`.
- **A vendor-documentation reference backs what a log field or an activity means.** Each `Reference` has a
  `supports` note that names the claim in VALKYRIE's own words. Never cite a vendor's response procedure
  (containment, remediation, recovery) as something VALKYRIE does. `valkyrie-ir references check` must exit with 0
  (see [docs/reference/vendor-references.md](docs/reference/vendor-references.md)).
- **A regression test with every fix**, next to the tests for the code it fixes.
- **Skills grant no broad approvals.** Never add `Bash`, `Write` or other unscoped tools to a skill's
  `allowed-tools` (see [SECURITY.md](SECURITY.md)).

## Pull requests

- Keep each pull request focused, and fill in the checklist in the template.
- Run `python -m pytest tests/` and make sure it passes.
- Add a line to `CHANGELOG.md` under *Unreleased*.
- Never include real case data, credentials or tenant identifiers in code, tests, issues or pull requests.

AI-assisted contributions are welcome. You are responsible for every line you submit: run it, test it, and check
factual claims such as log field names, retention periods or ATT&CK IDs against primary documentation. Mention
significant AI assistance in the pull request description.

## Reporting issues

Use the **Bug report** template on [GitHub Issues](https://github.com/elchacal801/valkyrie/issues). Include:

- the output of `valkyrie-ir --version`, your operating system and Python version;
- the command you ran, its exit code and the full error message;
- for exit code 4, the traceback printed with `VALKYRIE_DEBUG=1` set;
- a reproduction on synthetic data where possible, for example a file from
  `examples/sendgrid/make_synthetic_export.py` edited to show the problem.

Never attach real exports, case folders or reports. Report security vulnerabilities privately as described in
[SECURITY.md](SECURITY.md), not in a public issue.

## License and conduct

Contributions are licensed under the [Apache License 2.0](LICENSE), as section 5 of the license sets out. Code
copied from another project keeps its license notice, and its credit goes in [NOTICE](NOTICE); its license must allow
use under Apache-2.0.
Contributors follow the [Code of Conduct](CODE_OF_CONDUCT.md).
