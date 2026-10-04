# Contributing to VALKYRIE

Thanks for your interest. VALKYRIE is pre-release and is being re-scoped into an **offline, evidence-preserving
cloud & identity-plane incident response toolkit** for the SIFT ecosystem. Please read the scope document,
[`docs/scope/cloud-identity-ir-scope.md`](docs/scope/cloud-identity-ir-scope.md), for the direction and roadmap
before starting anything large. [`docs/audit/2026-10-project-audit.md`](docs/audit/2026-10-project-audit.md) has the
background; its defect list is a snapshot from before Phase 0, and [`CHANGELOG.md`](CHANGELOG.md) lists what has
been fixed since.

## What helps most right now

1. **Test data with known ground truth.** Cloud and identity incident datasets where the answers are established
   independently: Entra ID sign-in/audit, M365 Unified Audit Log, Azure Activity, AWS CloudTrail, Okta, Google
   Workspace. Scenario write-ups with exported logs from your own test tenants are especially valuable.
2. **Sanitized real-world log samples** that show format variations: Microsoft-Extractor-Suite output, Purview
   exports, Graph API exports, Log Analytics exports.
3. **Detection logic**, preferably as Sigma rules, with a test log that triggers it and one that does not.
4. **Bug reports** with a minimal reproduction.

Please open an issue before starting a large change, so we can agree it fits the direction.

**Host-forensics features** (new disk or memory tools) are out of scope. Those are better contributed to
[Mulder](https://github.com/calebevans/mulder) or [TRUDI](https://github.com/nebulae/trudi). Bug and security fixes
to the legacy host tools are welcome.

## Development setup

```bash
git clone https://github.com/elchacal801/valkyrie.git && cd valkyrie
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests/ -v
```

## Standards

These rules exist because VALKYRIE's output may end up in an incident report.

- **No silent failures.** A missing binary, non-zero exit, unparseable output or truncated view must surface as an
  error or an explicit flag. Never return an empty "success" when nothing was actually examined.
- **Filter before truncating.** Search and filter the full data, then cap what is returned.
- **Evidence is read-only.** Every output path, including final file paths and not just directories, goes through
  `denylist.check_write_path`. Never write under an evidence directory.
- **Real or schema-accurate fixtures.** Test fixtures come from real tool output, or follow the tool's documented
  output schema, and say which. Never hand-write "sample output" and present it as a capture.
- **Claims match code.** Docs and prompts describe what the code does today. No unverifiable statistics,
  benchmark claims without reproducible runs, or marketing language in prompts.
- **Tests with every fix.** Each bug fix adds a regression test that fails without the fix, next to the tests for
  the code it fixes (for example `tests/test_registry.py`) or in `tests/test_regressions.py`.

## AI-assisted contributions

AI-assisted contributions are welcome; this project is largely built with them. You are responsible for every line
you submit: run it, test it, and verify any factual claim, such as log field names, retention periods or ATT&CK IDs,
against primary documentation. Mention significant AI assistance in the PR description.

## Pull requests

- Keep PRs focused, and update `CHANGELOG.md` under *Unreleased*.
- Make sure `python -m pytest tests/` passes.
- Do not include real case data, credentials, or tenant identifiers in code, tests, issues or PRs.

By contributing, you agree that your contributions are licensed under the project's [MIT License](LICENSE).

## Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
