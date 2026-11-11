# SendGrid test fixtures

`activity_schema_derived.csv` is **schema-derived, not a capture**. Its header follows the column list in SendGrid's
support article on the Email Activity CSV export (processed, message_id, event, api_key_id, recv_message_id,
credential_id, subject, from, email, asm_group_id, template_id, originating_ip, reason, outbound_ip, outbound_ip_type,
mx, attempt, url), which was read through search excerpts (see `docs/reference/sendgrid-evidence-sources.md`). The
values are invented: documentation IP ranges (RFC 5737), `.example` domains, and a UNIX-seconds `processed` value as
the article describes. Replace or supplement it with a sanitized real capture when one is available, and label that
file as a capture.

The unit tests in `tests/test_valkyrie_ir_sendgrid.py` also generate small synthetic files inline; those are
labeled synthetic where they are built.

## `released/`: a case written by the released 0.2.0.dev1 code

`released/case-0.2.0.dev1-master-2d07276.tar.gz` is a whole case folder (`case/`) **written by `valkyrie-ir`
0.2.0.dev1 as it stands on `master` at commit `2d07276`**, kept to test that later versions still open, verify and
report it (`tests/test_valkyrie_ir_released_case.py`). It is a capture of that version's output, not of SendGrid data:
the two evidence files in it, `released/activity.csv` and `released/stats.json` (copies are kept next to the archive),
are synthetic. The CSV header uses column names of SendGrid's support article on the Email Activity CSV export, the
statistics file follows the documented `GET /v3/stats` response shape, and every value is invented (RFC 5737
addresses, `.example` domains).

The case was made in a checkout of that commit with these commands, run in an empty folder that held the two files:

```
valkyrie-ir case init case
cp activity.csv stats.json case/evidence/ && chmod 444 case/evidence/*
valkyrie-ir intake case case/evidence/activity.csv --source sendgrid-activity-csv --filter all \
    --requested-start 2026-10-06T00:00:00Z --requested-end 2026-10-06T01:00:00Z --note "synthetic rows"
valkyrie-ir intake case case/evidence/stats.json --source sendgrid-stats-json --aggregated-by day
valkyrie-ir sendgrid report case --shareable
valkyrie-ir sendgrid recipients case --include-personal-data
```

The archive holds everything those commands wrote: `case.json`, the evidence, the store, the audit log and manifest
copies, both reports with their tables (that version names one table `organisations.csv`), the campaign key secret
and the restricted folder.

`released/outputs-0.2.0.dev1-master-a8835c0.tar.gz` holds the files **written by `valkyrie-ir` 0.2.0.dev1 as it
stands on `master` at commit `a8835c0`** when these two commands run on a copy of that case folder, taken out of the
archive as it is, in a checkout of that commit:

```
valkyrie-ir sendgrid report case --shareable
valkyrie-ir sendgrid recipients case --include-personal-data
```

It is a capture of that version's output: every file the two commands wrote (both reports, their tables and the
restricted folder), under `outputs/` at its path in the case. `tests/test_valkyrie_ir_released_case.py` runs the same
commands on the archive and compares the files with these (K6 of the v0.3.0 design), apart from the generation stamps,
the audit head and the version string.

`released/outputs-six-types-0.2.0.dev1-master-a8835c0.tar.gz` holds the files **written by `valkyrie-ir`
0.2.0.dev1 as it stands on `master` at commit `a8835c0`** on the case that `tests/test_valkyrie_ir_v020_combined.py`
builds from all six SendGrid source types (an activity CSV export, an activity export in JSON Lines, Stats API JSON,
Email Logs searches and message details, Event Webhook batches and an account configuration snapshot). The inputs are
schema-derived, not captures: that test module's docstring names the schema each file follows, and every value is
invented. The archive is a capture of that version's output, made with Python 3.13.18 and DuckDB 1.5.6 in a
checkout of that commit, for each intake order of that module (`A` and `B`):

1. `valkyrie-ir case init case`, then `analysis/valkyrie/shareable-key.secret` written with 64 times `5` and a line
   break (mode 600), so that the shareable campaign keys are the same in every build;
2. the evidence written with that module's `_write_evidence`, and taken in with its `_intake` in the order's
   sequence, with two functions replaced by constants for the intakes only: `valkyrie_ir.sendgrid.ingest.utc_now`
   (at that commit, the time each intake records as `intake_utc`) returns `2026-11-11T12:00:00.000000Z`, and
   `valkyrie_ir.sendgrid.ingest.plausible_range` is called with that time when it is called without one (the end of
   the plausible range of timestamps, two days after the intake). The audit log and the report stamps keep the real
   time;
3. `valkyrie-ir sendgrid report case --shareable` (it writes both reports) and
   `valkyrie-ir sendgrid recipients case --include-personal-data`.

The archive holds every file those two commands wrote (both reports, their tables and the restricted folder), under
`outputs/<order>/` at its path in the case. It holds no absolute path. Two builds in different folders, one after
the other, wrote the same files apart from the generation stamps and the audit head. In
`tests/test_valkyrie_ir_released_case.py` the K6 test over all six source types builds the case the same way with the
code under test (replacing `valkyrie_ir.intake.utc_now`, which intake reads its time from in that code), runs the same two commands and
compares the files with these, apart from the generation stamps, the audit head and the version string.

## `early/`: the manifest of a case that the first `valkyrie-ir` build wrote

`early/case-0.2.0.dev1-1372a85.json` is the `case.json` **written by `valkyrie-ir` at commit `1372a85`**, the first
build of the tool (it reports version 0.2.0.dev1, as every later build does), kept to test that later versions still
open such a case (`tests/test_valkyrie_ir_released_case.py`). It is a capture of that version's output with one
change: that build records absolute paths, and the folder the case was made in is replaced by `/cases/case`. The
evidence it describes is the pair in `released/`, taken in with these commands in a checkout of that commit:

```
valkyrie-ir case init case
cp activity.csv stats.json case/evidence/ && chmod 444 case/evidence/*
valkyrie-ir intake case case/evidence/activity.csv --source sendgrid-activity-csv --filter all \
    --requested-start 2026-10-06T00:00:00Z --requested-end 2026-10-06T01:00:00Z --note "synthetic rows"
valkyrie-ir intake case case/evidence/stats.json --source sendgrid-stats-json
```
