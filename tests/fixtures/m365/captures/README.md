# Public captures: pseudonymized excerpts

Small excerpts of public datasets of real Microsoft 365 and Entra ID logs, each changed only as its
`provenance.json` says: excerpted, and pseudonymized so that no user principal name, address, person's name, tenant
ID or other identifier of the source stays in it. Each `provenance.json` names the source URL, the commit, the
license, the source file and its SHA-256, what was taken, what was changed and the date it was taken. The repository
`NOTICE` file carries the attribution each license asks for.

| Folder | Source | License | What it holds | What valkyrie-ir does with it |
|---|---|---|---|---|
| `invictus/` | Invictus IR, Office 365 Unified Audit Log Dataset (BEC), commit `405ce04` | CC BY 4.0 | 26 records of the Splunk export of `Search-UnifiedAuditLog` output, with every column | Read as `ual.sual_csv`: 26 records, one whose `AuditData` is empty (counted, not dropped), 25 rows in `m365_ual_unique`, capped by `ResultCount` |
| `splunk/` | Splunk attack_data, commit `4389fa7` | Apache-2.0 | Two files of Management Activity API records one JSON object per line (the Splunk add-on's layout) and one file of Entra ID sign-ins in the Azure Monitor diagnostic layout | Refused with the reason: no parser in this version reads either layout. Each record still reads as the common schema or the `signIn` resource where the tests read it on its own |

The excerpts are captures, not synthetic data: a shape becomes `captured` in `knowledge/m365/shapes.json` only when
a sample of it has been compared with its parser, and an excerpt changed by pseudonymization is not used for that
by itself. The tests that read these files are in `tests/test_valkyrie_ir_m365_captures.py`.
