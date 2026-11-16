# Microsoft 365 example: a synthetic tenant

`make_synthetic_tenant.py` writes synthetic Microsoft 365 evidence bundles that `valkyrie-ir` reads, each with a
`GROUND_TRUTH.json` that states what intake records for every file. The data is synthetic and schema-derived: the
records follow Microsoft's schema pages (the script's docstring names them), and none of it is a capture of a real
tenant. User names are `user-NN` under `contoso-synth.example`, IP addresses are from the documentation ranges, and
every ID is a random GUID drawn from the seed. The script uses only the Python standard library, and the same seed
writes the same files (checked on Python 3.10, 3.12 and 3.13).

## Bundles

| Bundle | What it holds |
|---|---|
| `smb-late` (the default) | Entra Free, Business Standard, auditing turned on partway through the history: a tenant-wide `Search-UnifiedAuditLog` CSV export (`ual.sual_csv`) a Purview portal CSV export filtered to two users (`ual.purview_csv`) and an EAC message trace Enhanced summary report of the last 10 days before collection (`trace.eac_enhanced_csv`). It also renders the coverage-input snapshots taken after remediation (`subscribedSkus`, users with `assignedLicenses`, `organization`, `domains`, and `Get-AdminAuditLogConfig` and `Get-OrganizationConfig` output stated as Exchange Online PowerShell output, and `Get-Mailbox` output). Its portal sign-in CSV is listed in `GROUND_TRUTH.json` under `not_rendered`: no parser reads an Entra portal download |
| `p1-mid` | Entra ID P1: Graph beta sign-ins with the Prefer header, Graph v1.0 sign-ins without it, a v1.0 directory audit list, the records of a Graph `auditLogQuery` with its query object, and a Management Activity API content blob |
| `e5-mixed` | Two users with Microsoft 365 E5 (one-year retention, Defender for Office 365 Plan 2) and four with Business Premium (Plan 1): a tenant-wide `Search-UnifiedAuditLog` CSV export that holds the security record types 28, 29, 40, 41, 64 and 65, and the coverage-input snapshots (`--source m365-snapshot`): `subscribedSkus`, users with `assignedLicenses`, `organization` and `domains` Graph list bodies, and `Get-AdminAuditLogConfig`, `Get-OrganizationConfig` and `Get-Mailbox` output. Its `GROUND_TRUTH.json` adds what the license rules must answer: the Defender for Office 365 plans shown, the absence answer of each security record type, each user's retention class, the auditing status at collection and the federated domains |
| `defects/NAME` (`--defects`) | One bundle per defect injector: the caps of each parsed export path, a missing field, a v1.0 list read for `sessionId`, a list without the Prefer header, unparseable `AuditData`, M/D/YYYY dates, rejected rows, a file split in two, two exports joined in one file, the same file twice, overlapping slices, identity variants, a second tenant, two message trace reports joined in one file, on the `e5-mixed` world record type 28 absent without a license snapshot, a license snapshot without Defender for Office 365, a license list with `@odata.nextLink`, user objects without `assignedLicenses`, `Get-AdminAuditLogConfig` with `False` (with no session, stated as Exchange Online PowerShell output, and stated as Security & Compliance PowerShell output), `Get-OrganizationConfig` with `AuditDisabled` `True` and `Get-Mailbox` output narrowed to one mailbox and, with `--large`, a report of 100,000 rows. `defects/DEFERRED.json` lists the defects of the design that no injector builds yet, with the reason |

The defects of 50,000, 100,000 and 1,000,000 records are written only with `--large`; `--defect NAME` writes one defect.
They are written as they are made, so memory stays small, but the files are large: about 650 MB for the Purview
export of 1,000,000 rows and 1 GB for the 1,000,000 `auditLogQuery` records (1,000 pages of 1,000 records, one
response body per line, as a list that size is paged).

## Writing and reading a bundle

```
python3 examples/m365/make_synthetic_tenant.py /tmp/m365-bundles --profile all --defects
valkyrie-ir case init /tmp/m365-case
cp -r /tmp/m365-bundles/smb-late /tmp/m365-case/evidence/
chmod -R a-w /tmp/m365-case/evidence/smb-late
valkyrie-ir intake /tmp/m365-case /tmp/m365-case/evidence/smb-late/ual/sual-tenant-wide.csv --source m365-ual \
    --collected-utc 2026-10-06T09:00:00Z --requested-start 2026-08-17T00:00:00Z \
    --requested-end 2026-10-06T09:00:00Z --high-completeness unknown
```

The output folder must not exist; the script never overwrites it. `GROUND_TRUTH.json` gives, for each file, the
`intake` options to use (after the case folder and the file) and the entry keys intake records: `records_parsed`,
`records_rejected`, `cap_state` and a phrase of its basis, qualifiers, field states, tenant IDs and the observed
span. Its `world` section holds the tenant, users, licenses, domains, the date auditing was turned on, the incident,
its remediation and the collection time. Its `coverage` section (smb-late, p1-mid and e5-mixed) holds the incident
window and the coverage cells `m365 coverage` must give, as runs of days per scope with code, cause and qualifiers; a
per-user (owner) principal set names its user by user principal name there, and `m365 coverage` names it by its
pseudonym under the case's key. `provenance.json` holds one line per file. The test
`tests/test_valkyrie_ir_m365_generator.py` intakes every bundle, compares the entries with `GROUND_TRUTH.json` and
runs `m365 coverage` over each profile that has a `coverage` section.
