# Changelog

All notable changes to VALKYRIE are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version numbers follow
[Semantic Versioning](https://semver.org/) from 1.0.0.

## [Unreleased]

Development version: `valkyrie-ir` 0.3.0.dev1.

### Added

- **`valkyrie-ir`**, an offline command-line tool for evidence already collected, with a SendGrid source pack
  (`src/valkyrie_ir/`; Python 3.10 or later; depends on DuckDB). Commands:
  - `case init`: creates a case (`case.json`, `evidence/`, `analysis/valkyrie/`, `reports/`, and the hash-chained
    audit log `logs/valkyrie-audit.jsonl`).
  - `case repair` (with `--dry-run`): recovers a case after an interrupted intake. It restores the last recorded
    `case.json` from `logs/manifests/`, removes store rows and zip extractions that no manifest entry refers to, and
    refuses any other difference.
  - `sendgrid inspect`: shows how an export's columns, or a JSON export's keys, map, without showing any values.
  - `intake`: hashes and parses the evidence files of one source type (`--source`): Email Activity CSV exports,
    activity exports in JSON and Stats API JSON (plain, `.gz` or `.zip`), and Email Logs API JSON, Event Webhook
    batches and account configuration snapshots (plain or `.gz`). It records the requested window of an activity
    export, the export filter, the supplier and the collection time.
  - `evidence annotate`: records or corrects that metadata afterward; on a zip, for every member.
  - `sendgrid report`: writes the triage report as Markdown, JSON and CSV tables.
  - `show`: prints one record by its record ID, as stored at intake, with control and format characters as JSON
    `\u` escapes, and says which form it is in: a CSV row as a JSON object of its cells, or a record's canonical
    JSON.
  - `verify`: re-hashes the evidence, the files read with it and the outputs; checks each stored activity record's
    record ID and hash and derives every one of its columns again from the record as stored at intake; checks that
    record numbers run from 1 to N; reads every activity export and Stats API file again and compares the hash of
    each record, the rejected records and each statistics value with the store; reads the Email Logs, Event Webhook
    and configuration files again; checks that every file a recorded intake read is still in the manifest; checks
    the enrichment answers and the audit chain, optionally against a head recorded elsewhere (`--expect-head`). A
    file that has become a directory or cannot be read, and a line of the audit log that is not an entry, is
    reported as a problem, and `verify` goes on.
  - `sendgrid recipients --include-personal-data` (and `--delete`), `sendgrid enrich-export`,
    `sendgrid enrich-import` and `sendgrid enrich-run` (below).
- `intake --source ip-intel`: IP intelligence the analyst states, a UTF-8 CSV (plain or `.gz`) with the header
  `network,asn,as_org,country` or `network,asn,as_org,country,label`, each row labeled "stated by analyst, not
  reproduced". A file is taken in whole, into the table `ipintel_net`, or refused with the line and column that do
  not fit (a network with host bits set or listed twice, an ASN out of range, a country that is not two letters, a
  control character), never with the cell's text. A case that holds such evidence needs valkyrie-ir 0.3.0 or later
  to open it (`min_reader` 0.3.0); builds of 0.2.0.dev1 that read `min_reader` refuse to open it.
- `m365 declare CASE_DIR`: records the analyst's statements about a Microsoft 365 case in `case.json`
  `declarations`: `--tenant-id` (a GUID), `--cloud`, `--entra-edition`, `--audit`, `--auditing-on-since`,
  `--incident-start`, `--remediated-utc` and `--note`, each declaration labeled "stated by analyst, not reproduced"
  with its time. A later statement of a fact replaces the earlier one in force; both stay recorded. A statement
  that evidence in the case contradicts is kept, both are shown, and the exit code is 1; a statement no evidence
  states is reported as not compared, never as consistent. Exit code 2 when neither a statement nor `--note` is
  given, or when `--cloud`, `--entra-edition` or `--audit` has a value that is not one of its choices; 3 for a
  tenant ID, a time or a note that does not fit (nothing is changed in either case). A note may not hold a
  character of Unicode category Cc, Cf, Zl or Zp or a blank-looking filler character; the refusal names it by its
  code point. The audit log records the command line with the addresses in `--note`
  masked. A case with declarations needs valkyrie-ir 0.3.0 or later to open it (`min_reader` 0.3.0).
- `intake --source m365-ual`: Microsoft 365 Unified Audit Log CSV exports, plain or `.gz`, in two shapes:
  `ual.sual_csv` (`Search-UnifiedAuditLog` output, recognized by `AuditData` with `ResultIndex` and `ResultCount`
  columns; other columns, such as those of a re-export through Splunk, are kept and not mapped) and
  `ual.purview_csv` (the Purview portal export, read only with `--shape ual.purview_csv`, since an `AuditData` CSV
  without those two columns can be either). Both are `schema-derived` in `knowledge/m365/shapes.json`: built from
  Microsoft's schema pages, not yet compared with a real export. A JSON file, a CSV without `AuditData`, and a file
  that is not valid in its encoding are refused with the reason (exit 3, nothing changed).
  - Every row is stored as written (`m365_ual`, with its line and its part when the header repeats); its
    `AuditData` is read as JSON, and a cell that is empty, not JSON or a PowerShell type name is stored and counted
    (`records_audit_data_not_read`) with its field state, never dropped; so is one whose JSON
    holds a key twice, `NaN` or an unpaired surrogate escape. A row with more or fewer cells than the
    header goes to `m365_reject` with its line. The view `m365_ual_unique` gives one row per
    `(OrganizationId, Id)`, the earliest copy, with the number of copies; a record without an `Id` is never merged.
  - The record's time is `AuditData.CreationTime`, `ts_role` `recorded` and `ts_basis` `utc_by_schema` (the schema
    page states the field is UTC; the CSV's `CreationDate` is kept as written and not read). Field states per field
    and evidence entry go to `m365_field_stats`, and identity observations (`UserId`, `UserKey` as a PUID for
    SharePoint, OneDrive and Exchange records when it is 16 hexadecimal digits, each `Actor` and `Target` entry,
    the acting application) to `m365_identity_obs`.
  - The cap check (`cap`, `cap_state`, `cap_basis`), over every row of the file, a rejected one too: a part of
    50,000 or 1,000,000 rows of a Purview export, a
    session of 5,000, 10,000 or 50,000 results, a `ResultCount` above the rows read and
    `AuditSearchRequestMetadata.moreRecordsAvailable` true give `capped`; several exports in one file, a file given
    with `--part-of LABEL`, a `Search-UnifiedAuditLog` file without `ResultCount` and rows whose order hides the
    sessions, and an `AuditSearchRequestMetadata` cell that cannot be read give `not_evaluable`, unless a part is
    capped. `--high-completeness yes|no|unknown` records the
    completeness mode of a `Search-UnifiedAuditLog` search. A capped entry, or one whose cap is not evaluable, is a
    warning (exit code 1).
  - `verify` derives every stored column, field state and observation again from the stored row and reads the file
    again when its SHA-256 is unchanged; `show` finds UAL records. A case that holds such evidence needs
    valkyrie-ir 0.3.0 or later to open it (`min_reader` 0.3.0). `--shape`, `--part-of` and
    `--high-completeness` are refused for every other source type. `evidence annotate` records or corrects the
    requested window of such an entry.
- `intake --source m365-ual` also reads `ual.mgmt_api_json`: a content blob of the Office 365 Management Activity
  API, the JSON array of audit records its "Retrieve content" operation returns, recognized by elements that all
  hold the common-schema keys (`CreationTime`, `Id`, `Operation`, `OrganizationId`, `RecordType`) and none an
  `AuditData` key, or stated with `--shape ual.mgmt_api_json`. Each element is read as the `AuditData` object of a
  CSV row and stored as parsed; an element that is not a JSON object goes to `m365_reject` with its line. A blob's
  cap check is always `not_evaluable` (`cap_not_evaluable`): the content listing that `NextPageUri` pages is not in
  it. `Search-UnifiedAuditLog` output saved as JSON, audit records one JSON object per line (as a SIEM re-export
  writes them), any other JSON object that is not a Graph list of `auditLogRecord` objects, and
  Microsoft-Extractor-Suite output are refused with the reason.
- `intake --source m365-ual` also reads `ual.auditlogquery_json`, the records of a Microsoft Graph `auditLogQuery`:
  list response bodies (one, or one per line) of `auditLogRecord` objects, recognized by an `@odata.context` that
  names the records of a query, by records that hold `auditData`, or by `--shape ual.auditlogquery_json`
  (`schema-derived`). Each record's `auditData` is read as the `AuditData` of a CSV row and stored in `m365_ual`
  with the record as parsed; its `organizationId` is checked as a tenant ID too. `--query-object FILE` names the
  saved `auditLogQuery` object, read as a file of the evidence (`sidecars`): `isRecordCountLimitExceeded` true,
  at least 1,000,000 records, or records at its `recordCountLimit` give `capped`, as does a last body with
  `@odata.nextLink`; `not_capped` needs a query object of status `succeeded` with `isRecordCountLimitExceeded`
  false, matched to the records by its id, and records that are the first and final page of their list; anything
  else, a missing query object among it, is `not_evaluable`. A query object of another query is refused. The query
  object's filters are recorded in `filter_scope`, user principal name and IP address filters as counts only.
  `--request` takes the records' request line (`GET .../security/auditLog/queries/ID/records`); both options are
  refused for every other shape. `m365 inspect` takes `--query-object` too.
- `intake --source entra-signins` and `--source entra-audit`: Entra ID sign-ins and directory audit records from
  Microsoft Graph `signIns` and `directoryAudits` list responses, plain or `.gz`: one response body (an object with
  a `value` array) or one body per line. Four shapes, all `schema-derived` (built from the Graph resource pages and
  cross-checked with the `$metadata` of microsoftgraph/msgraph-metadata at commit 06a4f0c, not yet compared with a
  real export): `signin.graph_v1`, `signin.graph_beta`, `diraudit.graph_v1` and `diraudit.graph_beta`. The API
  version comes from `--shape`, from the request line given with `--request 'GET URL'`, from `@odata.context`, or
  from a beta-only property in a record; sources that disagree, or none, refuse the file (exit 3, nothing changed),
  as do a bare JSON array, an error response and a line that does not parse. The Entra admin center downloads and
  Microsoft-Extractor-Suite output have no parser and are refused with that reason.
  - Records go to `m365_signin` or `m365_dir_audit` with the body and position they come from; an element of a
    `value` array that is not a JSON object goes to `m365_reject` and is counted. `createdDateTime` and
    `activityDateTime` have `ts_role` `occurred`. A property the record's API version cannot carry is
    `not_in_schema` (for example `sessionId` in a v1.0 sign-in); keys neither the resource page nor `$metadata`
    lists are counted and kept.
  - `--prefer-header yes|no|unknown` records whether the request carried `Prefer: include-unknown-enum-members`.
    Without `yes`, the evolvable enum fields of `knowledge/m365/evolvable_enums.json` (now also `riskDetail` in
    v1.0 and beta and `tokenIssuerType` in beta) get the field state `enum_mask_possible`, and their values are
    not read as the members they name; a member only the header returns is read and counted. With `yes`, the
    sentinel `unknownFutureValue` (`UnknownFutureValue` in `tokenIssuerType`) is `vendor_placeholder`.
  - The sign-in kind comes from the beta `signInEventTypes` (`interactive`, `non_interactive`,
    `service_principal`, `managed_identity`), else `not_established`; a beta list without a filter on
    `signInEventTypes` is noted as holding interactive sign-ins only. Identity observations: the user's object
    ID, UPN and display name, the client application and the resource of a sign-in; the initiating user or
    application and each target resource of a directory audit record.
  - The paging check: a file whose last body holds `@odata.nextLink` is `capped`; one body that is the first page
    of its list (its request line has no `$skiptoken`), kept with its `@odata.context` and without a next link,
    is `not_capped`; every other file is `not_evaluable` with `cap_not_evaluable`. An entry with a `--request`
    line carries the qualifier `stated_by_analyst`, since its filter and paging check rest on it.
  - `verify` derives every stored column, field state and observation again and reads the file again; `show`
    finds the records. A case that holds such evidence needs valkyrie-ir 0.3.0 or later to open it.
- One tenant per case: intake records the case's tenant on every Microsoft 365 entry (`tenant_id`,
  `tenant_basis`), taken from `m365 declare --tenant-id`, else from the first Microsoft 365 evidence whose records
  name one. A UAL file whose records name another tenant (`OrganizationId`) is refused (exit 3, nothing changed for
  that file) unless `--allow-other-tenant REASON` is given; the records are then kept and the entry labels them
  cross-tenant (`cross_tenant`: the reason, the other tenant IDs and the number of records), with addresses in the
  reason masked in `case.json` and the audit log. A file of several tenants is refused while the case has no
  tenant. `--allow-other-tenant` given where no record names another tenant is recorded as unused and noted. The Graph sign-in and directory audit records name no organization tenant; the home and resource tenant
  IDs of beta sign-ins are recorded apart (`home_tenant_ids`, `resource_tenant_ids`). `m365 declare` compares a
  declared tenant with the tenant IDs the UAL entries record, leaving out the cross-tenant ones, and says which
  evidence agrees with it.
- Hawk and DFIR-O365RC output is recognized and never parsed: a file in a Hawk output folder, a file named as only
  Hawk names its files (`Hawk.log`, `_Investigate.txt`, the `_Investigate_` prefixes, `Hawk_Help`), a file with
  another Hawk file prefix next to a file named `Hawk.log`, or a DFIR-O365RC output file (the names the tools'
  repositories give, at Hawk commit a44536f and DFIR-O365RC commit 36eb281) is hashed and recorded with role
  `recognized`, its collector, its license and the reason, and no record is read from it (exit code 1). A file named
  with a generic Hawk prefix (such as `MailItemsAccessed` or `Message_Trace`) alone in its folder is read by the
  parsers, and the entry notes the name (`recognition_note`). Taking the same file in again is skipped.
- `m365 inspect FILE [--source S] [--shape S] [--encoding E] [--prefer-header P] [--request 'GET URL']
  [--query-object FILE] [--assume-tz ZONE]`: shows how intake would read a UAL CSV, a content blob, the records of
  an `auditLogQuery`, a Graph sign-in or directory audit list or a message trace report, with no case and nothing
  written: the
  family, shape, collector, the columns or keys mapped, field states over every record, records, rejects, span,
  the cap check and how many tenant IDs the records name. It shows no value of a record; for the records of an
  `auditLogQuery` it shows the query id and the query object's status and `recordCountLimit`, escaped. It
  recognizes Hawk and DFIR-O365RC output on the file's absolute path and refuses the options intake refuses for
  the family (`--shape`, `--prefer-header`, `--request`, `--assume-tz`) with the same exit code. Exit code 0, 1
  with a warning or for a recognized Hawk or DFIR-O365RC file, 3 when the file cannot be read.
- `intake --source exo-message-trace`: the Exchange admin center's message trace Enhanced summary report
  (`trace.eac_enhanced_csv`, `schema-derived`: built from the column list of the modern EAC message trace page, not
  yet compared with a real report), plain or `.gz`, recognized by its `origin_timestamp` and `Recipient_status`
  columns (letter case aside) or by `--shape`. Rows go to `m365_trace` with the line and report (part) they come
  from; a row with more or fewer cells than the header goes to `m365_reject`; a documented column the file lacks is
  `not_in_export`. `origin_timestamp` has `ts_role` `occurred`; a value without an offset is in the time zone
  chosen in the EAC, which the file does not record, so it is placed in UTC from `--assume-tz` (default UTC) with
  `ts_basis` `assumed`, the qualifier `time_zone_assumed` and a warning. `Recipient_status` is split only when it
  holds one `<address>##<status>`; the others are counted (`recipients_not_split`). Sender and recipient addresses
  are identity observations of key type `smtp_address` (roles `sender` and `recipient`), stored in the case and
  never printed or written to `case.json`. The cap check: a report of exactly 100,000 rows or a file of at least
  800,000,000 bytes is `capped`; more rows than one report returns, several reports in one file, `--part-of`, or a file
  read as the report only because `--shape` says so (its header lacks `origin_timestamp` or `Recipient_status`)
  give `not_evaluable`; `--shape` over a header that names none of the report's columns is refused. `Get-MessageTraceV2` and `Get-MessageTraceDetailV2` output and the Summary and Extended
  reports (`trace.v2_csv`, `trace.detail_v2_csv`, `trace.eac_summary_csv`, `trace.eac_extended_csv`) have no
  parser and are refused with the reason (no checked page gives their columns); the rounds of `Get-MessageTraceV2`
  (queries of at most 10 days, at most 1,000 results by default and 5,000 at most, no paging) are checked by
  `m365/trace/caps.py` `decide_rounds`, which no parser uses yet (a full last round is `capped`; a last round whose `-ResultSize` is not
  recorded, a round over 10 days, or rounds that do not reach across the window are `not_evaluable`). `m365 inspect` reads the report; `verify` and
  `show` read `m365_trace`; a case that holds such evidence needs valkyrie-ir 0.3.0 or later. The generator renders
  the report for `smb-late`, with the defects `trace-joined-reports` and, with `--large`, `trace-enhanced-cap`.
- `intake --source m365-ual` reads the UAL security record types 28 (ThreatIntelligence), 29, 40, 41, 47, 51, 61,
  64 (AirInvestigation) and 65 (Quarantine) by the AuditData keys of their tables on the Management Activity API
  schema page, with field states named `rt<type>_<field>` and `smtp_address` observations of a type 28 record's
  `P1Sender`, `P2Sender` and `Recipients` and a type 65 record's `ReleaseTo`; keys are read as the page spells them
  (`Latest Delivery location`), and other keys are counted (`security_keys_not_in_schema`). An entry that holds such
  records records `security_record_types`. The `UserId` of a record type 40, which the schema page says is always
  `SecurityComplianceAlerts`, is no identity observation. UAL shapes read as `shape_version` 3; `verify` adds a note when an entry
  of an earlier version differs in its field states or observations.
- `intake --source m365-snapshot`: coverage-input snapshots, one per file, `schema-derived`: Microsoft Graph
  `subscribedSkus`, `users` (with `assignedLicenses`), `organization` and `domains` list responses with their request
  line (`snapshot.graph_json`), and `Get-AdminAuditLogConfig` and `Get-Mailbox` output saved with `ConvertTo-Json`
  (`snapshot.powershell_json`) or `Export-Csv` (`snapshot.powershell_csv`) with the new option `--command`, recorded
  with addresses masked. It needs `--collected-utc`, takes `--snapshot LABEL`, and records the kind, its
  completeness (`complete`, `incomplete` with `@odata.nextLink`, `not_evaluable`), field states and identity
  observations. A Graph list is `complete` only on one final first page whose request line has no query parameter
  but `$select`; `Get-Mailbox` output only for exactly `Get-Mailbox -ResultSize Unlimited` saved with
  `ConvertTo-Json`, `Export-Csv` or `Select-Object` of property names. The organization's `id` is checked as the case's tenant. Rows go to `m365_snap_response`,
  `m365_snap_object` and `m365_snap_reject`; `verify`, `show` and `m365 inspect` (with `--command`) read them; a case
  that holds such evidence needs valkyrie-ir 0.3.0 or later.
- The license rules (`m365/licenses.py`) and two dated knowledge files, `licenses.json` (the service plans of Defender
  for Office 365 Plan 1 and Plan 2 and of Advanced Auditing, and the products the retention page names) and
  `security_record_types.json` (each type's schema section and license rule): the absence of record type 28 is not
  evaluable unless a license snapshot shows Defender for Office 365; 41 and 47 need Defender for Office 365 and 64
  needs Plan 2 (a complete snapshot without it gives `not_recording` with `license_excludes`, unless records of the
  type are in the case); the per-user UAL retention class (`e5_class_user`, `audit_standard`, or not established);
  the auditing status at collection (`UnifiedAuditLogIngestionEnabled` False is not read as off) and the federated
  domains, which `m365 coverage` reads.
- The generator's `e5-mixed` profile (Microsoft 365 E5 and Business Premium users, the security record types and the
  snapshots) and six defects on its world; the files of the earlier profiles and defects are unchanged.
- `intake --source m365-snapshot` reads `Get-OrganizationConfig` output (`AuditDisabled`) as a fifth cmdlet kind,
  `exo.organization_config`: `False` reads as mailbox auditing on by default turned on at collection, `True` as
  turned off, neither as since when; `Get-Mailbox` `AuditEnabled` still never shows a mailbox set with
  `Set-Mailbox -AuditEnabled $true`. The new option `--powershell-session exchange-online|security-compliance`
  (with `--command` only) records the session a cmdlet ran in, as stated by the analyst: `UnifiedAuditLogIngestionEnabled`
  `False` reads as auditing off at collection only in a stated Exchange Online PowerShell session. `m365 inspect`
  takes the option too.
- `m365 coverage CASE [--json] [--by source|user|day]`: the coverage cells of the case's incident window for every
  Microsoft 365 family (UAL, sign-ins, directory audit, message trace), per export path, record class, principal set
  and UTC day, with codes, causes, qualifiers and claim tags; the retention deadlines, computed against the time the
  command runs; what the evidence cannot show; and the snapshots and declarations read. It writes
  `analysis/valkyrie/results/coverage-<time>.json` and records it in the audit log; exit code 0 only when every cell
  is covered without qualifiers and nothing else limits it, 1 otherwise, 3 without an incident window. The rules
  (`m365/coverage_rules.py`): files hold their requested window, their `auditLogQuery` filter window or their
  observed span (a capped file its records only, a recognized file nothing); a file with a recorded filter has its own
  principal set (`filter.e<evidence id>`), never the tenant's; every scope has a retention statement from
  `retention.json` against the earliest collection time, bounded by the shortest and longest candidate where the
  license or edition is not established, so no day reads `not_collected` without one; before the earliest UAL record,
  auditing is `recording_not_established`, before a declared `--auditing-on-since` `not_recording`
  (`not_enabled_before_incident`), and after the latest record `recording_not_established` when auditing was off at
  collection; the security record types' license findings; the mailbox events of users without an E5-class license
  are `not_observable` (`search_path_excludes`) on the Purview, `Search-UnifiedAuditLog` and Management Activity
  API paths; on a declared Free edition the Graph sign-in and audit paths are `not_collected` with
  `path_needs_premium_license`. The generator's profiles state the expected cells in their `GROUND_TRUTH.json`
  (`coverage`), and a test compares every cell.
- `m365 report CASE`: writes the coverage-centered report of the case's Microsoft 365 evidence as
  `reports/m365-<time>.md` and `.json`: the detection banner; the tenant ID with its basis, the statements of `m365
  declare` in force (not `--note`) and every conflict with the evidence; the evidence by shape and status; the
  coverage cells as runs of days per scope; the deadlines; field availability; caps and truncation; what the
  evidence cannot show; the P0 checklist with each step's state (`answered`, `answered with limits`, `open`; P0-9 `not
  declared`) and the reason; the method; the vendor-documentation block of every P0 reference; the audit head and
  the `verify --expect-head` line. Evidence entries are named by their id, never their path, and the report holds no
  filter or note text, request line, snapshot label or record value; a report that would hold an address is refused
  before anything is written. Exit code 0 only when every cell is covered without qualifiers, every declared P0 step
  is answered and no declaration conflicts with the evidence; 1 otherwise; 3 without an incident window or
  when the report would hold an address (nothing written).
- Playbook P0 (intake and coverage) in `m365/catalog.py`: the steps P0-1 to P0-8, P0-10 and P0-11, each citing
  sections of the vendored `ms-learn-ir` and `ms-purview-exchange` editions of 2026-11-10, with a note on P0-5 naming
  the pages no vendored edition holds; P0-9 is not declared. The m365 pack names `m365/catalog.py` as its catalog
  module, which declares `PLAYBOOKS = (P0,)`, so `catalog.SOURCE_PACKS` names it and `references check` walks P0's 26
  references (0 errors over this build's vendored editions).
- Pseudonyms and the identity gate (`valkyrie_ir/pseudonyms.py`, `valkyrie_ir/m365/identity_gate.py`): `m365
  coverage` and `m365 report` make a per-case key, 32 random bytes in `analysis/valkyrie/keys/pseudonym.key` (mode
  0600, never replaced, never written to an output or the audit log; the audit entry records its `key_id`), and
  `verify` reports a key replaced or removed since pseudonyms were written with it. A pseudonym is `user-`,
  `device-`, `ip-` or `msg-` and 12 hex characters of an HMAC-SHA256 of the normalized value under that key (a
  message ID is only trimmed: its letter case and angle brackets are part of it). Before either
  command records an output, the identity gate checks it for the case's user principal names, addresses, display
  names, mailbox names and device names and for any address, in any script (so an address with a non-ASCII domain
  is found): a display or device name becomes its pseudonym, and an address refuses the output (exit 3, nothing
  written).
- `intake --user-filter` (`m365-ual`, with a recorded filter): states that the file's filter selects users. It is
  recorded as `filter_kind` `user`, stated by the analyst, and `m365 coverage` gives the file's principal set the
  record class `mailbox.shared_and_delegate`, `not_observable` with the qualifier `stated_by_analyst` (a user filter
  returns no shared-mailbox or delegate activity), cause `user_filter_excludes` (a new cause of `not_observable`).
  The generator's `smb-late` states its Purview CSV so. `evidence annotate --user-filter` records the same statement
  after intake, under the same rules (parsed `m365-ual` evidence with a recorded filter, given now or before).
- `m365 coverage`: per-user principal sets. Each user of a `graph.user_licenses` snapshot has an `owner` principal set
  named by the user's pseudonym, on every tenant-wide UAL path, with the user's own UAL retention class (Audit
  (Standard) or one year; both bounds when not established); `--by user` groups by them, and the inputs list each
  set with its retention class, domain type and domain. The rules never make the pseudonym key, and two users whose
  pseudonyms would be one refuse the cells. `m365 report` lists the sets; `--shareable` counts them by domain type
  and retention class, with user-days by code, holds no pseudonym, and says that its cell counts include the per-user
  cells. When users x tenant-wide UAL paths x days of the window would exceed 250,000 cells, no per-user set is built:
  the facts give the counts and the reason, and the status cannot be `covered`.
- Batched storage for records lists too large for one intake: the Microsoft 365 readers stage rows in files of at
  most 100,000 rows and insert one file per statement, and a Graph `auditLogQuery` records list of one response body
  per line is decoded and read one body at a time. A list of 1,000,000 records, which ran out of DuckDB memory before,
  is stored (a failure in any batch still leaves no row of the file).
- `m365 timeline CASE [--from ISO] [--to ISO] [--family F]... [--identity X] [--limit N] [--format text|jsonl]
  [--include-personal-data]`: the case's UAL, sign-in, directory audit and message trace records in time order, each
  with its time-model fields, operation, roles and the cluster and join basis of each identity (heuristic links
  listed, never merged), and the coverage of each family over the span from the tenant cells of the incident window
  (a day that is not covered, or outside the window, reads "not evaluable", never "none"). The text writes nothing.
  `--format jsonl` writes `analysis/valkyrie/results/timeline-<time>.jsonl` with the Timesketch fields `message`,
  `datetime` and `timestamp_desc`, pseudonymized (user and device values, user object IDs and IP addresses; session,
  token and application IDs kept; the UAL and message trace `InternetMessageId` as a `msg-` pseudonym, so the two
  families join on it), without `raw`, `AuditData` or `ObjectId`, values over 32,766 bytes cut with a flag, and a manifest `timeline-<time>.json`; `--include-personal-data` writes it in clear to
  `analysis/valkyrie/restricted/timeline-<time>/` instead. Exit code 0 only when every family asked is covered without
  qualifiers over the span.
- `m365 pivot CASE (--identity X | --session ID | --token ID | --ip IP | --app ID | --device ID | --message-id ID)
  [--from ISO] [--to ISO] [--json]`: every record that holds the value, by family, with the link basis of each match
  (`same_value` and `same_record` of the identity clusters, `documented_field` for a column the schema documents,
  session and token IDs marked as inferences, and `heuristic` matches in a group of their own), and the coverage of each
  family over the span. `--json` writes `analysis/valkyrie/results/pivot-<time>.json`, pseudonymized as the timeline
  export. The value may be given as its pseudonym (for an identity, IP address, device ID or message ID); the audit
  log records each of those as its pseudonym, and the result file writes the value asked for as its pseudonym or, for
  session, token and application IDs, as given.
- `m365 restricted CASE (--include-personal-data | --delete DIR)`: `--include-personal-data` writes
  `analysis/valkyrie/restricted/m365-<time>/` (mode 0700, files 0600): `pseudonyms.csv` (every pseudonym the
  Microsoft 365 outputs write, with its class, the value in clear and where it was read), `devices.csv`,
  `ip_addresses.csv` (with IP class, ASN and country), `snapshot_objects.jsonl` and a README; the audit entry records
  each file. `--delete` removes such a folder or a `timeline-<time>` folder of `m365 timeline
  --include-personal-data`, only with the files an audit entry recorded and nothing else in it, and records the
  deletion with each file's SHA-256, so `verify` no longer expects the files. Exit code 0; 1 when a deleted file had
  changed since it was recorded; 3 for an error, with nothing written or deleted.
- The identity gate names, in a refusal, where in the output the hit is and the field of the case the value was read
  from, never the value; it reads the case's name set with SQL `DISTINCT`.
- `m365 report --shareable`: also writes `reports/m365-shareable-<time>.md` and `.json` and the CSV tables
  `-coverage.csv` (runs of days per scope), `-p0.csv` (the P0 states) and `-evidence.csv` (the entries). They hold no
  tenant ID, no declared tenant ID, no value of a declaration conflict and no pseudonym; the identity gate refuses
  any file that would hold an identity value, an address, a pseudonym or a tenant ID of the case, and then nothing is
  written. The full report keeps the tenant ID.
- `m365 coverage`: the message trace cells of a report whose times hold no zone, read without `--assume-tz`, carry
  the qualifier `time_zone_assumed` (now a coverage qualifier) instead of listing it beside the cells; a recognized
  (Hawk or DFIR-O365RC) file with a requested window gives the qualifier `collector_unknown` to the moments of that
  window that no read file holds, in every tenant scope of its family.
- The generator's `smb-late` profile renders its coverage-input snapshots, taken after remediation, and `e5-mixed`
  a `Get-OrganizationConfig` snapshot; three defects (`audit-config-false-exchange-online`,
  `audit-config-false-security-compliance`, `organization-config-audit-disabled`) are added, and `p1-mid`'s
  `not_rendered` names what it renders no longer. Every earlier evidence file keeps its bytes; the ground truths and
  provenance lines of the three profiles change.
- `examples/m365/make_synthetic_tenant.py`: a synthetic, schema-derived Microsoft 365 tenant generator (standard
  library only, deterministic from its seed): a world model, the `smb-late` and `p1-mid` profiles, renderers of every
  parsed UAL and Entra shape, defect injectors (the caps of each parsed path, a missing field, a v1.0 list read for
  `sessionId`, a list without the Prefer header, unparseable `AuditData`, M/D/YYYY dates, rejects, a split file,
  joined exports, the same file twice, overlapping slices, identity variants, a second tenant), and per bundle a
  `GROUND_TRUTH.json` of the entry keys intake records and a `provenance.json`. See `examples/m365/README.md`.
- `collectors.json` records the scope the v1.0 sign-in list page states (interactive and successful federated
  sign-ins; fact `list_scope`) and the `auditLogQuery` object's `recordCountLimit`.
- The incident window of the coverage model (`coverage.case_window`) ends at the declared remediation time, else
  at the latest `--collected-utc` of the case's Microsoft 365 evidence, and starts at the declared incident start,
  else at the earliest requested start of that evidence. Microsoft 365 evidence is the entries of the source types
  `m365-ual`, `entra-signins`, `entra-audit`, `exo-message-trace` and `m365-snapshot`
  (`registry.m365_source_names()`: the source types the m365 pack registers and the names not registered yet); a
  SendGrid or `ip-intel` entry never moves the window. It names the basis
  of each end (`incident_start_declared` or `earliest_requested_start`, `remediated_utc_declared` or
  `latest_collected_utc`) and refuses any other basis; a case that states no time for an end has no window (never
  the time the command runs).
- Dated Microsoft 365 knowledge files in `valkyrie_ir/knowledge/m365/`, read with one loader and schema
  (`valkyrie_ir/knowledge/dated.py`): the caps, windows and rates of each export path (`collectors.json`),
  retention by license (`retention.json`), the Graph evolvable enums (`evolvable_enums.json`), placeholder values
  (`placeholders.json`), export-shape signatures (`shapes.json`, each with its status, `no_parser` until a
  parser reads the shape, `schema-derived` for the two UAL CSV shapes) and Microsoft first-party application IDs
  (`first_party_apps.json`). Every entry names the page it rests on, with the date the page was read. A file
  that does not fit the schema is refused whole. The time model's `boundaries.json` uses the same loader.
- **Intake** keeps the provenance of every record and refuses input it cannot account for:
  - every file is hashed before it is read, and `--expected-sha256` checks it against a collection-time hash;
  - every record keeps its evidence ID, position, record ID and a hash of the record as stored at intake; records
    that do not parse are stored with their physical line numbers, not dropped;
  - every physical line is accounted for. Records swallowed by an unclosed quote stop the intake unless
    `--accept-unaccounted-lines` is given. A data row in place of a header is refused;
  - a file that is not valid UTF-8 is refused unless `--encoding` is given (`cp1252` for files re-saved by Excel).
    Little-endian UTF-16 is read with `--encoding utf-16`, also without a byte order mark when the first
    character shows the order (a CSV zip member without one is recorded as not parsed, with the advice to convert a
    copy); big-endian UTF-16 and a file that is not UTF-16 are refused;
  - `--ts-format` is tried before the built-in timestamp formats, and `--assume-tz` sets the zone of timestamps
    without an offset. Timestamps before 2009-01-01, or two days or more after the intake, are kept as written but
    not used as times;
  - zip members are parsed one by one. A member that is not the requested source, or cannot be parsed with the
    options given, is recorded as not parsed with the reason; intaking the zip again with other options parses only
    those members. Encrypted zips and unsupported compression methods (such as Deflate64) are refused;
  - a multi-file intake writes `case.json`, and one audit log entry for the files read so far, when it ends, when
    a file fails or the command is stopped, and after the first file that ends 10 seconds or more after the last
    write. The files read before a failure stay in the case, and running the same command again skips them;
  - repeated Stats API values for one day, scope and metric are not added together: the highest is used and all are
    listed. Weekly and monthly Stats files are detected from their dates.
- **Activity exports in JSON** (`--source sendgrid-activity-json`), such as a support bulk export: a JSON array, JSON
  Lines, records one after the other, or an object that holds the array of records (its only key, or the key named
  with `--records-key`), plain, `.gz` or in a zip, decoded as UTF-8 or with `--encoding`. Keys are mapped like CSV
  columns (`--map KEY=field`), and the records are stored and analyzed like CSV records.
  - Each record is stored as canonical JSON with every number as written. A record that cannot be stored is
    rejected, counted and listed: a value that is not an object, a line that is not valid JSON, a key given twice,
    an unpaired surrogate escape, nesting deeper than 200 levels, a record without a value for the timestamp key.
    Rejected records are numbered by line, or by their number in the array.
  - When several keys name one field in different records (`email` and `to_email`), each record reads the first
    of them it holds; `case.json` lists them under `column_alternates` and counts records that hold two with
    different values under `alias_conflicts`, with an intake warning.
  - `case.json` lists the mapped keys and the first 1,000 others, and counts the rest in `keys_not_listed`.
  - Field population counts the records that lack a mapped key (`absent`, when there are any), and the report's
    first and last 'processed' event say `n/a (this record holds no originating_ip value)` (JSON:
    `not_in_record`) when the export has the key and the cited record does not.
  - `sendgrid inspect` lists the keys of the first 1,000 records, takes `--records-key` and `--encoding`, and
    exits with code 3, after printing the keys read, when reading stops at an error.
- **Email Logs API JSON** (`--source sendgrid-email-logs`): `POST /v3/logs` search responses and
  `GET /v3/logs/{sg_message_id}` message details, as one value, JSON Lines, values one after the other or a JSON
  array, plain or `.gz`, with the search request bodies (`NAME.request.json` or `--request-body`), request lines
  (`NAME.request.txt` or `--request`) and response headers (`NAME.headers.txt` or `--headers`) kept next to them.
  - Each response is recognized by its shape and stored with the offset, length and SHA-256 of its bytes; a file of
    any other shape, or of error bodies only, is refused. An error body, a status of 300 or more in the headers, a
    search or detail that also holds an error (`errors` of any type, `error` or `message`), or
    a search response that gives `messages` twice is a failed response, and the records it holds are rejected.
    Records that cannot be stored are rejected with their JSON pointer. Error messages are kept with every e-mail
    address replaced with `<email>` (written-out forms such as `name at domain.tld` too) and then cut at 200
    characters; at most 2,000 characters of them are read. Request lines are kept with `<email>` in place of a path
    segment or query parameter that holds an address, and a refusal names a key that holds an address by its
    position only. Of the response headers, the values of `Date` and
    `X-RateLimit-*` are kept, and of every other header only the name.
  - A file whose content is already in the case under another path is read again as a repeated observation, with
    record IDs of its own; nothing is counted twice.
  - Intake warns about a response that does not match the request recorded for it: a search that returned a
    message created outside the window of its request body or with a status outside its status set, a search or
    detail whose request line is the other kind's, a detail whose request line names another message ID, and a
    detail with a search body in the request-body file. Such a search is not complete, nor are the other searches
    of a file whose request bodies do not line up with its responses; the report says so in sections 1 and 3. A
    search request body with a key other than `query`, `limit` and `subusers` is not understood.
  - `show` prints a stored message or event record. `verify` reads each file and the files read with it again and
    checks every stored response row, the rejected records, the order and SHA-256 of the records, and every stored
    field against the stored record.
  - The report shows what the searches cover per subuser view (complete, possibly truncated at the 1,000-message
    limit whatever the request's limit, failed, empty windows, gaps between windows), the messages per day next to
    SendGrid's statistics and the activity exports (exact, a lower bound or n/a), and, in the time that the
    searches and the activity exports both cover completely, the messages and sends found in only one of them. A
    search covers its window only up to the time it was made (its `Date` header, else the collection or intake
    time) and from 30 days before that time, the documented retention; a search with messages rejected at intake
    is not complete. Search messages without a usable creation time are a headline of section 1.
  - The `received` events are analyzed as send requests, counted once per `recv_msgid`: by client IP, API key, the
    sending client's user agent and protocol, with leads (a client IP new for a key inside the sending window, user
    agents seen only inside it), each counted in full and listed in `email_logs_leads.csv`. A key counts as used
    before the window only by a request that a `processed` event places there; a key whose earlier requests are all
    placed by their received time is listed as not evaluable. A request takes the API
    key ID and the client IP of its message detail when its `received` event holds none.
  - The other detail events join the activity records as copies of the same events, so an activity record without
    `api_key_id` or `originating_ip` takes them from its Email Logs copy, and an event in both is counted once.
  - `sendgrid recipients --include-personal-data` writes `email_logs_search_recipients.csv`, also for a case
    without an activity export; the shareable report holds counts and client IPs, user agents and protocols as
    indicators. Recipient addresses of search messages join the recipient name set of the privacy gate.
- **Event Webhook batches** (`--source sendgrid-webhook`): the POST bodies an endpoint saved as received (one or
  more JSON arrays, with one request header block per body in `NAME.headers.txt` or `--headers`), a log of POSTs
  with each body (`body` or `body_b64`) and its headers, or events saved without their bodies; plain or `.gz`.
  - The signature (ECDSA over P-256 with SHA-256 of the timestamp header and the body bytes) is checked offline
    with the standard library, against the key in `--public-key-file` and the keys that configuration snapshots
    intaken before the file hold for the batch's webhook (`--webhook-id` or a logged POST's `webhook_id`; every key
    when the webhook is not recorded). Each batch is `valid`, `invalid`, `does not verify` (the body is not in the
    form SendGrid signs, so it was probably re-encoded), `not checkable` or `not checked`. The report checks the
    batches that are not valid again with the keys in the case when it runs; the store keeps what intake found.
  - A body is the array's bytes and the CR LF directly after it; other white space between bodies belongs to no
    body. A POST that is not one JSON array of event objects (a probe, a health check) is kept as a batch without
    events, `not checkable`, with one rejected record, and up to 20 such values can come before the first batch of
    a file. An element that cannot be stored is rejected with its JSON pointer (`#3/5`, `#3/body/5`, `#7`): an
    object without `event` or `sg_event_id`, a key given twice, an unpaired surrogate escape, nesting deeper than
    200 levels, a number outside the range of a double, or an event of more than 16 MiB in canonical JSON.
  - Of the request headers only the two signature headers, `Content-Type` and `User-Agent` are kept, and of the
    others at most 64 names; an `Authorization` value is never kept, and the report says how many POSTs carried
    one and how many had more headers than the names kept. A signature or timestamp header given twice with two
    values makes the batch `not checkable`, and so does one with an unpaired surrogate escape.
  - A file holds one form. A logged POST can carry a logger's own `event` field: an object with `body` or
    `body_b64` and `headers`, or with a `body` that is an array or starts with `[`, is a logged POST. A POST body, a
    logged POST or an event object in a file of another form refuses the file, naming the value and its line.
    A body with an element that is not an object is one rejected record, whose reason says how many event objects
    the body holds. `--public-key-file` is refused for an events-only file.
  - A batch with events whose signature cannot be read (no headers, a signature header missing or malformed) needs
    attention when a verification key for its webhook is in the case or other batches of the same file carry
    signatures: intake warns and §1 lists it. The report says how many analyzed events are unverified (from
    batches without a valid signature).
  - `case.json`, the manifest copies, messages and the audit log hold webhook IDs and key sources with e-mail-like
    text as `<email>` (with the SHA-256 of the IDs, which `verify` compares with the store), key names that read
    as data as placeholders, and of the keys of a refused file's first value only the plain names.
  - An event delivered more than once (the same `sg_event_id`, event, message, recipient and second) is counted
    once across the case's webhook files, the copy kept being one from a batch whose signature was valid at intake
    when there is one (`webhook_duplicates.csv` gives the signature state of both copies); the other events join
    the activity records, so an event also in an activity export is counted once. A file whose content is already in the case under another path is read again
    as a repeated observation, and nothing is counted twice.
  - The report shows the batches, their signature states and reasons, the events per webhook and type next to what
    the snapshot of the webhook settings nearest in time says the webhook sends, the repeats, key names outside
    the documented event fields (never their values) and the rejected records (§3, `webhook_batches.csv`,
    `webhook_event_types.csv`, `webhook_duplicates.csv`, `webhook_rejected_records.csv`), and the analyzed records
    that only the batches hold (§4). A type with events that the snapshot says is not sent is flagged in §1. The
    shareable report holds counts only: batches per form and signature state, events per SendGrid event type,
    rejected records per reason and events without a usable timestamp.
  - Event times written as text without a time zone are read in `--assume-tz`, after `--ts-format` when given;
    the other parsing options of activity exports are refused. Webhook IDs, key sources, snapshot labels and
    header values are shown as text given at intake is shown: escaped, with e-mail-like text as `<email>`.
  - `verify` reads each webhook file again as intake did, with its header and key files and the snapshot keys of
    its intake, and compares every stored batch column, the rejected records and the number, order, place and
    SHA-256 of the events with what the file gives.
- **Account configuration snapshots** (`--source sendgrid-config`): saved responses of read-only (`GET`) SendGrid
  API requests, one endpoint per file, each response with its request line (`NAME.request.txt` or `--request`) and,
  when kept, its response headers (`NAME.headers.txt` or `--headers`). `--collected-utc` is required, `--snapshot`
  labels the snapshot a file belongs to (default: the collection time) and `--on-behalf-of` names the subuser a
  view was pulled for.
  - The endpoint is read from the request line, never from the content, which must have that endpoint's shape. Read:
    the scopes of the reading key, API keys and their scopes, teammates, their scopes, pending invites and subuser
    access, subusers, the account's type, profile, e-mail, username and credits, alerts, mail settings and spam
    and bounce forwarding, Event Webhooks, their verification keys and security policies, Inbound Parse, the IP
    Access Management allowlist and activity, verified, Marketing Campaigns and legacy senders, authenticated
    domains, link branding, templates and their versions, contact export jobs and SSO integrations, on
    `api.sendgrid.com` or `api.eu.sendgrid.com`. Any other request, a method other than GET and a suppression
    list are refused.
  - Each top-level JSON value of a file is one response, stored with the offset, length and SHA-256 of its bytes.
    An error body, a status of 300 or more in the headers, or a response that gives a key twice at its top level
    is a failed response; a file of failed responses only is refused. An object that cannot be stored (not an
    object, a key given twice, an unpaired surrogate escape, no identity, none of its endpoint's fields) is
    rejected with its JSON pointer, and a number out of range (one no float can hold, or an integer of more digits
    than can be converted) refuses the file. A list in which no element holds a field of its endpoint is refused,
    and so is the response of a request for one API key, teammate, template or webhook key that holds another
    object than the request line names.
  - A request line given with `--request` is kept in the store; the manifest records its SHA-256 and the endpoint,
    and `verify` checks the stored line against it. A request line shown in a message has e-mail addresses
    replaced with `<email>`.
  - The files of one snapshot label and view lie within 1 hour of each other by `--collected-utc`: intake refuses a
    file further from one the label already holds, and names a new `--snapshot` label as the remedy. A label whose
    collection times were set further apart afterward is flagged in section 1.
  - An endpoint is `complete`, `possibly incomplete`, `incomplete`, `filtered (not the whole list)` or `not
    pulled` in a snapshot, from its pages (offset and limit, a cursor, a limit alone, the documented defaults and
    maximums) and the filters of its requests; a page requested with a page token belongs to the list its token
    came from. `not pulled` is never read as none, and an endpoint without a successful response has no count.
    An endpoint with a rejected object, or with responses collected more than 1 hour apart under one label, is
    `incomplete`: its objects are a lower bound, no object of it reads as removed and an empty list never reads as
    none.
  - The report's section 11 shows the snapshots, the leads, the state of each view (each endpoint from the latest
    snapshot that pulled it; scopes, template details, forwarding settings and subuser access per request) and the
    differences between each snapshot and the latest earlier one in which the endpoint was complete, otherwise
    `not comparable`. Section 3 lists the snapshots and section 4 the times the objects carry. Both reports have
    this section 11, Account configuration, with or without a snapshot in the case; "What the evidence cannot
    show" is section 12 and "Method" section 13.
  - Leads are facts to check: keys by what their scopes let them do and by their sends in the activity records
    (a lower bound, or not evaluable, when records name no key), keys with sends that no snapshot lists, added
    keys, teammates, invites, webhooks and allowlist entries, widened scopes, receivers and addresses outside the
    account's domains, access IPs that are also originating IPs, contact exports and times in or near the sending
    window. A webhook or Parse setting last changed in or near the sending window needs attention whether or not
    its receiver can be placed. The account's domains come from the first snapshot of each view that pulled them;
    an account e-mail on a mailbox provider's domain is not one, the parent account's domains count for a
    subuser's view, and a subuser's never count for the parent account. A replaced webhook verification key reads as replaced, and one removed or added
    as signature verification turned off or on.
  - Times are read as documented (Unix seconds, ISO 8601 with any fraction and `Z`, `+00:00` or `+0000`, the same
    on every supported Python version); a time without a documented zone is read as UTC or in `--assume-tz`; a
    time that cannot be read or is implausible shows as `unparsed:` or `implausible:` with the value as written.
  - E-mail addresses of people show as their domain (`<teammate>@domain`), URLs as scheme, host and the first
    segment of the path with user info, the rest of the path, query values and fragment masked, and names with
    recipient names masked. Identifiers, scopes, types, statuses and the other short values of a response show
    with e-mail addresses replaced with `<email>`. `sendgrid recipients --include-personal-data` writes
    `account_people.csv`, `account_secrets.csv` and `account_senders.csv`, the only outputs that hold people's
    e-mail addresses, names, phone numbers and postal addresses, invite tokens, download links, full receiver,
    OAuth and SSO URLs and OAuth client IDs. The full report and its tables also show usernames (an e-mail address
    in one as `<email>`) and sender From and Reply-To addresses as the From addresses of the activity records are
    shown.
    The shareable report holds counts per numbered snapshot and view, leads per type, and as indicators the
    registrable domains of outside webhook and Parse receivers, access IPs and added domains.
  - Tables: `config_snapshots.csv`, `config_objects.csv`, `config_changes.csv`, `config_leads.csv`,
    `config_timeline.csv`, and `account_configuration.csv` with the shareable report.
  - `show` prints a stored configuration object. `verify` reads each file with its request lines and headers again
    and checks every stored response row, object and rejected object against them, and the collection time stored
    with each response against the one the manifest records as given at intake.
  - A file whose content is already in the case under another path is read again as a repeated observation; the
    same object twice in one snapshot is one object, and the copy with the latest `Date` header gives its values.
- **Source types** are declared in the source-type registry `src/valkyrie_ir/registry.py` (each with its pack,
  table prefix and store schema), which `src/valkyrie_ir/sendgrid/sources.py` reads for the SendGrid pack. Intake
  refuses an option that the source type does not read (`--map`, `--encoding`, `--delimiter`,
  `--accept-unaccounted-lines`, `--ts-format`,
  `--assume-tz`, `--aggregated-by`, `--requested-start`, `--requested-end`, `--records-key`, `--request`,
  `--request-body`, `--headers`, `--snapshot`, `--on-behalf-of`, `--webhook-id`, `--public-key-file`), and `evidence
  annotate` refuses a requested window for evidence that is not an activity export. A source pack adds its part of the
  analysis, the reports, the shareable report and the restricted folder through optional functions that `sources.py`
  describes. A file named `*.headers.txt`, `*.request.txt` or `*.request.json` is read with the evidence file it
  belongs to: hashed, recorded in that file's manifest entry (`sidecars`) and in the intake's audit entry, protected
  from writes like evidence, and checked by `verify`; it holds at most 1 MiB, and given on its own to a source type
  that reads such files, intake skips it.
- **Several kinds of SendGrid evidence in one case**:
  - Email Logs message details and Event Webhook batches cover no time: a send that only they hold does not fill a
    minute of the report's check for minutes with no send in any export, so a slice the exports miss is still
    reported there. Section 1 of both reports flags the 'processed' records that only they hold in time the
    activity exports cover completely, when no activity export holds a 'processed' record of their message: the
    exports miss them, or a recorded filter leaves them out (`cross_file.sends_missing_from_exports` in the JSON
    report; not evaluable when no activity export holds a 'processed' event, which section 1 then says).
  - A case whose activity records come only from Email Logs message details or Event Webhook batches gets a
    section 1 item (exit code 1): no activity export is in the case, the counts of activity records are lower
    bounds and missing sends cannot be detected. In a case without activity records, section 1 names the account
    changes in §4, and the Email Logs inventory and SendGrid's statistics in §10, when that part has content, and
    sections 8 (targeting) and 9 (enrichment) say they are not evaluable.
  - The sending window that places the configuration times and leads and the Email Logs leads is one window: the
    first to the last `processed` event of the records that have a copy in an activity export (of every analyzed
    record when the case holds no activity export, or none with a `processed` event), and both parts of the report
    name what it is drawn from.
  - The comparison with SendGrid's statistics counts the minutes with sends (`activity_minutes_with_sends`) from
    the sends an activity export holds inside covered time, and the covered minutes (`activity_minutes_covered`)
    as the clock minutes the covered time touches, whole or in part. A day whose figure includes sends that only
    Email Logs message details or Event Webhook batches hold is a lower bound, says how many
    (`activity_sends_from_other_evidence`), and section 1 calls the figure what the activity evidence holds, not
    what the exports hold.
  - Repeat messages (§8, `repeat_recipients_by_rank.csv`, the restricted `repeat_recipients.csv`) count every
    message ID, including messages without a subject or From, such as those only Event Webhook batches hold.
  - The first and last send read `n/a (not in this evidence)` when their record's evidence has no originating IP
    field (an Event Webhook event) and `n/a (this record holds no originating_ip value)` when it has the field
    and the record holds no value. The shareable report's totals line counts the records without a usable
    timestamp.
- **Reader check**: every command that opens a case exits with code 3, before it creates, locks or records
  anything, when `case.json` states a `min_reader` above this version (`this case needs valkyrie-ir VERSION or
  later`), holds an evidence entry whose `source_type` or `role` this version does not know or whose
  `store_schema` is above the store schema of its source type (2 for every SendGrid source type; an entry without
  one is read as 2), or is not a manifest valkyrie-ir writes (`... is not a valkyrie-ir case manifest`). A
  development or pre-release build reads what its release reads. A manifest that holds an entry of the packs `m365`
  or `ipintel`, an entry with the role `recognized`, or a `declarations` key needs `min_reader` `0.3.0`; this
  version does not write such a manifest (`case.json was not written`, and the file stays as it was), and a
  SendGrid-only case gets no `min_reader` and no `store_schema`.
- **Triage report** (`sendgrid report`):
  - coverage first: the export cap, which end of the requested window is missing, empty minutes, gaps between
    slices, field population by event type, time-zone assumptions and implausible timestamps;
  - records that appear in several exports are counted once, also across exports with different column layouts;
  - a timeline with citations to source records; originating IPs, send requests, API keys, senders, subjects, link
    domains, recipient domains and outcomes; reconciliation with SendGrid's daily Stats counts; and a list of what
    the evidence cannot show;
  - a value that needs a column the exports lack is `n/a` in the Markdown, `null` in the JSON and empty under a
    header marked `(n/a: ...)` in the CSV, never 0. When only some exports have an event column, an event count of
    a row whose records all come from the others is `n/a` (empty in the CSV), and one of a row that holds some such
    records is a lower bound marked `≥`; the tables carry `records_without_event`. This holds for every table with
    event counts: the time series, senders, subjects, recipient domains, originating IPs, API keys, targeting,
    campaigns, enrichment and the restricted export. A campaign's originating IPs, link domains, template IDs and
    send requests are `n/a` when no export has the column they need;
  - no recipient addresses in the report, its CSV tables, the enrichment exports or the question rows sent to a
    model, enforced by a privacy gate. Before a report or an enrichment export is hashed and recorded, the gate
    searches every file for every recipient address of the case in any normalized form (any case or width,
    invisible characters, `mailto:`, a `+tag`, the forms of `@` and `.` listed below, spaces around `@` or `.`,
    `at` as a word, a Unicode domain with its accents or its `xn--` form). One found refuses the command with exit
    code 3: the files just written are deleted, and the message names the file and where in it (JSON field, CSV
    data row and column, or Markdown line and heading), never the value. The
    report states how many recipient addresses the gate checked against. `enrich-run` checks its question rows the
    same way before the first request and sends nothing when one holds a recipient address;
    - the report, `enrich-export`, `enrich-run` and `enrich-import` refuse (exit code 3) a case with a parsed
      activity export that has no column mapped to the recipient field `email`, and say how to map it;
      `--no-recipient-column` lets them run, with every From local part shown as `<masked>` and the report, the
      enrichment export (its summary line, README and `export.json`) and the `enrich-run` refusal of a hosted
      endpoint saying that recipient masking was off for that evidence; the import commands they suggest carry the
      option;
    - e-mail-like tokens, also written with `(at)`, `[at]`, `[@]`, `(@)`, `<at>`, `<@>`, `&#64;`, `&#x40;`,
      `&commat;`, `%40`, `%2540`, `=40` or a full-width `＠` and with `[.]`, `(.)`, `<.>`, `(dot)`, `<dot>`,
      `(punto)`, ` dot `, `&#46;`, `&#x2e;`, `&period;`, `%2e` or `=2e` for `.`, become `<email>`, and so does a
      recipient address of the case written with spaces around `@` or `.` or with `at` and `dot` as words
      (`name at domain`, `name @ domain . tld`, `first dot last at domain dot tld`); evidence notes, filters and
      annotation history are redacted the same way;
    - recipient mailbox names are masked by lookup in a name set built per case: every local part, the same without
      its `+tag`, the parts of a local part with `.`, `_`, `-` or `+` joined with a space and without separators
      (two parts also reversed), and two neighboring parts in either order with any one separator, one initial or
      one middle name between them (`first_last`, `Last, First`, `F. Last`, `K-Tanaka`, `Last F.`, `last/first`,
      `First M. Last`, `First Middle Last`, and `Anna O'Brien` for `anna.o-brien`), each local part also in its
      German spellings (`jürgen`, `juergen`, `jurgen`), with each part in each of its spellings
      (`Juergen Schäfer`); the parts themselves are used only next to their owner's
      domain, in their owner's records and in lures sent to their owner's colleagues. Text is compared after Unicode
      NFKC, removal of invisible and format characters (zero-width characters, bidi controls, the soft hyphen,
      variation selectors, the blank Braille pattern), case folding, stripping of accents and enclosing marks, Unicode
      hyphens read as `-`, and a short table of look-alike letters (Cyrillic, Greek, their capitals that look Latin,
      Latin small capitals); letters written apart (`j s m i t h`) are read joined. Addresses and domains are read
      with their accents. In subjects, bounce reasons, From local parts and From display names, a mailbox or joined
      name of 3 or more characters and a name pair are masked wherever they appear (`voicemail-<rcpt-mailbox>`,
      `Scan_<rcpt-mailbox>_20261009.pdf`), and a full name joined without separators of 8 or more characters also
      inside a longer word; the record's own recipient's names whatever their length, and its mailbox and joined
      names of 5 or more characters also inside a longer word; in text sent to an organization, its recipients' names
      also inside a word written in camel case (`VoicemailFrom<rcpt-mailbox>.wav`); in text sent to at most three
      organization domains, the colleagues' pieces and their mailbox and joined names of 5 or more characters also
      inside a longer word (`<rcpt-mailbox>ceo@gmail.com`); a colleague's mailbox name of 1 or 2 characters in text
      sent to the same organization domain (one that is a common word only in text sent to at most three
      organization domains; for subjects decided over the subjects that are the same with their numbers read as
      one); every name of a recipient whose domain the text names; and a name before a Japanese, Chinese or Korean
      honorific (`<rcpt-name>様`). In From domains and link hosts only the labels in front of the public suffix are
      looked up, an `xn--` label in its Unicode form, and only full names, name pairs and the names (and, in link
      hosts, the domain, as `<rcpt-domain>`) of the recipients a domain was made for are masked, so indicator
      domains such as `security-service.example` stay readable. A mailbox name becomes `<rcpt-mailbox>`, a part used
      as a name `<rcpt-name>`. A text's masks are decided once over every record that holds it and are the same in
      every row. After the outputs are written, the gate masks any name of 4 or more characters (with a letter) from
      the set, any name pair, and any full name joined without separators of 8 or more characters inside a longer
      word, that is still outside a mask, before they are hashed; registrable sender domains that hold no recipient
      name and the From domains and link hosts as the outputs show them are left alone, the other labels of sender
      domains are not. An ordinary word that equals a mailbox name is masked too; other personal data a sender wrote
      into a subject is not;
    - From addresses are compared with recipient addresses normalized (Unicode NFKC, case folded, invisible
      characters removed, trailing dot and `mailto:` removed, `%40`, `%2540`, `(at)`, `[at]`, `{at}`, `<at>`, `[@]`,
      `&#64;`, `&#x40;` and `&commat;` read as `@`,
      display names
      stripped, internationalized domains in their ASCII form, a `+tag` ignored). A From address equal to the
      record's own recipient is withheld; one that is a recipient address anywhere in the case is shown as
      `<recipient address>@<domain>` and listed in full only in the restricted export;
  - attacker-controlled strings are escaped and length-limited, domains are defanged, link hosts are grouped on their
    IDNA form with IDN and mixed-script flags, and CSV cells are protected against formula injection;
  - a report never overwrites an earlier one, and the command exits 1 when section 1 lists anything that needs
    attention.
- **Shareable report** (`sendgrid report CASE --shareable`): from the same analysis as the full report, a second
  report for readers outside the response team (`reports/sendgrid-shareable-<time>.md` and `.json`, and
  `analysis/valkyrie/results/sendgrid-shareable-<time>/`), recorded in the same audit entry and checked by the
  privacy gate (a refusal deletes both reports). It holds coverage, totals, the timeline with coverage, originating
  IPs, sender registrable domains, link hosts, recipient domain types, organization domains, mailbox providers,
  countries, mail hosts, campaigns by ID and key with their sender domain, language, script, volumes and outcomes,
  and enrichment labels from fixed lists (sector, intent, a known language name). It never holds subjects, templates,
  From local parts, display names, bounce or deferral reasons, URL paths or queries, recipient addresses (in the
  spellings the privacy gate reads, and in hex or base64 in a domain label), recipient mailbox names outside sender
  and link domains, API key, message or record IDs, file names, export filters, intake notes, column names, subuser
  names or free-text enrichment answers. Values of the event column that are not SendGrid event names, values of the
  originating IP column that are not plain IP addresses (a zone suffix such as `fe80::1%eth0`, brackets, a port, or
  text), link hosts that are not host names (a percent-encoded `/`, `?`, `#` or space in the host, a label over 63
  characters or a host over 253), and From domains that are not domain names (one label, or a path, query, `%`, `&`
  or white space after the domain) are counted in one row each and not shown. When several link hosts share a row,
  each of their flags is named once. Organization domains with fewer than 5 recipients (each mailbox counted once,
  whatever its `+tag`) are folded into one row (each organization once, whatever its spellings), every other
  organization is counted once in the sector table, with the sector the organization table shows, and a sender or
  link domain of a small one, in any spelling (Unicode or `xn--`, also the IDNA 2008 form of a domain with `ß`, case,
  an ideographic or full-width full stop, a trailing dot, brackets, an empty label), is shown as a placeholder; its
  domain or label inside another sender or link domain (`login-tinyfive.evil.example`, `tinyfive-example.com`), also
  with look-alike digits (`tinyf1ve`), split over labels (`tiny.five`), in the public suffix (`intranet.tinyfive`) or
  as a domain of one label, becomes `<rcpt-small-org>`. Campaign keys are HMAC-SHA256 under a per-case secret
  (`analysis/valkyrie/shareable-key.secret`), so a reader cannot test guesses against them. Section 13 states how
  many recipient addresses the privacy gate checked, and whether recipient masking was off or partial; the JSON has
  a `privacy` block. It is refused (exit code 3, nothing written) when an activity export has no `email` column,
  unless `--no-recipient-column` is given; the report then says which exports' recipients are unknown and what that
  means for the privacy check, the folding and the domains shown.
- **Targeting analysis** in the report, offline and labeled heuristic where it is: recipient domain types
  (consumer mailbox, ISP mailbox, education, government, military, organization), organizations targeted
  (subdomains folded with hand-compiled public-suffix rules; under a hosting-platform suffix such as `github.io` or
  `onmicrosoft.com`, from a dated table in `knowledge/platforms.py`, the tenant label is kept, so tenants are separate
  senders and organizations), countries from country-code domains (internationalized
  ones included) and national mailbox providers, mail hosting from the MX hosts SendGrid recorded, campaigns,
  subject scripts and a language guess, and trends (outcomes per recipient, personalization, repeat recipients, the
  earliest sends). Reference tables are in `src/valkyrie_ir/knowledge/` with their compile date. Campaigns:
  - messages with the same normalized sender (recipient names in the local part and the domain masked, digit runs
    and words that look like IDs as `#`, subdomains folded, the recipient's own organization domain as
    `<rcpt-org-domain>`) and
    subject template (the masked subject after NFKC, removal of invisible characters and case folding; the
    recipient's domain and organization, also read with `-` as a space or as nothing, as placeholders where they
    differ between messages; a name before a Japanese, Chinese or Korean honorific as `<rcpt-name>`; numbers in any
    script as `#`; a word that varies between otherwise identical subjects as `#`, in all of them when five or more
    words fill that place and none holds more than 5% of their messages, otherwise in those sent at most twice when
    five or more of them fill it). Personalized subjects such as "Dear <rcpt-name> <rcpt-name>, ..." form one
    campaign, also for recipients whose mailbox name is a role word or very short; a subject whose name cannot be
    read from the mailbox name joins the campaign of the same sender whose template it matches word for word;
    templates that differ only where one masks a word are joined when the other holds a recipient name (or a name
    placeholder) there and one sender used both, taking the form of the one sent most (a mask is never carried from
    a few subjects to a frequent template), and a template sent at most twice that masks a word takes the form of a
    template sent more often with `#` there; an ordinary word in that place is not joined, so brand lures that share
    a frame stay apart;
  - From addresses taken from the recipient list at several domains form one campaign
    (`<recipient address>@<several domains>`). A subject sent from three or more From addresses that each sent it
    at most twice, from three or more addresses none of which sent more than a third of its messages (senders
    rotated across throwaway domains), or from three or more addresses at one domain none of which sent most of its
    messages, forms one campaign (`<various From addresses>@...`); a recipient address used as From joins it only
    when it sent the subject at most twice. A subject sent to each recipient from its own address forms one campaign
    (`<withheld: same address as the recipient>`), and one sent from a colleague's address at each recipient's
    organization, at two or more organizations and from no recipient address outside them, forms one campaign
    (`<recipient address>@<rcpt-org-domain>`);
  - a message counts as personalized by a recipient name only when every recipient of its subject has their own
    name in it, so a word that equals one recipient's mailbox name is not counted;
  - each campaign has a `campaign_key`: a SHA-256 of its grouping sender (`sender_key` in `campaigns.csv`: numbers
    as `#`, subdomains folded, recipient details masked) and its template. It stays the same when evidence is added
    unless the grouping changes; only keys that would collide are lengthened;
  - without `message_id`, messages are counted per 'processed' record, or per record when an export has no event
    column. Without an `email` column, a campaign's recipient counts and personalized messages are `n/a`, and so are
    the recipients per language and per locale (`languages.csv`, `locales.csv`);
  - repeat recipients (§8.8, `repeat_recipients_by_rank.csv`) are counted per message, so exports without an event
    column count too; the earliest sends need 'processed' events, and without an event column the report says they
    cannot be listed.
- **Restricted recipient export**: `sendgrid recipients --include-personal-data` is the only command that writes
  recipient addresses, and the account personal data and secrets of configuration snapshots. Its warning and the
  folder's `README.txt` say that the files hold personal data of third parties, naming the kinds the folder holds
  (recipient e-mail addresses; the account's users and sender identities from configuration snapshots), and that
  they may hold account secrets when it holds the account files; `README.txt` lists each file with what it holds.
  It writes them to a folder under `analysis/valkyrie/restricted/` that only the owner can open
  (on Linux and macOS), refuses symbolic links there, and hashes every file into the audit log. The files carry
  campaign IDs and keys, `records_without_event` and `records_without_message_id`; a count the records cannot answer
  is empty, never 0, and `README.txt` marks a file that cannot be evaluated or holds lower bounds.
  `senders_also_recipients.csv` lists in full the From addresses that are also recipient addresses, and `senders.csv`
  every From address next to the form the shareable outputs show. `sendgrid recipients --delete FOLDER` deletes such a
  folder and records the deletion, after which `verify` no longer expects its files.
- **Model-assisted enrichment**, kept apart from the evidence:
  - `sendgrid enrich-export` writes questions about organization domains and campaign subjects, with the report's
    masking and no recipient addresses, checked by the privacy gate. Subjects are ranked by messages, with
    `messages`, `processed` and `records_without_event` columns;
  - the Claude Code skill `/sendgrid-enrich` (`skills/sendgrid-enrich/`, linked from `.claude/skills/`) or `sendgrid
    enrich-run` fills the answers. `enrich-run` supports Anthropic, OpenAI, Gemini and OpenAI-compatible servers such
    as a local Ollama. It reads API keys from the environment only and refuses a key with a control, space or
    non-ASCII character; a reply that contains a secret key is not used or kept. It needs `--allow-external` for a
    hosted endpoint, checks the export before sending, never follows redirects (a redirect stops the run and is named
    by its target's host and port only, and without a host that holds part of a key or credential), refuses replies
    over 4 MB, bounds each whole request with `--timeout` (at most 3600 seconds), tries a request up to 3 times on a
    network error or timeout and up to 5 times on HTTP 408, 409, 429, 500, 502, 503, 504 or 529, and keeps every
    request as sent, with its response or error, in a transcript. The privacy gate checks every answer value: one that
    holds a recipient address is rejected and asked again without the value (a wrong key or vocabulary value is not
    quoted back either), and in the others e-mail-like text becomes `<email>` and recipient names are masked;
    transcript responses are kept the same way, also read with their JSON escapes decoded, with a value that still
    holds a recipient address withheld. Answers received before a stop are kept and imported; after an interruption or
    an unexpected error they are kept and recorded, not imported, and the command that imports them is printed. It
    exits 1 when the evidence changed after the export;
  - `sendgrid enrich-import` validates the answers against the export and fixed sector and intent lists, refuses a
    value that holds a recipient address (exit 3, naming the file, line and column), stores the others with
    e-mail-like text as `<email>` and recipient names masked, reads only answer files not imported before with the
    same content (or those named with `--files`), keeps copies of them, hashes everything and records who produced
    the answers. It warns and exits 1 when an intake or case repair changed the evidence after the export. `verify`
    checks the stored answers against these records. Reports show them in a section labeled "model-generated,
    unverified", and §9 counts imported answers that match no campaign or domain of the current analysis. A stored
    value that holds a recipient address is shown as `<withheld: holds a recipient address>`, and section 1 names
    its import, key and column.
- `sendgrid enrich-run --provider bedrock`: Claude on Amazon Bedrock (InvokeModel) in the customer's AWS account,
  with a Bedrock API key (`AWS_BEARER_TOKEN_BEDROCK`) or AWS access keys (`AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and, for temporary credentials, `AWS_SESSION_TOKEN`). Requests made with access keys are
  signed with AWS Signature Version 4 (Python standard library, no AWS SDK). `--model` is required.
- `sendgrid enrich-run --provider vertex`: Claude on Google Vertex AI (rawPredict) in the customer's Google Cloud
  project, with an OAuth access token from `GOOGLE_OAUTH_ACCESS_TOKEN` or from `gcloud auth print-access-token`
  (run without a shell or input, with a 60-second limit and a 64 KiB limit on its output, and again once its token
  is two minutes old; a renewal that fails 3 times stops the run and keeps the answers received). `--model` is
  required.
- `sendgrid enrich-run --region` (for Bedrock, defaulting to `AWS_REGION`, then `AWS_DEFAULT_REGION`; for Vertex
  AI, to `CLOUD_ML_REGION`) and `--project` (Vertex AI only, defaulting to `GOOGLE_CLOUD_PROJECT`, then
  `CLOUDSDK_CORE_PROJECT`). Either option with a provider it does not apply to is refused before anything is sent.
- The API key rule of `enrich-run` covers the cloud credentials: an AWS access key ID, secret access key or
  session token, a Bedrock API key, a Google access token or the signature of a recent AWS request of 12 characters
  or more is a secret. A reply that contains one is not used or kept (with HTTP 401 or 403 the run stops): as
  written, once its JSON is decoded, in the model's text with its text parts joined, or in the answers' JSON in that
  text once decoded. Error messages, transcripts and the audit log show `<credential>` in its place. Request headers
  are never kept, and `--timeout` bounds Bedrock and Vertex AI requests as a whole. The audit log records the
  region, the project and the kind of credential used, never its value.
- Exit codes: 0 done; 1 done with warnings, or verification failed; 2 usage error; 3 error, with nothing changed by
  the failing step; 4 unexpected error (`VALKYRIE_DEBUG=1` prints the traceback); 130, 129 and 143 for Ctrl-C,
  SIGHUP and SIGTERM.
- Documentation: the documentation index, getting started, the SendGrid triage guide (every source type, the pull
  recipes for Email Logs and configuration snapshots, the report section by section, privacy and troubleshooting),
  the SendGrid and SaaS evidence sources references, the roadmap, the host-forensics agent guide, and a synthetic
  SendGrid example (`examples/sendgrid/`).
- Tests that check the documents against the code (option names, source types, exit codes, output file and store
  table names, limits), that run the guide's Email Logs pull recipe against a stand-in for curl, and that no tracked
  text file holds a literal invisible or bidirectional control character.
- **Checked references to vendor documentation.** `src/valkyrie_ir/catalog.py` defines `Reference` (a reference
  string and a required `supports` note), `Detection`, `PlaybookStep` and `Playbook`, and a registry of what source
  packs declare; the registry is empty. A reference is `<pack_id>:<target>@<edition_id>` and names one unit or
  section of a dated [ir-reference-packs](https://github.com/elchacal801/ir-reference-packs) edition. Two history
  records from its release v0.1.0 (`ms-learn-ir` and `ms-purview-exchange`, edition 2026-11-10) are vendored
  unchanged under `src/valkyrie_ir/knowledge/reference/`, with their SHA-256 and origin in `SOURCES.json`; they hold
  URLs, titles and hashes, and no article text.
  - `valkyrie-ir references check` (`--against FILE`, `--json`, `--exit-code`) re-hashes and validates the vendored
    records, resolves every registered reference, and lists each one whose unit or section changed or is gone in a
    later edition. It needs no case and no network. Exit codes: 0 when every reference resolves; 1 with
    `--exit-code` when something changed or is gone; 3 for a reference that is malformed or does not resolve, a
    vendored record that fails its hash or schema, or an invalid `--against` file.
  - `valkyrie-ir references list` prints every registered reference with its owner and `supports` note.
  - `valkyrie_ir.references.render_markdown` and `render_json` produce the block "Vendor documentation (context,
    not evidence)" for a list of references. No report calls them.
  - `docs/reference/vendor-references.md` describes the grammar, the records and the command.
- `mcp-server/audit_verify.py`, which checks the hash chain of the MCP audit log (`--head`, `--expect-head`).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates, and Dependabot
  configuration.
- A derivation notice on the parts of `skills/ir-analysis/` derived from Blevene/structured-analysis-skill, credited
  in `NOTICE`.
- Regression tests for the fixes below.

### Changed

- The version is 0.3.0.dev1, a development build of v0.3.0 (`valkyrie-ir --version`, `created_by_tool` in
  `case.json`, and the version in reports). It reads cases that need valkyrie-ir 0.3.0, so `intake --source ip-intel`
  takes the file in. A SendGrid-only case it writes still states no `min_reader`.
- `verify` names the column a stored activity record fails on (`fail the check of COLUMN`), and flags rows stored
  under evidence whose source type never writes that table.
- `logs/manifests/` keeps only the last recorded version of `case.json`, the one `case repair` restores. Appending
  to the audit log reads only its last entry and refuses a log whose last line is cut short or is not an entry.
- Every audit log entry carries a `checkpoint`: the SHA-256 of `case.json` as the log records it and the sequence
  number of the entry that recorded it. A command that changes the case reads it from the last entry instead of
  reading the whole log, and reads the whole log when the last entry has none (written by an earlier version) or
  when `case.json` does not match it; a checkpoint that does not say what the log records stops the command.
  `verify` checks every checkpoint against the entries before it. The audit head printed by every command and
  embedded in reports is read from the end of the log. Earlier versions read entries with a checkpoint.
- The tables of the evidence store are created by the first intake of a case, every SendGrid table at once. No
  other command creates the store or a table: `sendgrid report` on a case with nothing taken in reads empty tables
  in memory and writes no store, and a store without the SendGrid tables reads as one with no SendGrid evidence.
  `verify` reports parsed evidence whose table is missing from the store, and `sendgrid report` refuses such a
  store.
- A `category` value is stored as the text of a JSON array (`promo` as `["promo"]`), in CSV and JSON exports alike.
  Intake rewrites values an earlier build stored as the CSV cell and records `categories_rewritten`.
- `case init` refuses a folder whose `analysis/`, `reports/` or `logs/` already hold files.
- License: the Apache License 2.0 (`LICENSE`) replaces the MIT License. `NOTICE` holds the copyright and
  third-party notices. Copies obtained under the MIT License keep it.
- Scope: offline, evidence-preserving incident response and threat-intelligence analysis on evidence already
  collected, across host and endpoint, identity, cloud, SaaS, AI, email and messaging, network and edge, and threat
  intelligence, on one core. The SendGrid source pack is available; the other sources are planned, among them a
  host-forensics pack that imports SIFT tool output and Mulder case files (files only, never the Mulder package). See
  `docs/roadmap.md`.
- Roadmap: Entra ID and Microsoft 365 come in two releases, v0.3.0 (intake and coverage, with the Microsoft 365
  timeline and pivots) and v0.3.1 (detections and playbooks, the findings ledger, the Claude Code plugin and the
  published evaluation). The first host release, with the Azure Activity log, follows v0.3.1.
- `valkyrie-ir --help` describes VALKYRIE as a toolkit for incident response and threat-intelligence analysis on
  evidence already collected, names the available source pack (`sendgrid`) and links the roadmap; the workflow it
  lists is labeled as the `sendgrid` source pack's. The `pyproject.toml` description uses the same wording, and its
  keywords are `incident-response`, `dfir`, `forensics`, `threat-intelligence`, `security`, `evidence`, `offline`,
  `audit-log`, `chain-of-custody`, `sendgrid` and `email`.
- The optional extra for the host-forensics MCP server's SDK is named `mcp-server`.
- `pyproject.toml`: distribution `valkyrie-ir`, version 0.2.0.dev1, console script `valkyrie-ir`, dependency on
  `duckdb`.
- `/investigate --loop` never reads ground truth. To benchmark a loop, the operator scores the preserved
  `report/findings.vN.json` files with `eval/run_eval.py` after the loop ends.
- `tests/conftest.py` clears `VALKYRIE_*` variables and resets server state, so the test suite cannot write into a
  real case.
- `sendgrid enrich-run --provider anthropic` uses `claude-sonnet-5-5` (Claude Sonnet 5.5) unless `--model` names
  another model; the default was `claude-opus-5-5`.
- American English spelling throughout: documentation, skills, help and messages, report text, code, identifiers
  and tests (`tests/test_spelling.py` checks it; exceptions are in `tests/spelling_allowlist.txt`). These names in
  outputs change; update scripts that read them:
  - file: `organisations.csv` is `organizations.csv`, in the full and the `--shareable` report;
  - CSV columns: `organisation` is `organization` (the enrichment questions `domains.csv`, answer files, an
    import's `domains.csv` copy and `enriched_domains.csv`); `personalised_units` is `personalized_units`
    (`campaigns.csv`); the count column `organisations` of the shareable `organizations.csv` is `organizations`;
  - JSON fields of the triage report: `targeting.organisations` is `targeting.organizations`,
    `targeting.trends.personalisation` (with its `personalised`) is `targeting.trends.personalization`
    (`personalized`), `targeting.trends.concentration.organisation_recipients` is `organization_recipients`,
    `personalised_units` in `targeting.campaigns` rows is `personalized_units`, and `organisation` in
    `targeting.enrichment.domains` rows is `organization`; of the shareable report: `organisations` (and the count
    in its rows) is `organizations`, and `personalised_units` in `campaigns` rows is `personalized_units`; of an
    enrichment export's `export.json` and its `sendgrid enrich-export` audit entry: `totals.organisation_domains` is
    `totals.organization_domains`;
  - values: the domain types `organisation or other` and `international organisation` are `organization or other`
    and `international organization`; the sector `religious organisation` is `religious organization`; the
    shareable placeholder `<a recipient organisation domain with fewer than 5 recipients>` and the link-domain flag
    `recipient organisation masked` say `organization`, as do campaign key reasons ("own organization domain") and
    the Markdown headings and table columns ("8.2 Organizations targeted", "Personalized").

  Files that earlier builds wrote with the former names still work. Those builds (up to commit 3750814) also report
  version 0.2.0.dev1, so the names in a file, not the version a case or report records, tell them apart.
  `sendgrid enrich-import` and `sendgrid enrich-run` read an enrichment export, answer files and model answers that
  use the column `organisation` or the sector `religious organisation` as `organization` and
  `religious organization` (an answer file with both column names is refused), and `sendgrid report` and `verify`
  read a case store and import copies that hold the former names.

### Deprecated

- The host-forensics MCP server, the `/investigate` skill and the hooks receive security and correctness fixes only.
- `analyze_cloud_logs` leaves the MCP server at v0.3.1 and is deleted at v1.0.

### Fixed

- `intake --assume-tz` is recorded as given or not: a stated `--assume-tz UTC` reads as the analyst's statement
  (message trace: `time_zone.basis` `--assume-tz` and the qualifier `stated_by_analyst`), and only the default
  (UTC when the option is not given) reads as assumed (`time_zone_assumed`). Before, a stated UTC read as the default.
- Microsoft 365 intake (found in the review of M3): records whose `Id` is empty or damaged (`System.Object[]`) are
  never merged in `m365_ual_unique`; a number too large to be finite (`1e400`) or an integer of more than 4,300
  digits is an error of its own kind in every JSON reader (an `AuditData` cell holding one is `unparseable` and its
  record kept; a JSON document or Graph body holding one is refused with the reason, never a crash); an
  `OrganizationId` (or an `auditLogRecord`'s `organizationId`) that is not a GUID is `unparseable` and read as no
  tenant ID, and so is a `homeTenantId` or `resourceTenantId` that is not one (warning `tenant_ids_not_read`);
  every value from the evidence that intake and `m365 inspect` print (query ids, query statuses, tenant IDs) is
  escaped; a CSV cell longer than 131,072 characters is read (up to 64 MiB, with a reason of its own past that,
  and the csv module's limit restored after each row); a Purview part of more rows than 1,000,000 is
  `not_evaluable`, and `auditLogQuery` records of 1,000,000 or more are `capped`; a renamed copy of a file
  recognized as Hawk or DFIR-O365RC output is read as a new entry (`same_content_as`), as the recognition message
  advises; names with a trailing `.gz` are recognized as the names they hold; `unknownFutureValue` in an
  enum-typed Graph property outside `evolvable_enums.json` (such as `riskState`, `conditionalAccessStatus`,
  `userType`, `originalTransferMethod` and the directory audit's `result`) is `vendor_placeholder`; the `$filter`
  of `--request` and the `--filter` and `--part-of` texts in a Microsoft 365 entry's `filter_scope` and `part_of`
  are stored with addresses masked, and `--part-of` is masked in the audit log (the entry's own `filter` key and the
  audit log's `--filter` stay as given, as for every source type); the count of records holding an enum member only the Prefer header returns counts records, not
  values; a first Microsoft 365 intake that is refused leaves no store, so a SendGrid-only case stays readable by
  0.2.0.dev1; a `ResultIndex`, `ResultCount` or `status.errorCode` too long for its column is `unparseable`, not a failed intake;
  a decode error after a character cut between two chunks names the right byte offset; and JSON after a
  UTF-16 byte order mark is read as JSON. The Unified Audit Log and Graph shapes read as `shape_version` 2;
  `verify` says when an entry of version 1 fails the check of its derived columns.

- `case init` checks the whole case id, given with `--case-id` or taken from the directory name: an id with a
  trailing newline (`IR-1\n`) is refused with exit code 3, as any other character outside letters, digits, `.`, `_`
  and `-` is. Before, such an id passed the check and was written to `case.json`.
- The link host of a click (`url_domain`) is the same on every supported DuckDB version: a host whose percent
  escapes do not decode to valid UTF-8 (`login%FFsecure.example`) is kept as written. On DuckDB 1.4.0 such a
  host is no longer stored as NULL and counted as an unparsed click URL.
- `valkyrie-ir` requires DuckDB 1.4.4 or later (`duckdb>=1.4.4,<2`). On DuckDB 1.4.0 to 1.4.3 the shareable
  report sometimes wrote the folded row of small organizations twice in `organizations.csv`, one of them with no
  counts, and the Markdown report then showed more organizations than it counted. Every command except
  `references check` and `references list`, which open no evidence store and keep their documented exit codes on
  any DuckDB, now stops with exit code 3 before it changes anything when the installed DuckDB is older, a pre-release or development build of
  1.4.4 (`1.4.4rc1`, `1.4.4.dev5`), 2.0 or later (with its pre-releases), or its version cannot be read as a
  PEP 440 version. Versions are compared by PEP 440 ordering, so a development build of a later 1.x release
  (`1.5.1.dev42`) runs.
- A `VALKYRIE_MEMORY_LIMIT` that is not a size such as `8GB`, or a `VALKYRIE_THREADS` that is not a whole number,
  stops the command with exit code 3 before the evidence store is opened, so a first intake creates no store file.
  Before, the first intake left a store without tables, which `verify` and earlier versions could not read. A
  connection that fails after it created the store file removes that file.
- Intake of a case whose path holds `[ ] * ? { }` reads activity CSV exports, `--encoding` copies and zip members
  on DuckDB 1.4.4 as on 1.5: it reads them through links in a new folder under the system temporary folder, which
  its connection may read, and removes the folder when it ends. Before, on DuckDB 1.4.4, such a CSV stopped with
  exit code 3 and a zip member was recorded as not parsed. When the temporary folder's path holds such a character
  too, intake stops with exit code 3 before it changes anything.
- Case integrity: every command takes the lock of the case before it reads `case.json` and keeps it until it ends,
  so a command never works on a manifest read while another command was still writing. A command that changes the
  case checks first that the audit log exists, holds an entry and ends with a whole entry and a line break, and
  that its last line passes the checks `verify` applies to every line (a last line with only a `seq`, a `hash` and
  the current checkpoint is refused with its line number and reason), and stops before it changes anything when it
  does not. A line of the audit log that is valid JSON but not an entry,
  or not valid UTF-8, is an error with its line number in every command that reads it, and `verify` reports it and
  goes on.
  `verify` reports a log without its final line break and an intake entry whose files the manifest no longer lists.
- `verify` reads every activity export and Stats API file again and compares the records, the rejected records
  and the statistics values with the store, so a stored record or value changed together with its hash and its
  derived columns is reported.
- Interruptions: Ctrl-C has the same handler as SIGTERM and SIGHUP, and an interruption that DuckDB reports as an
  error of its own ends the command with exit code 130 (129, 143). A zip member whose read is interrupted is no
  longer recorded as not parsed. The note for a zip already in the case counts the members that are still not
  parsed. An interrupted or failed intake removes its temporary working copies under `analysis/valkyrie/work/`
  again after the reader that made them, so none is left when the reader's own cleanup did not run.
- Privacy: a recipient address with a quoted local part (`"first last"@domain`) is read without its quotes, its
  names are in the recipient name set, and the address is masked whole; a recipient value without a local part
  gives no address key, so `<role>@domain` placeholders at that domain no longer refuse a report.
- Privacy at intake: a JSON key that looks like data (an e-mail address in any written form, an IP address, a long
  number, a date) is shown as `key N (not shown: ...)` in `case.json`, the manifest copies, the intake output and
  `sendgrid inspect`, and `--map` refuses it; a `--map` error on a file without a header no longer copies its
  first line; an API error body in a Stats file is shown with addresses as `<email>`; the values of `--request`,
  `--on-behalf-of`, `--webhook-id`, `--snapshot` and `--records-key` are recorded in the audit log with addresses
  as `<email>`.
- Privacy: a SendGrid API key value (`SG.`, the key ID, `.`, the secret) in evidence text reads `<api key>`
  wherever text is masked (subjects, reasons, names from a configuration snapshot, text given at intake). `intake`
  refuses a file whose path holds an e-mail address or a key value, since `case.json` and the audit log record
  evidence paths as they are; a zip member's name is recorded with such text masked.
- `evidence annotate --collected-utc` on an account configuration file prints a note, in the words of the intake
  refusal, when the time lies more than one hour from the other files of its snapshot label.
- Reports: a day for which the statistics state 0 processed messages while the evidence holds sends is listed in
  section 1 and needs attention. The shareable report names the full report's sections where a shared finding
  refers to them. An earliest send without an originating IP reads `n/a (not in this record)`.
- Intake: a JSON number cut by the end of a 1 MiB chunk is read whole; JSON Lines whose first record holds an array
  of objects is read as records; a Stats `.gz` file is read through `--max-uncompressed-gb` and the ratio limit;
  `--max-uncompressed-gb` takes a finite number above 0; a file name that is not valid UTF-8 is refused before
  anything changes; a zip of folders or macOS stubs only leaves no extraction directory; a zip member with a name
  of up to 255 characters is read; names without ASCII letters or digits are not reported as repeated column
  names; `sendgrid inspect` names `--encoding utf-16` for a file with a UTF-16 byte order mark.
- `case repair` reports and records the removal of an evidence directory that was listed but not recorded, and a
  `case.json` whose text differs from the recorded version. A `case.json` whose values have the wrong kind (a
  number for a path, a string for a list) is refused with the reason by every command.

- Reports: an `originating_ip` or `outbound_ip` value that is not a plain IP address (also an Email Logs message
  detail's client IP, which is the `originating_ip` of its events), every `outbound_ip_type` value and a value of
  the event column that is not a SendGrid event name are shown in the full report through the privacy module:
  e-mail-like text in every form the Privacy section lists, and recipient addresses, become `<email>`, recipient
  names are masked, and a value that would still show a recipient address, as it is or cut to a length a report
  shows text at, reads `<withheld: holds a recipient address>`. Before, forms such as `name<at>domain<dot>example`
  or `name&commat;domain` were printed as written, and an event name, an originating IP or an outbound IP that
  held a recipient address made the privacy gate refuse both reports (through `events.csv`, `originating_ips.csv`
  or `outbound_ips.csv`). Every length at which the reports cut text is checked (10 to 1,500 characters; it was
  60, 80, 120 and 200).
- Reports: a configuration snapshot's label and the subuser a snapshot was made on behalf of are shown in every
  part of the full report (the account configuration, the Event Webhook part that names the snapshot whose settings
  or key it uses, section 1) as text given at intake: e-mail-like text reads `<email>`, and two labels that would
  read the same are numbered. Before, the account configuration tables showed a label as given, and one that held
  a recipient address made the privacy gate refuse both reports.
- Section 4 no longer says the timestamps spread over more than 400 days when the case holds no activity record or
  none with a usable timestamp.
- An activity export in JSON Lines with a long run of empty lines is read without a step per empty line.
- `--encoding utf-16` refuses a file that is not UTF-16 with "not UTF-16" instead of failing with UnicodeError.
- A `--requested-start`, `--requested-end` or `--collected-utc` whose time in UTC is before `0001-01-01T00:00:00Z`
  or after `9999-12-31T23:59:00Z` is refused (exit code 3) instead of stopping with an unexpected error.
- A JSON member of a zip is recognized by its first character after any amount of white space, and `sendgrid
  inspect` tells JSON from CSV the same way.
- A column left out with `--map COLUMN=-` no longer hides another column whose name normalizes to the same alias,
  and a repeated column name is stored under a key that no other column has.

- Enrichment in the JSON report and the CSV tables is labeled: `targeting.enrichment` has `label`
  (`model-generated, unverified`) and `note`, and every row of `enriched_domains.csv`, `enriched_campaigns.csv`,
  `sectors.csv` and `intents.csv` (and of those tables in the JSON) has a `source` column (`model-generated,
  unverified`, `offline classification` or `none (not enriched)`).
- `sendgrid enrich-run` writes its answer files in `filled/` with text a spreadsheet would read as a formula
  neutralized (a leading apostrophe), as every other CSV output; the answers are imported and stored that way.
- `verify` compares stored enrichment answers exactly: `import.json` records the SHA-256 of the answers as stored
  (`stored_sha256`), so an added apostrophe, a control character or a line break in the store is reported.
- An interrupted `sendgrid enrich-run` printed no way to import the answers it had written, and the guide said they
  were imported. It now prints the `enrich-import ... --files ...` command; the guide says what happens.
- A note, filter or other evidence detail naming a recipient address as `name at domain` refused every later report,
  also after the note was corrected (the annotation history keeps the old value). Such text is now shown with the
  address as `<email>`, or as `<withheld: holds a recipient address>` when it cannot be replaced, and section 1 names
  the evidence and field. A value whose address parts are split by a line break, a control character or an
  invisible format character (a soft hyphen, U+202E), which the Markdown report shows as spaces and the JSON report
  as escapes, refused the report and stayed in its JSON; it is now withheld the same way. So is a value the Markdown
  report cuts to its shown length (a file name at 60 characters, an export filter at 80 or 200) right after a
  recipient's domain, which refused the report.
- `sendgrid enrich-run` and `enrich-import` replace a lone surrogate in an answer (which JSON can carry but a UTF-8
  file cannot) with U+FFFD instead of failing.
- `sendgrid enrich-run` and `enrich-import` remove invisible and format characters from an answer value, as the
  privacy gate does when it reads text, instead of turning them into spaces, so a recipient name written with a soft
  hyphen or a zero-width space inside is masked as the name instead of being stored as two words.
- With `--no-recipient-column`, the `enrich-run` refusal of a hosted endpoint without `--allow-external` says that
  recipient masking is off for that evidence, so the questions can hold recipient addresses and names (it said "no
  recipient addresses"), and the `enrich-import` command printed after an interrupted or failed run carries the
  option. Every `enrich-run` transcript record then holds `recipient_masking` and
  `evidence_without_recipient_column`, and the audit log entries of `enrich-run` and `enrich-import` and the
  import's `import.json` hold a `privacy` block (the recipient addresses checked, the evidence without a recipient
  column, and whether recipient masking was `on`, `off` or `partial`). Without the option, the refusals of
  `enrich-export`, `enrich-run` and `enrich-import` say what did not happen (the export was not written, nothing was
  sent, nothing was imported) and which outputs say that masking was off.
- **SendGrid intake** maps recipient columns named `recipient_email` (`Recipient Email`), `email_address`,
  `to_address`, `recipient_address`, `to_email_address`, `recipient_email_address` and `rcpt` to `email`, so an
  export using one of those headers keeps its recipients in the analysis and in the privacy name set.
- **SendGrid report**: an originating IP whose records all have an empty `api_key_id` shows API keys `empty`
  (an empty cell and `api_key_id_values` = `empty in every record` in `originating_ips.csv`), not 0; when the
  column is empty in every record, the API key section says so instead of "None in the evidence". The section 8.2
  column that counts the domains folded into an organization is named Domains (it was Subdomains, although it
  includes the organization domain). Section 13 describes the series span rule the code uses (the 400-day stretch
  holding the most records, not "the middle 99%").
- **SendGrid de-duplication across exports**: copies of one event are matched on message ID, event, recipient and
  time to the second, and on the other fields any export has where both copies fill them, so a field one export
  leaves empty and another fills (`api_key_id` in a console export and a support bulk export) no longer keeps both
  copies and doubles the counts in the overlap. This also applies to exports with the same column layout, which were
  matched only when identical in every column. Copies that hold different values in a field both fill are still
  counted twice; section 1 says how many and that counts can be too high by up to that number.
- **SendGrid merged records**: the record analyzed for copies matched across exports kept only the fields of the
  copy intaken first, so a console export intaken before a support export hid the API key of the sends they share
  (section 5 then read the key as absent or with a fraction of its sends) and an empty `reason` hid the console
  export's. Each field is now taken from the copy that fills it, and the copy kept for citation is chosen by content
  (finest timestamp, most filled fields, lowest file SHA-256), so every count and the whole report JSON, apart from
  evidence numbers, times and hashes, are the same whatever order the exports were intaken in.
- **SendGrid exports without a message ID column**: such an export switched every export to matching only records
  identical in every column, and overlapping copies were counted twice without a warning in section 1. Matching is
  now decided per export: a record of an export without the column takes the message ID of the copies in another
  export with the same event, recipient and second whose other fields agree, when they name one message, and is
  matched with them. Only exports without an event or a recipient column are matched on identical records alone.
  Copies that cannot be matched safely are listed in `cross_file.unmatched_copies`, in section 3 and, as an
  attention item, in section 1 with the exports, the time and how many records too many the counts can hold
  (`cross_file.possible_double_count`).
- **SendGrid seconds rounded instead of truncated**: a copy timed to the whole second (for example re-saved with a
  seconds-only format, which rounds) was not matched with a copy holding milliseconds in the second before. Whether
  an export timed to the whole second (or to the minute, hour or day) truncates or rounds is now told from its copies
  in exports with finer times, and its records are paired one to one, in time order, with the finer copies their
  times stand for, so two events of one message less than a second apart that round to consecutive seconds are each
  matched with their own copy. `cross_file.dedup.exports` gives what was found for each export. Copies whose times
  can stand for the same instant but that could not be paired one to one (an export that rounds and one that
  truncates, with no finer copy) are counted in section 1, per message, event and recipient, also when one of them
  was paired with a wrong partner. The check compares records within a few seconds of each other, so it no longer
  slows down with the number of records of one address.
- **SendGrid capped export coverage**: an export cut off by the cap at its end covered time up to the end of its last
  send's second, past its last record, so that second (and a minute ending in it) read as completely covered and a
  Stats day as `exact`. The covered time now ends at the last record, that instant excluded, and one cut off at its
  start begins just after its first record. A Stats day with sends outside the time the exports cover reads as a
  lower bound.
- **SendGrid earliest sends**: copies of one send kept apart because they hold different values share a timestamp.
  Among them, the earliest sends (section 9 and `earliest_sends.csv`), `earliest_recipients.csv`, the first record
  of each recipient in `recipients.csv` and `clicked.csv`, and the record a message's subject and sender are read
  from were ordered by evidence number, which follows the intake order. They are now ordered by record ID.
- **SendGrid timeline and statistics coverage**: the hourly, daily and minute series carry a `coverage` column
  (`covered`, `partly`, `not covered`, `not covered, has records`), from the time each export covers: its requested
  window, cut at the last or first record of an export at the cap whose missing part is one end, or otherwise the span
  of its sends. Records outside that time, such as opens and clicks the day after the sends or a single stray record,
  never make it covered. A period no export covers, such as the 23 hours after a capped export's last record, reads
  `n/a` (empty in the CSV, `null` in the JSON) instead of 0; one that holds records reads `not covered, has records`,
  with `n/a` for every count of 0 and lower bounds for the others; and the counts of a partly covered period are
  marked as lower bounds. In the comparison with the Stats API, a day no export covers and without sends reads `not
  covered` and `n/a` instead of "the exports hold 0 (0.0%)", also when it holds late opens or clicks; every day states
  how many of its minutes the covered intervals take up and in how many of them the exports hold sends ("have send
  events in N of them"); section 1 gives that number for a day covered only in part; and a day covered in part by a
  capped export whose missing records cannot be placed reads as a lower bound.
- **SendGrid zip members that are not exports**: during an activity intake a member named as a document (`.md`,
  `.pdf`, `.html`, `.docx`, `.xlsx` ...), and one not named `.csv`, `.tsv` or `.psv` (such as `README.txt`) whose
  first line names no export column with any of the delimiters `,`, tab, `;` and `|`, is recorded as "not a CSV"
  without quoting its text. A member whose first line names export columns only at another delimiter or only when
  read as UTF-16 (an export saved with tabs or `;`, or by Excel as "Unicode Text") is recorded as "another
  delimiter" with the `--delimiter` and `--encoding` options that read it. A "no timestamp column found" message
  lists header cells only when one of them names a recognized column or a `--map` column.
  `evidence annotate CASE N --acknowledge-not-parsed` (withdrawn with `--no-acknowledge-not-parsed`) records that a
  member is not needed, so later reports list it as information and no longer exit 1 for it. A zip member retried by
  a later intake keeps its annotations.
- **Installer**: registers the MCP server in `.mcp.json` and passes `VALKYRIE_CASE_DIR` and
  `VALKYRIE_EVIDENCE_PATH` to it; writes hooks in Claude Code's documented schema; installs with `git clone`, so
  running it again updates an install safely; makes `/investigate` discoverable through `.claude/skills/`; accepts
  analyzeMFT 3.x (`analyzemft`) as well as 2.x.
- **MCP audit log** (`logs/tool-execution.jsonl`): entries are hash-chained. Runs that time out or whose binary is
  missing are logged with `exit_code: null` and an error. A tool call fails when its entry cannot be written. Raw
  output is kept under `logs/raw/` (the first 50 MB, marked `truncated` beyond that) and is never written inside
  evidence or through a link.
- **Silent false negatives** in the host-forensics tools:
  - `list_files` honors `path`, accepts Windows-style paths and flags reallocated entries; a listing cut off at the
    output cap is an error when filtering by `path`;
  - YARA errors, FLOSS failures and failed UTF-16LE string passes are reported, not returned as empty results;
  - MFT and timeline filters run before truncation; date filters that match nothing return nothing; string
    categories cover all strings, de-duplicated with totals;
  - the version-number filter in `extract_strings` keeps IP addresses.
- **Registry** (`get_registry_key`, `check_persistence`): reads RECmd's JSON output and decides success from it;
  separates "key absent" from an error, with `absence_reliable` false when the answer cannot be trusted (missing
  parent key, dirty hive without its transaction logs); rejects key paths that cannot exist offline; resolves the
  current control set; `check_persistence` fails instead of reporting "no persistence" when no key could be read.
- **Memory analysis**: uses Volatility 3's JSON renderer and its current `windows.malware.*` plugin paths, never
  falls back to `vol.py`, and `dump_process_memory` reports the files it created with their SHA-256.
- **Timeline generation**: runs log2timeline unattended over all partitions and volumes; reuses a plaso store only
  when it was built from the same input and completed; applies date ranges as inclusive whole UTC days; accepts the
  pip and Debian binary names.
- **MFT parsing** (`extract_mft`): refuses input without the `FILE` signature; decides MFTECmd's success from its
  CSV; reports analyzeMFT read failures that it otherwise prints only as warnings.

### Security

- Vulnerabilities are reported through GitHub private vulnerability reporting instead of by email (`SECURITY.md`
  and the issue template's security link).

- The `--filter` and `--note` of `intake` and `evidence annotate` are recorded with their e-mail addresses masked
  (`<email>`) in `case.json`, as `--part-of` is, and in the audit log's command line, for every source type; a value
  without an address is recorded as given.
- Every DuckDB connection has external access off, no automatic install or load of extensions, no community
  extensions, and its configuration locked once it is set. Commands that only read the store (`verify`, the
  reports, `show`, `sendgrid enrich-export`, `sendgrid recipients`) open it read-only. SQL can read only the files
  intake was given and the activity exports `verify` reads again, and write only in intake's working and
  extraction folders and `verify`'s own temporary folder. The restricted files of `sendgrid recipients` are written
  by valkyrie-ir itself, each path checked by the evidence write guard, with the bytes DuckDB wrote before.
- Intake refuses a `.gz` file, given on its own or as a zip member, that decompresses to more than
  `--max-uncompressed-gb` (default 200) or to more than 1,000 times its compressed size. A `.gz` zip member over
  these limits refuses the zip.
- A zip member's name is escaped in its path (`ZIP!NAME`) wherever intake, `case.json` and the report give it, and
  column and key names from the evidence are escaped in intake messages and `sendgrid inspect`, so control
  characters and terminal escape sequences are not printed raw.

- The privacy gate also finds a recipient address at the end of a longer local part after `%`, `=`, `/`, `?`, `~`
  or `#`, or after a percent-encoded byte (`fe80::4%jo@domain`). In From domains and link hosts, in both reports, a
  label (or up to 4 labels) holding an e-mail-like address in hex or base64, in any letter case, is shown as
  `<email>`. Values of the originating IP column that are not
  plain IP addresses are shown with e-mail-like text replaced (`fe80::<email>`) in the full report. In From domains
  and link hosts, a piece of a recipient's local part without letters (`2` of `anna-2`) no longer masks a label.
- `sendgrid enrich-run` refuses a `--base-url` with a user name, password, query or fragment, or one that holds the
  API key or a credential, before anything is sent or recorded, without showing it.
- The `enrich-run` reply check also finds a secret that is percent-, HTML-, JSON-, hex- or base64-encoded, reversed,
  broken up by other characters or split across answers (12 letters and digits in a row of it).
- `enrich-run` retries never quote a key or value the model wrote, and `enrich-import` problems never show a value
  that holds a recipient address. The transcript reads the model's answers decoded: JSON-escaped addresses and names
  are masked, and a reply whose decoded answers hold a recipient address that cannot be replaced is withheld whole.
- The `enrich-run` transcript also reads the model's text with its text parts joined. A recipient name or address
  split across parts, in text before or after the answers' JSON, in a reply without any JSON, or in the start of a
  reply over 256K characters, is no longer kept readable: the whole response is withheld (`response_withheld`).
  Neither is a recipient name or address with a control character or a line break inside it (`Karin<DEL>Moreno`,
  `karin<line break>.moreno at ...`), which the answer check reads with a space there and masks or refuses: the
  transcript also reads everything it keeps that way and withholds the whole response when that reading still shows
  a recipient name or address. Of a response over 256K characters, only the part its kept start comes from (at
  least its first 128K characters) is cleaned and checked, and the start is taken from it as cleaned and checked
  again where it is cut; the answers' values are read in full for a recipient address that cannot be replaced.
- **Host-forensics MCP server:** every tool call is refused unless `VALKYRIE_CASE_DIR` is an absolute, existing
  directory outside the evidence, `VALKYRIE_EVIDENCE_PATH` holds one or more absolute, existing paths, and the
  case's audit log can be opened for appending; the error names the variable. Volatility 3 runs with `--offline`,
  so it never downloads symbol tables, and its logged warnings and errors are returned (`volatility_messages`);
  timeliner names each sub-plugin that failed and marks the timeline incomplete. MFTECmd's arguments get the same
  checks as RECmd's. Volatility 3 plugin names follow the current `windows.malware.*` layout.
- **PostToolUse hook:** every path in `VALKYRIE_EVIDENCE_PATH` (separated by `:`) is protected, as in the server
  and the PreToolUse hook.
- **PostToolUse hook** (`.claude/hooks/post_tool_use.py`): tool input is handled as JSON data, so crafted
  input cannot execute code. Entries are ASCII-only and hash-chained in `logs/claude-tool-calls.jsonl`, written
  under a lock; a failed write is reported, not dropped; writes through a symlink or hard link are refused.
  `PostToolUseFailure` and `PermissionDenied` events are logged. `--verify`, `--head` and `--expect-head` check the
  chain.
- **PreToolUse hook** (`.claude/hooks/pre_tool_use.py`): covers Bash, Write, Edit, MultiEdit and NotebookEdit with
  Claude Code's `permissionDecision` contract. It never answers "allow". It answers "ask" on an internal error and on
  any command it cannot parse; when its 5-second budget runs out, it answers with the strongest decision found so far,
  or "ask". A quote-aware lexer handles compound commands, here-documents, variable and command substitution,
  redirections, `find -exec`, compressor and extractor modes and mount options. It is defense in depth, not a
  boundary.
- `extract_file` accepts plain file names only, checks the final path and never overwrites a file.
- `check_write_path` resolves symlinks and compares paths by component, so `evidence2/` does not match
  `evidence/`.
- `generate_timeline` and `extract_mft` check every output file and create files with `O_NOFOLLOW`.
- Volatility arguments that write files are blocked, including abbreviations; each plugin accepts only its own
  allowlisted arguments; each run gets a fresh output directory.
- `safe_subprocess` does not pass the MCP server's stdin to tools.
- RECmd and MFTECmd receive option values attached to their options and absolute paths, so an argument starting with
  `@` cannot be read as a response file that adds output options.
- The `/investigate` skill's `allowed-tools` do not pre-approve `Bash` or `Write`.
- The installer does not pre-approve commands that can write files and does not overwrite
  `~/.claude/settings.local.json`. It adds `Edit` deny rules for evidence paths and their resolved real paths.

### Removed

- The ISF symbol "auto-resolution" setting, an environment variable Volatility 3 never reads.
- The text parsers for Volatility output and their hand-written fixtures.
- Output quotas and expected-answer hints in the `/investigate` skill prompts.
- Planning and archive documents under `docs/`. The roadmap is in `docs/roadmap.md`, and the SendGrid source
  reference in `docs/reference/sendgrid-evidence-sources.md`.

## [0.1.0] - 2026-06-01

First version: the host-forensics MCP server, the `/investigate` skill and the hooks. Not published as a package or
tagged release.
