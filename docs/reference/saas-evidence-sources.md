# SaaS evidence sources

When an incident runs through a SaaS platform, the evidence is whatever the vendor keeps, for as long as it keeps it,
in whatever shape its exports allow. Each platform table gives whether its logs name the credential and the client
IP behind each event, which plan the audit log needs, how long data is kept, the export caps and quotas, and the traps
that lose evidence without an error. Figures reflect vendor API specifications, SDKs and documentation as of October
2026. Plans and limits change; confirm a figure with the vendor before a conclusion depends on it.

Of these platforms, `valkyrie-ir` parses SendGrid. For the others, collect and hash the evidence now: retention does
not wait for parser support. See [What valkyrie-ir parses](#what-valkyrie-ir-parses).

## First steps

1. **Pull the most perishable sources first.** Some expire within days: Salesforce's free Event Log Files and Mailgun
   Free-plan logs after 1 day†, SendGrid Activity after 3 to 30 days†, GitHub Git events after 7 days, Stripe events
   after 30 days, and Twilio Monitor events after 30 days (longer on paid editions†).
2. **Revoke the abused credential first, then snapshot inventories** (keys, apps, webhooks, subaccounts and senders)
   before any wider revocation, where that does not delay containment.
3. **Open a vendor support ticket the same day** for a preservation hold. See
   [Vendor-held evidence](#vendor-held-evidence-what-to-ask-support-for).
4. **Record, for every export:** the requested window, every scope and filter, the row count and the SHA-256 of the
   file at download.
5. **Check every export for truncation** before you read it: row count against the cap, first and last timestamps
   against the requested window. See [Caps, windows and quotas](#caps-windows-and-quotas-lose-data-silently).

## How to read the tables

Each platform has one row. The columns are:

- **Credential per event**: whether a record names the key, token or app that acted. The level comes first in bold
  (see [Credential attribution levels](#credential-attribution-levels)), then the field.
- **Client IP per event**: whether a record carries the IP address of the client that made the request. Some fields
  named `ip` hold someone else's address; the cell says so.
- **Audit log and plan**: the control-plane log (logins, key and configuration changes) and the plan or add-on it
  needs.
- **Retention**: how long the vendor keeps each source.
- **Export caps and quotas**: row caps, window limits, page sizes and request quotas.
- **Traps**: what loses or misleads without an error, and features that must be enabled before an incident.

### Credential attribution levels

| Level | The record shows | What you can conclude |
|---|---|---|
| **Exact** | The key or token that made each call | Which credential acted, event by event |
| **App** | The app or integration that acted, not which of its tokens | Which integration acted. Telling two tokens of one app apart needs other evidence |
| **Lifecycle** | When keys were created, rotated or deleted, not when they were used | Use can only be inferred from time, IP and user agent: always a heuristic |
| **Aggregates** | Per-key counts in time buckets (requests, tokens, cost) | Volume per key per bucket, not which request |
| **None** | No credential field | Attribution stops at the account, subaccount or user |
| **Empty column** | A credential field that exists but is empty for the events you hold | Nothing yet. Count how often the field is filled per event type, and ask the vendor |

Most platforms mix levels across their sources: a control-plane audit log can be exact while the data-plane records
carry nothing. A join from a leaked secret to a key ID through a partial hint (a redacted value, the last eight
characters) is always heuristic; a join through a full hash or the key ID itself is exact.

### Markers

- **†** *to be confirmed.* The figure comes from a search-result excerpt, a community post, a third-party page or a
  collector's sample rather than the vendor's own specification or full documentation, or the sources disagree.
  Confirm it with the vendor before you rely on it. Where sources disagree, both values are given.
- **unknown**: no source establishes it.
- Unmarked figures come from vendor API specifications, vendor SDKs or the full text of vendor documentation.

## Sending platforms (email and SMS)

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **SendGrid** | **Exact** when filled: Activity CSV `api_key_id`, Email Logs `api_key_id`. Filled per event type†; can be **empty** in every row of an export (unconfirmed) | Activity `originating_ip`; Email Logs `received` event `client_ip` | No customer audit-log endpoint in the API specification. Support says audit logs need higher-tier plans† | Activity: 3 days (Essentials)†, 7 (Pro, Premier)†, 30 with the history add-on†. Email Logs: 30 days† | Activity CSV: 1,000,000 events per export; API export 1 per 12 hours†. Email Logs: 1,000 per page, no cursor | Which end a capped export keeps is unsettled: SendGrid says the newest†; a capped export can keep the oldest instead (unconfirmed). The console can refuse exports after repeated attempts (unconfirmed). Rows are events, not messages. Full detail: [SendGrid evidence sources](sendgrid-evidence-sources.md) |
| **Twilio** | **None** on messages, calls, usage and Verify records. Monitor events name a user (`US…`) or the account (`AC…`), never the API key (`SK…`): **lifecycle** only. The finest boundary is the subaccount | Monitor `source_ip_address` for web and API actions. None on messages | Monitor Events, all accounts | Monitor: 30 days; 13 months or 400 days on paid editions† (sources disagree). Messages: 13 months (400 days) by default†, configurable from 7 to 400 days†. Debugger alerts: 30 days | List pages: 1,000 at most. BulkExport cannot cover the last 2 UTC days; its files stay downloadable 7 days†. Combining Monitor filters reportedly fails† | `IncludeSubaccounts` defaults to true on usage records. Messages can be redacted at send time (`ContentRetention`, `AddressRetention`). Deleting a message or call is permanent. Monitor events are not in BulkExport. SMS-pumping protection settings have no API: capture the console |
| **Mailgun** | **Exact** for API sends: `api-key-id` on accepted events†. SMTP sends: unknown | unknown | No admin audit log documented† | By plan: 1 day on Free†; one third-party table gives 1, 5 or 30 days by plan† | Console CSV export: 1,000 logs†. Events API: 300 per page† | EU and US regions are stored separately†: the wrong region returns nothing. The Logs API needs `include_subaccounts`. The console warns at the export cap but the file carries no marker |
| **Postmark** | unknown. A Server API token is scoped to one server, so attribution may stop at the server and message stream | unknown | unknown | Messages and events: 45 days by default; the Retention Add-on sets 7 to 365 days on paid plans, from then on only†. Statistics and suppressions: indefinitely† | Searches return `TotalCount`: compare it with the rows you received | Customers can turn off storing message content†. Retention reverts to 45 days on a downgrade to the free plan†. Suppression lists hold a long-lived recipient list |
| **Mailchimp Transactional** (Mandrill) | **None** in the activity export (`activity.csv` has no key column). Message search can filter by API key | None found. Mailchimp account logins may show only in notification emails† | None found | Content 30 days†, bounce details 90 days†, activity metadata 30 days†; aggregate statistics indefinitely† | Message search: 20 calls a minute | A search without dates silently covers only the last 7 days. Deleting a subaccount removes its statistics. Mailchimp Marketing (audiences) is a separate product with no audit-log or login-history endpoint |
| **Brevo** | **None** on transactional events: attribution stops at the account or sub-account. The organization activity log names the console user | Transactional `ip` is the **recipient's** open or click IP (a mail privacy proxy's on `loadedByProxy` events), not the sender's. Activity log: `user_ip` for console actions | Organization activity log: in the UI 90 days on all plans, 12 months on Enterprise† (sources disagree); API Enterprise only | Transactional logs: no time limit under 10 million events unless a retention rule is set†; above that, 24 months†. SMS logs: 1 to 60 months, selectable† | Transactional query: 90 days at most, last 30 days by default. Activity API: one month per query. Webhook history export: Enterprise | Shortening a retention rule deletes older logs retroactively†. Sending with an API key does not appear in the activity log |
| **Amazon SES** | **Exact** per API call in CloudTrail (`userIdentity.accessKeyId`). Per message only through event publishing (`ses:caller-identity` tag†) | CloudTrail `sourceIPAddress`; `ses:source-ip` tag in event publishing† | CloudTrail management events, every account | CloudTrail Event history: 90 days of management events. Trails and event-publishing destinations: the customer's storage. Send statistics: 2 weeks at 15-minute points | Message Insights export: 10,000 rows; its download URL expires 5 minutes after it is issued. Export and statistics calls: 1 a second | Send calls are CloudTrail data events: opt-in, charged, not in Event history†. SMTP sends never reach CloudTrail†. Event publishing must exist before the incident and be attached to the configuration set the sender used |

**Where to get it**

- **SendGrid**: Activity CSV from the console or `POST /v3/messages/download`; Email Logs `POST /v3/logs`; Stats
  `GET /v3/stats`; bulk export through support. All paths and the support checklist:
  [SendGrid evidence sources](sendgrid-evidence-sources.md).
- **Twilio**: Monitor `GET https://monitor.twilio.com/v1/Events`; messages and calls through the 2010-04-01 API or
  BulkExport day files and custom jobs; usage `Usage/Records` (set `IncludeSubaccounts` explicitly); Verify
  `GET https://verify.twilio.com/v2/Attempts` and `/Attempts/Summary` for SMS pumping. Sources:
  [Monitor events](https://www.twilio.com/docs/usage/monitor-events),
  [message storage](https://support.twilio.com/hc/en-us/articles/223181008-Twilio-SMS-message-and-traffic-storage),
  [BulkExport](https://www.twilio.com/docs/usage/bulkexport), specification
  [`twilio/twilio-oai`](https://github.com/twilio/twilio-oai).
- **Mailgun**: Events `GET /v3/{domain}/events`; Logs `POST /v1/analytics/logs`; metrics
  `POST /v1/analytics/metrics` for reconciliation; console Logs export. Sources:
  [events](https://documentation.mailgun.com/docs/mailgun/user-manual/events/events),
  [webhook payloads](https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-payloads),
  [Free plan](https://help.mailgun.com/hc/en-us/articles/203068914-What-does-the-Free-plan-offer),
  [Logs export](https://help.mailgun.com/hc/en-us/articles/32010244893211-Logs).
- **Postmark**: `GET /messages/outbound` and `/messages/outbound/{id}/details`, `GET /bounces`, statistics
  `GET /stats/outbound`. Sources:
  [message storage](https://postmarkapp.com/support/article/how-long-are-inbound-and-outbound-messages-stored-in-activity),
  [Retention Add-on](https://postmarkapp.com/support/article/how-does-the-retention-add-on-work).
- **Mailchimp Transactional**: `POST https://mandrillapp.com/api/1.3/messages/search` (always pass dates),
  `/messages/search-time-series`, `/exports/activity`; configuration from `/users`, `/subaccounts`, `/webhooks`.
  Source: [activity reports](https://mailchimp.com/developer/transactional/docs/activity-reports/).
- **Brevo**: `GET /v3/smtp/statistics/events`; activity log `GET /v3/organization/activities`; aggregates
  `/v3/smtp/statistics/aggregatedReport`. Sources:
  [transactional logs](https://help.brevo.com/hc/en-us/articles/4415743225746),
  [retention rules](https://help.brevo.com/hc/en-us/articles/360021533839),
  [SMS logs](https://help.brevo.com/hc/en-us/articles/4445508727698),
  [account activity logs](https://help.brevo.com/hc/en-us/articles/33135225696914-View-your-account-activity-logs),
  [activity log API](https://developers.brevo.com/docs/user-activity-logs).
- **Amazon SES**: CloudTrail (Event history or a trail); event-publishing destinations (Firehose, CloudWatch, SNS,
  EventBridge); SESv2 `CreateExportJob` for Message Insights; `GetSendStatistics`. Source:
  [SES and CloudTrail](https://docs.aws.amazon.com/ses/latest/DeveloperGuide/logging-using-cloudtrail.html).
- **For any sending domain**: DMARC aggregate reports from the domain's `rua` mailbox give a per-day, per-source-IP
  count that no vendor cap limits, for mail that used the customer's own From domain, if the `rua` address was
  published before the incident.

## CRM and business platforms

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **Salesforce** | **App**: `CONNECTED_APP_ID` and `CONNECTED_APP_NAME` (Event Log Files), `Application` (real-time `LoginEvent`); the token is not named. `LOGIN_KEY` joins a login to its activity | `CLIENT_IP` (Event Log Files), `SOURCE_IP` (real-time events), LoginHistory | LoginHistory and Setup Audit Trail on all editions. Most Event Log File types need Shield or the Event Monitoring add-on; without it a few free types (4, 7 or 8, by source†) | LoginHistory: 6 months†. Setup Audit Trail: 180 days†. Free Event Log File types: 1 day†; with the add-on, 1 year by default (older documents say 30 days)†. Event Log Objects: 30 days, 15 days per query†. Real-time streams: about 3 days; real-time storage: 6 months† | LoginHistory UI shows 20,000 rows, the download covers 6 months†. Setup Audit Trail UI shows 20 entries, the download covers 180 days†. Hourly files arrive 3 to 6 hours late† | No file is generated for a day or hour with no events†, so a missing file is ambiguous. Real-time storage records only from when it was enabled, per event type†. In Event Log File `LoginAs` rows, `DELEGATED_USER_*` is the admin and `USER_ID` the impersonated user. The same app name appears as `Application`, `CONNECTED_APP_NAME` or `connected_app_name` |
| **HubSpot** | **Lifecycle**: private-app tokens, service keys, personal access keys and SMTP tokens appear in security activity. Writes carry a source (`sourceId`) in property history | Login and security activity `ipAddress`; not in the audit log | Login and security history in the UI on Starter and above†; audit-log API Enterprise† | UI views: 30 days†. Login CSV: 30 or 90 days (sources disagree)†. API retention: unknown. Daily API usage: current day only | Login and security endpoints (v3): 200 per page. The last page has no `paging.next.after` | Security activity takes epoch integers, the audit log ISO 8601 times. The audit log records only HubSpot-user actions. API reads leave no record. Capture daily usage on the day |
| **Zendesk** | **Lifecycle**: API tokens appear in the audit log (`source_type` `api_token`) | Audit log `ip_address`† | Audit log: Enterprise†. Access logs (who viewed tickets, users and searches): Enterprise plus the Advanced Data Privacy and Protection add-on | Audit log: "indefinitely"†. Access logs: 90 days† | unknown | Access logs exist only once turned on, and cover agents and admins, not end users†. Listing all ticket audits leaves out archived tickets. Anonymous ticket creation can be abused as an email relay |
| **ServiceNow** | unknown | Transaction log shows an IP address† | Platform tables: transaction log (`syslog_transaction`), login events (`sysevent`), record changes (`sys_audit`) | Set by table rotation; about 56 days for syslog in one older answer†. Otherwise unknown | List export: 10,000 rows by default, configurable through `glide.*.export.limit`; Excel stops at 500,000 cells† | An export at the limit returns the first N rows. The UI warns, but the file carries no marker: treat a row count equal to the limit as truncated. Background transactions are logged only above 1,000 ms†. `sys_audit` records changes, not reads |
| **DocuSign** | **Exact**: Monitor `integratorKey` (the integration key) and `userId` per event | Monitor `ipAddress`; envelope sender `ipAddress` | Monitor: paid add-on† | Monitor: unknown. Envelope search without `from_date` leaves out envelopes older than 2 years | Monitor: 2,000 records a call†. Envelope list: 1,000 a call. API request logging: 50 entries, then it turns itself off | A short Monitor page does not mean the end of the data†. `from_date` without an offset is read in the server's time zone. `billing_charges` is a current snapshot, not a time series. Invoice fraud from attacker-owned accounts leaves nothing in the victim's account |

**Where to get it**

- **Salesforce**: Event Log Files by SOQL on `EventLogFile`, then download each file; LoginHistory and Setup Audit
  Trail from Setup (Download); real-time storage objects (`LoginEvent`, `ApiEvent`, `ReportEvent`,
  `BulkApiResultEvent`) by SOQL; `UniqueQuery` files give the full SOQL text. Sources:
  [Event Log Files](https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/using_resources_event_log_files.htm),
  [Google Threat Intelligence hardening and logging guide](https://cloud.google.com/blog/topics/threat-intelligence/unc6040-proactive-hardening-recommendations),
  [Datadog Security Labs field guide](https://securitylabs.datadoghq.com/articles/mapping-out-your-unknown-threat-hunters-guide-to-salesforce/).
- **HubSpot**: `GET /account-info/2026-09/activity/audit-logs`, `/activity/login`, `/activity/security`,
  `/api-usage/daily/private-apps`; UI export under Settings. Specification:
  [`HubSpot/HubSpot-public-api-spec-collection`](https://github.com/HubSpot/HubSpot-public-api-spec-collection).
- **Zendesk**: `GET /api/v2/audit_logs`; `GET /api/v2/access_logs` with `filter[start]` and `filter[end]`; ticket
  audits and incremental ticket export for per-ticket history. Sources: Zendesk help articles 4408828001434 (audit
  log), 6119316155930 and 6066010357530 (access log).
- **ServiceNow**: list view export or REST read of `syslog_transaction`, `sysevent` (`login`, `login.failed`) and
  `sys_audit`; pull in small time windows to stay under the export limit.
- **DocuSign**: Monitor `GET https://api.docusign.com/v1/organizations/{organizationId}/stream`; envelope
  `audit_events`; billing invoices and payments (365 days by default) for envelope counts. Specification:
  [`DocuSign/OpenAPI-Specifications`](https://github.com/DocuSign/OpenAPI-Specifications).

## Collaboration and file platforms

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **Slack** | **App**: `context.app` when an app acts; no token ID. `context.session_id` for sessions | Audit log `context.ip_address`; access logs (first and last seen per user, IP and user agent) | Audit Logs API: Enterprise Grid only. Access logs: paid plans† | Audit log: unknown, or 2 years from 30 April 2026† (sources disagree); nothing before March 2018. Free plan: content over 1 year old deleted† | Audit API: 9,999 per page; about 50 calls a minute shared by the whole organization†. Access logs fail beyond 100 pages or 1,000 per page† | Access logs are aggregates, not events. Message content is only in the workspace export. Apps outside the Marketplace may read message history at 1 request a minute†. eDiscovery downloads are attributed to the user who installed the app† |
| **Atlassian** | **Lifecycle**: API token creation and revocation; later use carries no token ID | Organization audit log `location.ip` | Organization audit log: Atlassian Guard (Standard or Premium) or Cloud Enterprise; nothing is stored without it, and upgrading does not backfill† | Up to 180 days†; the UI shows 7 days by default† | CSV export: 10,000 rows; the emailed link expires after one day†. API: 10 requests a minute per user and per path | An open bug makes the export ignore UI filters and return the last 10,000 entries†. Content and classification events need Guard Premium or Enterprise†. Admin impersonation puts the admin in `actor` and the target in `context` |
| **Box** | **None** in the API's event schema; apps and tokens appear only in lifecycle events | Not in Box's API specification; present in collector output† | Enterprise events (`admin_logs`) for an admin or co-admin; Shield events need Box Shield† | API: 1 year. Admin Console reports: 7 years†. `admin_logs_streaming`: 2 weeks† | 100 events a page by default, 500 at most; a page can be short while more remain. Exported CSV actions can lag a day† | Only `admin_logs` is chronological and free of duplicates, so only it supports a complete walk. User ID `2` is the anonymous or unknown user. 68 event types cannot be filtered server-side: filter after download |
| **Dropbox** | **App**: `actor.app.app_id` plus the API `request_id`; a typed actor (admin, user, app, anonymous) and access method | `origin.geo_location.ip_address` | Team activity log on team plans; file events not on every plan | unknown | 1,000 events a call. Activity appears within hours, at most 24† | A page can be empty while `has_more` is true. Cursors can reset; the error gives a time to resume from. Events carry no ID: de-duplicate on a row hash. `has_team_file_events` tells "not logged on this plan" from "logged, none found" |
| **Zoom** | **None**: operator email only | Sign-in and sign-out activity only | Operation logs and sign-in activity: Pro or higher | Sign-in activity: 6 months†. Operation logs: to be confirmed | One month per request†; page tokens expire after 15 minutes†; 300 per page† | Failed sign-ins are not reported†. API and UI changes look the same. Old and new values sit in free text (`operation_detail`). Times are mixed: some zone-less, some UTC |
| **Notion** | **None**: actor ID and email. SCIM token generation is logged | `ip_address`† | Enterprise only†; events recorded only from the upgrade† | 365 days† | CSV export caps: unknown. SIEM streaming only if configured beforehand | Nothing exists from before the Enterprise upgrade†. Without a SIEM stream, the CSV export is the only route |

**Where to get it**

- **Slack**: `GET https://api.slack.com/audit/v1/logs` (an Org Owner token with `auditlogs:read`, installed at
  organization level); `team.accessLogs` and `team.integrationLogs`; the workspace or organization export for
  content. Sources: [Audit Logs API](https://api.slack.com/audit/v1/), Slack help article 360002084807 (access logs),
  [export action names](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/slack-auditlog-source-setup.html).
- **Atlassian**: admin.atlassian.com, Security, Audit log, Export log; API
  `GET https://api.atlassian.com/admin/v2/orgs/{org_id}/events` with an organization API key. Sources:
  [audit log FAQ](https://learn.microsoft.com/azure/databricks/ingestion/lakeflow-connect/atlassian-audit-logs-faq),
  [field reference](https://learn.microsoft.com/azure/databricks/ingestion/lakeflow-connect/atlassian-audit-logs-reference).
- **Box**: `GET /events?stream_type=admin_logs` with `created_after` and `created_before`; Admin Console, Reports,
  User Activity for longer history. Specification: [`box/box-openapi`](https://github.com/box/box-openapi).
- **Dropbox**: `POST /2/team_log/get_events` and `/get_events/continue` (scope `events.read`, Team Auditing
  permission); Admin console Activity report. Specification:
  [`dropbox/dropbox-api-spec`](https://github.com/dropbox/dropbox-api-spec) (`team_log.stone`).
- **Zoom**: `GET /report/operationlogs` and `GET /report/activities` (scope `report:read:admin`), one month per
  request.
- **Notion**: Settings, Audit log, CSV export; push streaming to a SIEM through Settings, Connections. No pull API is
  documented.

## Developer and data platforms

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **GitHub** | **Exact**: `hashed_token` (base64 SHA-256 of the token), `token_id`, `programmatic_access_type` | `actor_ip`, once IP disclosure is turned on; it then shows on existing events too | Audit-log API, Git events, streaming and the credential inventory: Enterprise Cloud. Free and Team organizations: UI export only | Web events: 180 days. Git events (clone, fetch, push): 7 days. A user's own security log: 90 days | UI export: 100 MB compressed or 10 minutes of processing. API: 1,750 queries an hour per user and IP, 100 per page | The API returns web events only unless `include=git` or `include=all`, and token searches skip Git events. `api.request` events exist only in a stream set up before the incident. The organization endpoint returns 3 months unless the query has `created:`. Token creation and OAuth grants are in each user's own security log, not the organization log. Since 2026-10-01, workflow runs follow repository retention (90 days by default) |
| **GitLab** | **Lifecycle**, plus `api_request_access_with_scope` for a subset of token-authenticated API requests (its fields are to be confirmed) | `ip_address` per event | Audit events: Premium or Ultimate (Free shows only successful sign-ins). Streaming: Ultimate | Indefinite | CSV export: 100,000 events, then truncated. 30 days per query in the UI and the instance API | The CSV is sorted oldest first, so a capped export loses the **newest** events. 43 event types, Git operations among them, exist only in streams. Streams can deliver an event twice: de-duplicate on `id` |
| **CircleCI** | **None**: no token ID per request; token lifecycle events exist | `request.ip_address` | Requested audit-log CSV on every plan; streaming to S3 on Scale only | Up to 12 months; may be shorter by plan | 1 request a day (Free) or 3 (paid); 30 days per request; pending requests count; downloads kept 30 days | Dates are padded (2 to 5 August returns 1 to 6 August). A successful request can return no file. Activity inside CircleCI's own production environment is not in tenant logs |
| **Snowflake** | **None** for passwords (`USER_NAME` and the authentication factor only). OAuth names the integration (`AUTHORIZING_INTEGRATION_NAME`†) | `CLIENT_IP` in `LOGIN_HISTORY` | `ACCOUNT_USAGE` views, readable by `ACCOUNTADMIN` unless database roles are granted; `ACCESS_HISTORY` needs Enterprise Edition | `ACCOUNT_USAGE`: 365 days, fixed. `INFORMATION_SCHEMA` login history: 7 days† | `INFORMATION_SCHEMA` functions: `RESULT_LIMIT` 100 by default, 10,000 at most, keeping the newest†. View latency: 45 minutes to 3 hours† | Evidence is SQL the customer runs: record the query, role, run time and row count with each result. `OVERFLOW_FAILURE_EVENTS_ELIDED` rows stand for failed logins that were dropped. Client application names are reported by the client. `ACCESS_HISTORY` does not cover every query. Temporary stages vanish when the session ends |
| **Databricks** | **Exact** on use: `tokenLogin` carries `tokenId`. Lifecycle events carry `tokenHash`, with no documented mapping between the two | `source_ip_address` (can carry a `:port` suffix) | Premium plan; `system.access.audit` needs Unity Catalog | System tables: 365 days (30 to 3,650 days configurable, in beta). Delivered logs: the customer's storage | No export caps (customer-run SQL). Log delivery: about 15 minutes to 1 hour | Since 2026-08-26, `system.query.history` `statement_text` reads `<REDACTED>` unless the querying user is an account admin or in `databricks_pii_access`. Deleting a workspace removes its audit events older than 14 days. Verbose audit (command text) is off by default†. System tables are regional |

**Where to get it**

- **GitHub**: `GET /enterprises/{enterprise}/audit-log` or `GET /orgs/{org}/audit-log` with `include=all` and a
  `created:` phrase; the Git events export in the UI; stream configuration from
  `GET /enterprises/{enterprise}/audit-log/streams`; the credential inventory from
  `POST /enterprises/{enterprise}/credentials/exports`. To match a leaked token, compute
  `echo -n TOKEN | openssl dgst -sha256 -binary | base64` and search `hashed_token`. Sources:
  [`github/docs`](https://github.com/github/docs) (audit-log retention, export limits and streaming),
  [`github/rest-api-description`](https://github.com/github/rest-api-description).
- **GitLab**: `GET /groups/:id/audit_events` and `GET /projects/:id/audit_events` (and `/audit_events` on
  self-managed), in 30-day slices; CSV export from the audit events page. Source:
  [audit event reports](https://gitlab.com/gitlab-org/gitlab/-/raw/master/doc/administration/compliance/audit_event_reports.md).
- **CircleCI**: Organization, Security, Audit Logs, Request audit logs; plan the requests before starting. Source:
  [audit logs](https://raw.githubusercontent.com/circleci/circleci-docs/main/docs/guides/modules/security/pages/audit-logs.adoc).
- **Snowflake**: SQL on `SNOWFLAKE.ACCOUNT_USAGE` (`LOGIN_HISTORY`, `SESSIONS`, `QUERY_HISTORY`, `ACCESS_HISTORY`,
  `DATA_TRANSFER_HISTORY`, `GRANTS_TO_USERS`), exported as CSV or Parquet; reader accounts through
  `READER_ACCOUNT_USAGE`. Sources:
  [`LOGIN_HISTORY` function](https://docs.snowflake.com/en/sql-reference/functions/login_history),
  [Mandiant on UNC5537](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion/).
- **Databricks**: SQL on `system.access.audit` and `system.query.history` as an account admin; delivered audit logs
  from the customer's storage; `GET /api/2.0/token-management/tokens` for the inventory. Sources:
  [audit log system table](https://learn.microsoft.com/en-us/azure/databricks/admin/system-tables/audit-logs),
  [audit log reference](https://learn.microsoft.com/azure/databricks/admin/account-settings/audit-logs).
- **Package registries**: capture public metadata at once. The npm registry keeps publish times of removed versions
  in the package's `time` map (`GET https://registry.npmjs.org/<package>`); PyPI returns 404 for a removed release.

## AI providers

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **OpenAI** | **Exact** in the audit log (`actor.api_key.id`), control plane only. Inference: **aggregates** (usage and costs grouped by `api_key_id`) | Session actions only (`actor.session.ip_address`). None on API-key actions or inference | Admin API audit logs, any API organization, once an owner turns them on† | Audit logs: no fixed period, "best effort"†. Usage and costs: maximum lookback unknown. Stored responses: at least 30 days | Audit: 100 per page. Usage: 1,440 one-minute, 168 one-hour or 31 one-day buckets per page. Costs: daily buckets only, 180 per page | Audit logging is off by default, not retroactive, and once on only support can switch it off†. Tenant-scoped events (for example `role.bound_to_resource`) need a separate pull with `tenant_only=true`; which other types need it is to be confirmed. Admin-key actions are attributed to the default project. Whether usage `api_key_id` equals the inventory key ID is to be confirmed |
| **Anthropic** | **Exact** in the Compliance API Activity Feed (`api_key_id` on `api_actor`, `admin_api_key_id` on `admin_api_key_actor`), for control-plane and claude.ai actions. Inference: **aggregates** (usage report grouped by API key) | Activity Feed: `ip_address` and `user_agent` for user, API-key and admin-key actors | Compliance API Activity Feed: Claude Enterprise, or a Console organization's Admin API key (Activity Feed only)† | Activity Feed: 6 years, from when the Compliance API was turned on; not backfilled. Usage and cost reports: unknown | Activity Feed: 5,000 per page†; 600 requests a minute per organization†. Usage: 1,440 / 168 / 31 buckets per page. Enterprise analytics: 31 days per query, top 100 groups per bucket, nothing before 2026-01-01 | A Console admin can switch the Compliance API off: nothing is recorded while it is off, and the switch is logged as `org_compliance_api_settings_updated`. Memory activities can show IP `0.0.0.0`. Playground usage has a null `api_key_id`. Keys have no last-used field. Session transcripts (Claude Enterprise) truncate each tool input and result to 10,000 bytes by default and leave out Claude Code used with a Console API key or through Bedrock, Google Cloud or Foundry |
| **Azure OpenAI** (and Foundry) | Control plane: the Azure Activity log names the caller of `listKeys`, `regenerateKey`, `deployments/write` and `raiPolicies/write`. Data plane: whether request logs name the key or the Entra identity is to be confirmed | Activity log for control-plane actions. `RequestResponse` caller IP (reportedly masked): to be confirmed | Diagnostic settings, categories `Audit`, `RequestResponse`, `AzureOpenAIRequestUsage`, `Trace` (the last for custom question answering only); off until a diagnostic setting exists | Diagnostic logs: the destination's retention. Activity log: 90 days | Hourly `PT1H.json` blobs, up to 2 hours late | The native logs carry no prompt content†. Abuse monitoring may sample flagged prompts, with no customer export. A diagnostic setting created during the response covers nothing earlier |
| **Amazon Bedrock** | **Exact** per API call: CloudTrail `userIdentity`. Bedrock API-key (bearer token) use is flagged in `additionalEventData.callWithBearerToken`, or `requestParameters.callWithBearerToken` for Bedrock Mantle. Invocation logs: `identity.arn` | CloudTrail `sourceIPAddress` | CloudTrail management events include `InvokeModel` (read-only). Invocation logging is off by default and set per region | CloudTrail Event history: 90 days. Trails and invocation logs: the customer's storage | Event history: 2 lookups a second, one attribute per call, 50 per page | `Retrieve` and `RetrieveAndGenerate` are data events, not logged by default. Whether Converse, asynchronous and agent calls are management or data events is to be confirmed. Prompt content exists only if invocation logging was on. Reads and changes of the logging configuration are logged and worth a look |
| **Vertex AI** | **Exact** identity per call in Cloud Audit Logs: the user or service account, and the service-account key where one was used | `callerIp`, which can be redacted to `private` or `gce-internal-ip` | Admin Activity always on. Data Access logs, which hold model-usage calls, are off by default† | Admin Activity: 400 days. Data Access: 30 days in the default bucket unless changed. Request-response logs: the customer's BigQuery table | Request-response logging samples at a configured rate (`sampling_rate`) | Model-usage calls appear only if Data Access logging was on†. Request-response logging is opt-in and sampled; which publisher models it covers is to be confirmed |

**Where to get it**

- **OpenAI**: with an Admin key, `GET /v1/organization/audit_logs` (twice: once more with `tenant_only=true`),
  `/v1/organization/usage/completions` (and the other usage endpoints) grouped by `api_key_id`,
  `/v1/organization/costs`; key inventory from `/v1/organization/projects/{project_id}/api_keys` and
  `/organization/admin_api_keys`. Sources:
  [`openai/openai-openapi`](https://github.com/openai/openai-openapi/blob/e95c0fe/openapi.yaml), OpenAI help article
  9687866 (enabling audit logging).
- **Anthropic**: `GET /v1/compliance/activities`; usage `GET /v1/organizations/usage_report/messages` and the cost
  report with an Admin key (`sk-ant-admin01-…`); `GET /v1/organizations/compliance_settings` shows whether the
  Activity Feed is enabled; key inventory from `GET /v1/organizations/api_keys`. Sources:
  [usage and cost API](https://platform.claude.com/docs/en/manage-claude/usage-cost-api),
  [Compliance API](https://platform.claude.com/docs/en/manage-claude/compliance-api),
  [Activity Feed](https://platform.claude.com/docs/en/manage-claude/compliance-activity-feed),
  [Compliance FAQ](https://platform.claude.com/docs/en/manage-claude/compliance-faq),
  [Claude Code Analytics API](https://platform.claude.com/docs/en/manage-claude/claude-code-analytics-api).
- **Azure OpenAI**: diagnostic-setting blobs from the `insights-logs-<category>` containers; the subscription
  Activity log. Sources:
  [diagnostic logging](https://github.com/MicrosoftDocs/azure-ai-docs/blob/4829e96/articles/foundry/how-to/diagnostic-logging.md),
  [log categories](https://github.com/MicrosoftDocs/azure-monitor-docs/blob/main/articles/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-logs.md),
  [operations](https://github.com/MicrosoftDocs/azure-docs/blob/main/articles/role-based-access-control/permissions/ai-machine-learning.md).
- **Amazon Bedrock**: CloudTrail (event source `bedrock.amazonaws.com`, or `bedrock-mantle.amazonaws.com`);
  invocation logs from the configured S3 bucket or CloudWatch log group. Source:
  [AWS Bedrock response playbook](https://github.com/aws-samples/aws-customer-playbook-framework/blob/main/docs/Bedrock_Response.md).
- **Vertex AI**: Cloud Audit Logs export (JSON, a storage sink or BigQuery); the request-response BigQuery table,
  by default dataset `logging_<endpoint-display-name>_<endpoint-id>`, table `request_response_logging`. Source:
  [`endpoint.proto`](https://github.com/googleapis/googleapis/blob/master/google/cloud/aiplatform/v1/endpoint.proto).

**AI gateways.** A gateway in front of these providers may hold the only per-request record with a client IP and
prompts.

- LiteLLM proxy: `LiteLLM_SpendLogs` records each request's key, `requester_ip_address`, model, tokens and spend.
  Prompts are stored only when `store_prompts_in_spend_logs` is set (off by default), and the audit log only with
  `store_audit_logs` and a premium license. LiteLLM 1.82.7 and 1.82.8 on PyPI were malicious
  ([MAL-2026-2144](https://github.com/ossf/malicious-packages/blob/main/osv/malicious/pypi/litellm/MAL-2026-2144.json)),
  so the gateway host may itself be compromised.
- Cloudflare AI Gateway: logs prompt, response, provider, tokens, cost and user agent, on by default; a client can
  suppress its own entry. Accounts whose first gateway was created on or after 2026-09-24 keep logs at most 7 days.
  Earlier accounts keep up to 100,000 logs (Workers Free) or 10 million per gateway (Paid); at the Paid limit new
  logs are neither saved nor exported. Source:
  [AI Gateway observability](https://github.com/cloudflare/cloudflare-docs/tree/b55f5bd/src/content/docs/ai-gateway/observability).

## Payments and edge

| Platform | Credential per event | Client IP per event | Audit log and plan | Retention | Export caps and quotas | Traps |
|---|---|---|---|---|---|---|
| **Stripe** | Events: **none** (`request.id` only). IAM activity log, **lifecycle**: `actor.api_key.id` or the user's email for key and account changes. Which key served a given request: unknown | Dashboard request logs only (UI). On payment objects, `token.client_ip` and `review.ip_address` | IAM activity log (preview API version); Dashboard security history | Events: 30 days. Request logs: 31 days for GET, 15 months for other methods† | Events: 100 per page; live mode 100 requests a second, 25 per endpoint†. Activity-log entries appear about 10 minutes late; list URLs expire after 10 days†. Search can lag an hour | Request logs have no API: capture them from the Dashboard. After 30 days, a missing event is expired, not absent. Search is unavailable to merchants in India. `request.id` (`req_…`) joins events, activity logs and request logs exactly |
| **Shopify** | **None** in exportable sources. GraphQL events say whether an app or a user acted (`appTitle`, `attributeToApp`, `attributeToUser`)† | Staff login history only (UI) | Store activity log, every plan, UI only | Activity log: the latest 250 entries†. Staff login history: 14 days† (community report) | Activity log: 250 rows, no export†. `events/count.json` gives a count to check an events pull against | The two most useful sources, the activity log and login history, can only be captured as screenshots or saved pages. The REST Admin API is legacy: pull events through GraphQL |
| **Cloudflare** | **Exact** for API tokens and OAuth: Audit Logs v2 `actor.token_id` and `token_name`. Global API Key use carries no key ID | `actor.ip_address` per logged action | Audit Logs v2 on every plan; Logpush (all plans, usage-based pricing) for longer retention | 18 months; the dashboard queries the last 90 days† | Cursor paging; no count endpoint | Reads (GET) and failed (4xx) requests are not logged†. v1 and v2 cover different products and share no ID. Before-and-after values are partial or undocumented |

**Where to get it**

- **Stripe**: `GET /v1/events`; `GET /v2/iam/activity_logs` with the preview API version; charges, refunds, payouts,
  balance transactions, reviews and early fraud warnings through their list endpoints; Reporting runs such as
  `balance.summary.1` for reconciliation; Dashboard, Workbench, Logs for request logs (UI capture). Sources:
  [card testing](https://docs.stripe.com/card-testing), [rate limits](https://docs.stripe.com/rate-limits), Stripe
  support article "stripe-request-log-retention-period", specification
  [`stripe/openapi`](https://github.com/stripe/openapi).
- **Shopify**: GraphQL Admin API events; staff, app-scope and token inventory through the Admin API; the activity log
  and login history by screen capture. Source:
  [activity logs](https://help.shopify.com/en/manual/shopify-admin/activity-logs).
- **Cloudflare**: `GET https://api.cloudflare.com/client/v4/accounts/{account_id}/logs/audit` (v2, `since` and
  `before` required); `GET /client/v4/accounts/{account_id}/audit_logs?export=true` (v1, CSV); API token inventory,
  which carries `last_used_on`.

## Rules that hold across platforms

### Some logs exist only if they were enabled before the incident

Turning these on during the response captures only what happens next. Turn them on anyway for the rest of the
incident, record when you did, and report everything earlier as "not enabled before the incident", not as "nothing
happened".

- GitHub `api.request` events (an enterprise audit-log stream with API Request Events on).
- GitLab's stream-only event types, Git operations among them (Ultimate).
- Salesforce real-time event storage, per event type†.
- Zendesk access logs†; the Notion audit log (from the Enterprise upgrade) and its SIEM stream†; the Atlassian
  organization audit log (Guard or Enterprise)†. Upgrading a plan does not backfill†.
- OpenAI audit logging†; the Anthropic Compliance API Activity Feed.
- Bedrock invocation logging; Azure OpenAI diagnostic settings; Vertex AI Data Access logs† and request-response
  logging.
- SES event publishing and CloudTrail data events; Databricks verbose audit†.
- Push feeds: the SendGrid Event Webhook, Twilio Event Streams, DocuSign Connect, Box streaming.
- DMARC aggregate reports for the sending domain.

One gap can be closed after the fact: GitHub IP disclosure shows IP addresses on existing events too. Turn it on,
then export again.

### Caps, windows and quotas lose data silently

- **A row count equal to a known cap means truncated**, even when the vendor's UI warned: the file itself carries no
  marker. Some caps are configured per customer (ServiceNow), so read the setting rather than assume the default.
- **Compare the requested window with the first and last timestamps in the file.** A shortfall at either edge is a
  gap, whatever the row count.
- **Know which end the vendor drops:**

  | Source | Cap | What a capped export loses |
  |---|---|---|
  | SendGrid Activity CSV | 1,000,000 events | Unsettled: the oldest per SendGrid†, the newest in an unconfirmed observation |
  | GitLab audit CSV | 100,000 events | The newest (sorted oldest first) |
  | Snowflake `INFORMATION_SCHEMA` functions | 100 by default, 10,000 at most | The oldest (keeps the newest)† |
  | Atlassian organization audit CSV | 10,000 rows† | The oldest (returns the last 10,000, ignoring filters)† |
  | ServiceNow list export | 10,000 rows by default† | Everything after the first N rows |
  | Shopify store activity log | 250 rows† | Older entries |
  | Mailgun console CSV | 1,000 logs† | unknown |
  | SES Message Insights export | 10,000 rows | unknown |
  | Anthropic Enterprise analytics | Top 100 groups per bucket | Every group beyond 100, with no remainder row |

- **Default windows narrow a query without saying so.** Mandrill message search covers 7 days, Brevo 30 days, the
  GitHub organization audit API 3 months and Twilio Monitor 30 days† unless you give dates. Always pass an explicit
  start and end.
- **Window limits force slicing.** Zoom takes one month per request†, GitLab and CircleCI 30 days, Brevo 90 days (its
  activity log one month), Anthropic analytics 31 days; Twilio BulkExport cannot reach the last 2 UTC days. Check
  each slice on its own.
- **Budget requests before you start on platforms with quotas or lockouts:** CircleCI 1 to 3 requests a day,
  SendGrid's API export 1 per 12 hours† and its console lockout (unconfirmed), GitHub 1,750 queries an hour,
  Atlassian 10 a minute, Mandrill 20 a minute, Slack's audit API shared by every collector in the organization†.
  Record every throttling response (HTTP 429 or 403): a throttled pull that stops early looks complete.
- **Cursors and links expire:** Zoom page tokens after 15 minutes†, SES export URLs after 5 minutes, Atlassian export
  links after a day†, Anthropic local-session page tokens 24 hours after the first page, Twilio BulkExport files
  after 7 days†, Stripe list URLs after 10 days†, CircleCI downloads after 30 days. Dropbox cursors can reset.
- **A short or empty page is not the end of the data** (DocuSign Monitor†, Box, Dropbox). Keep paging until the
  vendor says there is no more (`has_more` false, no next cursor) and record the final cursor.

### Aggregates count different units

Usage, statistics and billing counters outlive detail rows, so they are the best check on whether an export is
complete. They only compare when the unit, the scope and the window match.

- **State the unit.** Event rows are not messages (one SendGrid message has several events); messages are not SMS
  segments (Twilio usage); requests are not tokens (OpenAI, Anthropic). Money comes in different units: Stripe
  amounts are integers in the smallest currency unit, OpenAI costs are numbers in currency units, Anthropic amounts
  are decimal strings in cents.
- **Tell snapshots from time series.** SendGrid credits, DocuSign `billing_charges` and key inventories show current
  state; HubSpot daily API usage covers only the current day. A snapshot reconciles only if one was taken before the
  incident and one after.
- **A difference has several possible causes:** an export cap, retention expiry, deletion, a scope mismatch or a
  unit mismatch. Report the difference and the candidate causes; do not pick one without evidence.
- **An aggregate larger than the rows is normal after retention expires.** Postmark and Mandrill keep statistics
  indefinitely†, long after their message rows are gone.

### Scope parameters widen or narrow a pull

Record every scope parameter and region with the export, and list the scopes you did not query. An empty result may
only mean the wrong scope.

- **SendGrid:** each subuser needs its own pull; EU regional subusers use `api.eu.sendgrid.com` and are absent from
  the Activity feed.
- **Twilio:** `IncludeSubaccounts` defaults to true on usage records; message and call pulls are per account.
- **Mailgun:** `include_subaccounts` on the Logs API; EU and US regions stored separately†.
- **Brevo, Mandrill, Twilio:** the sub-account is often the finest attribution boundary there is.
- **GitHub:** `include` defaults to web events; the enterprise, organization and per-user security logs are separate.
- **OpenAI:** `tenant_only` splits the audit log in two.
- **Box:** `admin_logs` and `admin_logs_streaming` are different streams with different windows.
- **Slack:** organization and workspace scope differ.
- **Databricks:** system tables are regional, and a `workspace_ids_filter` on log delivery excludes account-level
  events.
- **Salesforce:** Event Log Files, Event Log Objects and real-time events are different views of overlapping data.

### Empty is not "none"

- **A blank field has several meanings:** not in the source's schema; present but empty; redacted by the sender
  (Twilio `ContentRetention` and `AddressRetention`, Postmark content storage switched off†); masked by the reader's
  role (Databricks `<REDACTED>`); a vendor placeholder (Snowflake `OVERFLOW_FAILURE_EVENTS_ELIDED`, Box user `2`,
  Salesforce user agent `9999`); or not disclosed at export time (GitHub `actor_ip`). Report each as unknown, never
  as zero.
- **Before you say "no key was recorded",** count how often each credential field is filled per event type.
- **Some fields mean something other than their name:** Brevo's `ip` and the SendGrid Event Webhook's `ip` on opens
  and clicks belong to the recipient; in Salesforce `LoginAs` rows `DELEGATED_USER_*` is the admin; Databricks
  `run_by` is the initiator and `run_as` the identity used; OpenAI attributes admin-key actions to the default
  project.

### Inventories change during the response

- **Key and app inventories show current state.** Deleted keys disappear, and vendors revoke tokens in bulk during
  their own incidents (Salesloft Drift tokens on 2025-08-20; npm classic tokens on 2025-12-09†, per the
  [GitHub changelog](https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/)). A key shown as
  revoked with no audit event changed state outside your evidence window.
- **Last-used fields exist on some inventories only:** the GitHub credential inventory, Databricks (`last_used_day`,
  to the day), OpenAI `last_used_at` and Cloudflare `last_used_on`. SendGrid, Twilio and Anthropic keys have none.
- **One leaked secret reaches several platforms.** Credential harvesters that scrape `.env` files (AndroxGh0st,
  AlienFox, Legion) collect keys for several sending vendors and AWS at once; check every provider named in the
  leaked file. Secrets pasted into tickets and CRM cases are stolen in bulk too: in the Salesloft Drift campaign the
  actor searched stolen Salesforce cases for AWS keys, passwords and Snowflake tokens. Scan exported tickets and
  cases for secrets and pull the logs of each provider they belong to.

### Vendor-held evidence: what to ask support for

Some evidence exists only inside the vendor, in a UI or behind a support request. Ask in writing on the first day,
keep the ticket thread, and hash every file and notice on receipt, like any export.

Ask every vendor for:

- [ ] a **preservation hold** beyond normal retention for the accounts and sub-accounts involved, with written
  confirmation;
- [ ] an **event-level export** of the whole window, in UTC, with the credential ID and client IP on every row;
- [ ] **control-plane activity** with source IP and time: logins, key creation and changes, user and role changes,
  webhook and integration changes, data exports;
- [ ] for each file: the **row count, SHA-256, the query or filter** that produced it, and a statement of whether the
  export is **complete or capped**.

Platform-specific requests:

- **SendGrid:** the bulk export and audit events; full checklist in
  [SendGrid evidence sources](sendgrid-evidence-sources.md#what-to-request-from-sendgrid-support).
- **Salesforce:** the queries the actor ran; details of connected apps whose IDs start with `888`†.
- **Stripe:** request logs in bulk, and which key served each request (no API exists; whether support can export them
  is unknown).
- **Shopify:** the activity log beyond 250 rows and staff login history (whether support can export them is
  unknown).
- **Twilio:** SMS-pumping protection settings (no API); the end-user device IP passed to Verify (`DeviceIp`), which
  Verify does not return.
- **OpenAI and Anthropic:** per-request client IPs and request logs for a leaked key (whether either exists is
  unknown).
- **Mailgun and Mailchimp:** admin change history, since neither documents a customer audit log. Account-security
  notification emails may be the only record of a console login†; keep them as `.eml`.
- **DocuSign:** records of attacker-owned sender accounts (whether they are shared is unknown).
- **GitHub:** support does not preserve logs or extend retention on request. Export what exists now.

Vendor breach notices and IOC lists also belong in the case as evidence, hashed and versioned.

## What valkyrie-ir parses

**Available now: SendGrid.** `valkyrie-ir` reads Email Activity CSV exports (from the console, the API or SendGrid
support; plain, `.gz` or `.zip`), support bulk exports in CSV through a column map, and Stats API JSON. It reports
coverage first: export caps, missing edges of the requested window, and how often each field is filled per event type.
See the [SendGrid triage guide](../sendgrid-triage.md) and [SendGrid evidence sources](sendgrid-evidence-sources.md).

**Not parsed: every other platform in the tables.** Collect and hash its evidence anyway, with a record of the requested
window, scope, filter and row count for each file.

**Planned** (release dates are in the [roadmap](../roadmap.md)):

- **The first wave, complete at v1.0:**
  - v0.3.0: coverage codes, such as `not_recording` (with causes such as `not_enabled_before_incident`), `capped`
    and `ui_only`.
  - v0.4: Amazon SES and Amazon Bedrock API calls through the AWS CloudTrail pack, with Bedrock rules and invocation
    logs; a credential registry that spans platforms.
  - v0.5: Azure OpenAI key and deployment operations through the Azure Activity log; one timeline across sources.
  - v0.6: Mailgun, Twilio, Brevo, Mailchimp Transactional, Postmark and Amazon SES sending analyses; intake for
    vendor-supplied exports and for manual captures (Stripe request logs, the Shopify activity log, Twilio SMS-pumping
    protection settings); the integrator side of OAuth campaigns (Salesloft Drift and others).
- **The quarterly 1.x releases:** Cloudflare in v1.2; GitHub, GitHub Actions, Salesforce, Google Workspace, Vertex AI
  audit logs and DMARC reports in v1.3; Snowflake, npm and PyPI, OpenAI, Anthropic and Azure OpenAI diagnostic logs in
  v1.5.
- **By demand**, through field maps: HubSpot, Zendesk, ServiceNow, DocuSign, Slack, Atlassian, Box, Dropbox, Zoom,
  Notion, GitLab, CircleCI and Databricks; AI gateways; Vertex AI request-response logs.

To ask for a platform, open an issue with the **Log source / format support** template.

## Sources

- Vendor API specifications: [`twilio/twilio-oai`](https://github.com/twilio/twilio-oai) (`141f120`),
  [`openai/openai-openapi`](https://github.com/openai/openai-openapi) (`05dbd42`, `e95c0fe`),
  [`github/rest-api-description`](https://github.com/github/rest-api-description) (`7dee062`),
  [`dropbox/dropbox-api-spec`](https://github.com/dropbox/dropbox-api-spec) (`8bd09da`),
  [`box/box-openapi`](https://github.com/box/box-openapi) (`5b055e3`),
  [`DocuSign/OpenAPI-Specifications`](https://github.com/DocuSign/OpenAPI-Specifications) (`858a3ae`),
  [`stripe/openapi`](https://github.com/stripe/openapi) (`2861886`),
  [`HubSpot/HubSpot-public-api-spec-collection`](https://github.com/HubSpot/HubSpot-public-api-spec-collection)
  (`3bda897`), [`googleapis/googleapis`](https://github.com/googleapis/googleapis) (`endpoint.proto`).
- Vendor SDKs: `mailchimp_transactional` 1.4.1, `mailchimp_marketing` 3.0.80, `brevo_python` 5.0.2, `mailgun` 1.9.1,
  `botocore` 1.43.110, `slack_sdk` 3.45.0, `box-sdk-gen` 1.17.0, `anthropic` 1.12.1, `stripe` 16.1.0b1, `cloudflare`
  5.9.0, `databricks_sdk` 0.149.0. Community client libraries: `postmarker` 1.0 (Postmark), `python-gitlab` 8.6.0,
  `atlassian-python-api` 5.0.5 and `node-zendesk` 6.0.1.
- Vendor documentation: [`github/docs`](https://github.com/github/docs), GitLab's audit-event documentation,
  CircleCI's audit-log documentation, platform.claude.com, the Microsoft documentation repositories linked in the AI
  providers section, and the AWS Bedrock response playbook.
- Field names that appear only in third-party samples come from Panther's open detection-rule repository
  [`panther-labs/panther-analysis`](https://github.com/panther-labs/panther-analysis) (`5167ca4`), whose test events
  are partly hand-written; such fields carry †.
- Incident detail: Google Threat Intelligence Group and Datadog Security Labs publications linked in the platform
  sections.
