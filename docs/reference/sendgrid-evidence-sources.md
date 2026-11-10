# SendGrid evidence sources

SendGrid keeps message and event data in several places. Each has its own fields, caps and retention, and some of
it expires within 3 days. Collect early, record exactly what you asked for, and ask SendGrid support for what you
cannot export yourself.

How to read the markers:

- *(excerpt)*: taken from a search-result excerpt of a SendGrid help page, not the full page. Confirm it before you
  rely on it.
- *(unconfirmed)*: observed export behavior that SendGrid does not document and has not confirmed.

For the commands, see the [SendGrid triage guide](../sendgrid-triage.md).

## At a glance

| Source | How you get it | Parsed by `valkyrie-ir` |
|---|---|---|
| [Email Activity CSV export](#email-activity-csv-export) | Console export, or `POST /v3/messages/download` | **Yes**: `--source sendgrid-activity-csv` (plain, `.gz` or `.zip`) |
| [Bulk export from SendGrid support](#bulk-export-from-sendgrid-support) | Support ticket | **Yes, if it is CSV or JSON**: `--source sendgrid-activity-csv` or `--source sendgrid-activity-json` (a JSON array of records, JSON Lines, or an object holding the array); check it with `sendgrid inspect`, map columns or keys with `--map` |
| [Stats API](#stats-api) | `GET /v3/stats`, `GET /v3/subusers/stats` | **Yes**: `--source sendgrid-stats-json` |
| [Email Logs API](#email-logs-api) | `POST /v3/logs`, `GET /v3/logs/{sg_message_id}` | **Yes**: `--source sendgrid-email-logs` (plain or `.gz`), with the response headers, request lines and search request bodies kept next to each file |
| [Event Webhook](#event-webhook) | Your own HTTP endpoint | **Yes**: `--source sendgrid-webhook` (plain or `.gz`): the POST bodies as received with the request headers of each kept next to the file, a log of POSTs with their bodies and headers, or the events alone |
| [Account configuration](#account-configuration) | Several API endpoints | **Yes**: `--source sendgrid-config` (plain or `.gz`), one endpoint per file with the request line of each response kept next to it; suppression lists are not read |
| [Email Activity API](#email-activity-api) | `GET /v3/messages` | No |
| [Credits](#credits) | `GET /v3/user/credits` | No |
| [Message samples](#message-samples-eml) | `.eml` files from recipients | No |
| [DMARC aggregate reports](#dmarc-aggregate-reports) | The `rua` mailbox of the From domain | No |

## Email Activity CSV export

The main event-level source. You can export it from the console (Activity Feed) or through the API with
`POST /v3/messages/download`. The API export needs SendGrid's paid "additional email activity history" add-on.

**Contents.** One row per **event**, not per message: a single message has a `processed` row, a `delivered` row,
and so on. SendGrid's help article lists these columns *(excerpt; not checked against a capture)*:

| Column | Meaning |
|---|---|
| `processed` | Event time as a UNIX timestamp. Its resolution is not documented *(excerpt)*. |
| `message_id` | SendGrid message ID (`sg_message_id`) |
| `event` | Event type: `processed`, `delivered`, `bounce`, `open`, `click` and so on |
| `api_key_id` | ID of the API key that sent the message |
| `recv_message_id` | ID of the send request (equals `X-Message-Id`) |
| `credential_id` | Marked "for SendGrid internal use only" |
| `subject`, `from`, `email` | Subject, From address, recipient address |
| `asm_group_id`, `template_id` | Unsubscribe group and template |
| `originating_ip` | The client that made the send request |
| `outbound_ip`, `outbound_ip_type` | The SendGrid IP that delivered the message, and its type |
| `reason`, `mx`, `attempt` | Delivery response, receiving mail server, attempt number |
| `url` | Clicked link (click events) |

Some exports may also carry a user agent column; on opens and clicks it is the **recipient's** user agent, not the
sender's.

**What it lacks.**

- Which columns are filled depends on the event type *(excerpt)*. Before you conclude that `api_key_id` is empty,
  count how often it is filled per event type (for example `processed` against `delivered`), and check
  `credential_id` too. The `valkyrie-ir` report shows field population by event type.
- *(unconfirmed)* A console export filtered to a single key can have `originating_ip` filled and `api_key_id` empty.
  When that happens, the export's filter is the only basis for saying the rows belong to that key. Record the filter
  at intake (`--filter`), label findings that depend on it as "attributed by acquisition filter", and check it with
  a control: a message you know was sent with another key in the same window must be absent.
- No record of non-send API calls (see [What no customer log shows](#what-no-customer-log-shows)).

**Caps and limits.**

- **1,000,000 events per export.** No warning at the cap is documented. `valkyrie-ir` flags an export that holds
  exactly 1,000,000 records as truncated.
- **Which end of a capped export survives is not settled.** SendGrid's help article says the export keeps the
  **last** 1,000,000 events *(excerpt)*, which would lose the start of the window. *(unconfirmed)* A capped console
  export can instead keep the start of the requested window and lose the end. Record the requested window
  at intake (`--requested-start`, `--requested-end`); the report compares it with the edges it observes and says
  which end is missing. Check the edges in the report.
- The API export allows 1 request per 12 hours. The emailed download link expires after 3 days, and the presigned
  URL behind it after 5 minutes.
- *(unconfirmed)* The console can refuse further searches and exports after repeated attempts. Do not spend attempts
  on trial queries, and ask support for a bulk export from the start.
- Rows are matched by message: a time-sliced export also returns that message's events outside the slice.
- At whole-second resolution, `processed` cannot order events sent at about 160 messages a second.
- Size estimates of 40 MB per 1,000,000 rows (about 40 bytes a row) are too small for these columns. Check whether a
  file is compressed, and count records with a CSV parser, before you size storage.

**Retention.** 3 days on Essentials, 7 days on Pro and Premier, 30 days with the add-on *(excerpt)*. SendGrid's 2021
documentation says reseller and very high-volume accounts get a legacy feed that holds only the most recent 500
events; whether that still applies is not confirmed. The Activity Feed holds no data for EU regional subusers.

## Bulk export from SendGrid support

Support can export data you cannot reach yourself, but there is no documented process and the format is not known
in advance. Open the ticket on the first day. Use the [checklist below](#what-to-request-from-sendgrid-support).

`valkyrie-ir` parses a support export when it is CSV with a header row (`--source sendgrid-activity-csv`), or JSON
(`--source sendgrid-activity-json`): a JSON array of records, JSON Lines, or an object that holds the array of
records, named with `--records-key` when the object has other keys. Both are read plain, `.gz` or `.zip`. Run
`valkyrie-ir sendgrid inspect FILE` first; it prints how each column or key maps, without showing any values. Map
any column or key it does not recognize at intake, for example `--map "Event Time=ts"`. Record the ticket in
`--received-from`. A CSV export holds at most 1,000,000 events; no cap is documented for an export from support, so
the requested window and the statement of completeness asked for in the
[checklist below](#what-to-request-from-sendgrid-support) are what its coverage rests on.

## Email Logs API

Generally available since November 2025.

**Contents.**

- `POST /v3/logs` lists messages: `sg_message_id`, `from_email`, `to_email`, `subject`, `status`,
  `sg_message_id_created_at`.
- `GET /v3/logs/{sg_message_id}` returns one message in detail: `api_key_id`, `client_ip`, `teammate`, `outbound_ip`,
  and its events. These include a **`received`** event per send request, with `client_ip`, `protocol`, `useragent`,
  `api_key_id`, `api_version`, `recipient_count`, `size` and `recv_msgid`.

**Limits.**

- Up to 1,000 results per page, with no cursor. Split any time window that returns 1,000.
- Filters: message ID, subject, recipient, status, reason, categories and creation time. You cannot filter by API key
  or IP.
- One subuser per call.
- At most 100 events per message.
- Retention: 30 days *(excerpt)*.
- The rate limit is not published. Read it from the response headers.
- `api_key_id` and `useragent` can be empty. Record empty values as a coverage gap.

**What `valkyrie-ir` records** (`--source sendgrid-email-logs`). One row per response, with the offset, length and
SHA-256 of its bytes, its HTTP status and `Date` header, and what its request says it covers: the window, status set
and number of other conditions of a search's query, its limit and its subuser. The messages of the searches, the
message details and their events are stored as records; a `received` event is a send request, counted once per
`recv_msgid`, and the other events of a detail join the activity records. A search that returns as many messages as
its limit (at most 1,000) is reported as possibly truncated, a failed response as failed, and a window is counted as
covered only by complete searches, never beyond the time of the search or the 30-day retention before it. Keep the
search request bodies, the request lines of the details and the response headers next to each file: without the
request body the window of a search is not recorded. Each of these files holds at most 1 MiB, and a response file at
most 256 MiB decompressed.

## Event Webhook

SendGrid posts event batches to an HTTP endpoint you configure.

**Contents.** `sg_event_id`, `sg_message_id`, `event`, `timestamp`, `email`, `ip`, `url`, categories and custom
arguments. `ip` is SendGrid's address, or the **recipient's** for opens and clicks. It is not the sending client's
address.

**What it lacks.**

- Events exist only from the moment the webhook was configured. Nothing is replayed.
- No API key ID and no client IP.
- The signature (ECDSA over timestamp and body) can be checked offline only if the raw body and headers were kept:
  the body bytes exactly as received, the `X-Twilio-Email-Event-Webhook-Signature` and
  `X-Twilio-Email-Event-Webhook-Timestamp` request headers, and the webhook's verification key (in its settings).
  `valkyrie-ir` checks it at intake and marks a batch without them `not checkable` or `not checked`.

**What `valkyrie-ir` records** (`--source sendgrid-webhook`). One row per batch (a POST body, a logged POST, or the
events of an events-only file) with the place, length and SHA-256 of its bytes, its webhook, the values of the two
signature headers, `Content-Type` and `User-Agent`, the names of the other request headers, and the result of the
signature check: `valid`, `invalid`, `does not verify`, `not checkable` or `not checked`. Each event is stored as a
record; an event delivered more than once is counted once, and the events join the activity records. The batches
cover no time: an event they hold says nothing about the events they do not hold. A header file read with a batch
file holds at most 1 MiB, one event at most 16 MiB, and no retention applies beyond what the endpoint kept.

Turn it on during the response to capture late events.

## Stats API

Daily, weekly or monthly counts from `GET /v3/stats` and, per subuser, `GET /v3/subusers/stats`. Accounts in the EU
region use `api.eu.sendgrid.com`.

**Contents.** `requests`, `processed`, `delivered`, `bounces`, `blocks`, drops, `opens`, `clicks`, `spam_reports`.

**Limits.** Day, week or month buckets only. The time zone of the day boundary is not documented. Some metrics count
emails, not events.

`valkyrie-ir` parses Stats API JSON and compares SendGrid's daily `processed` count with the distinct messages in
the exports. A positive difference means messages are missing from the exports. Pull the stats with a new read-only
key, never with the key under investigation.

## Account configuration

The account's current state, read through the API: API keys and their scopes, teammates, subusers, Event and Parse
webhooks, verified senders, domain authentication, link branding, the IP Access Management allowlist and its recent
access attempts, templates and their versions, contact export jobs and suppression lists.

**Timestamps.**

- **No timestamps**: API keys (`GET /v3/api_keys` returns the key ID, name and scopes, with no creation or last-used
  time), teammates, subusers, verified senders, link branding and Parse settings.
- **Timestamps**: webhooks, allowlist entries, IP Access Management activity (`first_at` and `last_at` per IP),
  template versions (`updated_at`, with no author) and contact export jobs (recent ones only).

**No audit log.** The SendGrid API specification (March 2026) has no customer audit-log endpoint. SendGrid's support
article on investigating API key misuse says Email Activity and the Event Webhook do not show who created or deleted
a key, and that audit event logs "typically require higher-tier plans or enterprise-level subscriptions", without
naming the plans *(excerpt)*. Ask support for them.

The current specification sets no limit on the number of IP Access Management addresses. Older material says 1,000.

**What `valkyrie-ir` records** (`--source sendgrid-config`). The responses of 32 read-only (`GET`) endpoints, each
matched to its endpoint by the request line kept with it: one row per response with its request, HTTP status,
`Date` header and paging facts, and one record per object. The files of one pull form a snapshot, labeled with
`--snapshot` and timed with `--collected-utc`; a subuser's view (`--on-behalf-of`) is kept apart from the parent
account's. Per snapshot, each endpoint is complete, possibly incomplete, incomplete, filtered or not pulled, and
differences are stated only between snapshots in which an endpoint is complete. Objects without a timestamp read
"time unknown". Secrets and personal values (invite tokens, download links, full webhook URLs, names, addresses)
are compared by hash and written only to the restricted folder. Suppression lists hold recipient addresses and are
not read. An account holds at most 100 API keys; a file read with a response file holds at most 1 MiB, and a
snapshot file at most 256 MiB decompressed. A snapshot shows the state when it was taken and nothing earlier: take
one before containment when that does not delay it, one after, and later ones to see what changed.

## Email Activity API

`GET /v3/messages` returns message summaries: `msg_id`, `from_email`, `to_email`, `subject`, `status`, counts and
`last_event_time`. It needs the history add-on. It allows 6 requests per minute *(excerpt)*. It filters on
`last_event_time`, which changes as new events arrive, so repeated queries over the same window can return different
messages.

## Credits

`GET /v3/user/credits` returns `total`, `used`, `remain`, `overage`, `last_reset`, `next_reset` and
`reset_frequency`. A snapshot taken before the incident and one taken after it give a billing count to reconcile
against.

## Message samples (`.eml`)

A message as received. SendGrid's first `Received` header records whether the message reached SendGrid over the API
(`with HTTP`) or over SMTP, and for SMTP the client's HELO name. `X-Message-Id` equals `recv_msgid`. The encodings of
`X-SG-EID`, `X-SG-ID` and other SendGrid tokens are not documented. Treat any reading of them as inference; they
identify the abused account, not the attacker.

## DMARC aggregate reports

Receiving mail providers send daily DMARC reports per source IP for the From domain, with SPF, DKIM and DMARC
results. They give a count that SendGrid's caps do not limit. They exist only if the domain published a `rua`
address before the incident, and they cover only mail that used the customer's own From domain.

## What no customer log shows

Non-send API calls do not appear in the message logs. This includes key validation (for example `GET /v3/scopes`),
key creation and contact exports. The only customer-side traces are IP Access Management access attempts, contact
export jobs and the timestamps on configuration objects. Ask support for the rest.

## Join keys

| Key | Joins |
|---|---|
| `api_key_id` | The middle part of a key `SG.<id>.<secret>`. Strip an optional `SG.` before joining. A key found in a `.env` file or a repository joins exactly to Activity `api_key_id`, Email Logs `api_key_id` and `/v3/api_keys`. |
| `recv_msgid` | Equals `X-Message-Id`, Activity `recv_message_id`, and the part of `sg_message_id` before the first `.`. Several `sg_message_id` formats exist; do not assume one. The Email Logs `received` event links to its messages only through `recv_msgid`. |
| `sg_message_id` | Joins Email Logs, Email Activity and the Event Webhook |
| `sg_event_id` | De-duplicates Event Webhook events, where present |
| `client_ip`, `originating_ip` | Heuristic joins to the web-server logs of the host that held the key, and to IP Access Management activity |

## Collecting a large abuse window

For an incident with millions of messages:

1. **Revoke the abused key, and any full-access keys, first.** A full-access key can erase recipient data and delete
   suppressions. Export links are emailed to the account address, which an attacker may have changed.
2. **Open a support ticket the same day** for a preservation hold and a bulk export. Use the
   [checklist](#what-to-request-from-sendgrid-support).
3. **Export Activity CSV slices, oldest first.** Size each slice to stay under 60% of the cap at the observed rate:
   at 40,000 events a minute (about 57.6 million a day), that is 15-minute slices, about 96 a day. Overlap slices by
   1 minute. Split any slice that returns 990,000 rows or more. First test whether the console date filter accepts a
   time of day, and whether console exports are throttled like the API (1 per 12 hours makes this path impossible
   within retention).
4. **Take an Email Logs inventory** in `sg_message_id_created_at` windows, per subuser, splitting any window that
   returns 1,000. Fetch details for a validation sample and for the messages of interest.
5. **Turn on the Event Webhook** for late events.
6. **Snapshot the account configuration** after revocation.
7. **Hash every file at download** and keep a slice manifest: requested window, filter, row count and hash. Intake
   each slice with `--requested-start`, `--requested-end`, `--filter`, `--collected-utc` and `--expected-sha256` to
   record it in the case. Reconcile per day and per subuser against the Stats API (`processed` should match), the
   Email Logs inventory (set difference both ways) and the credits used.

## What to request from SendGrid support

Ask in writing for:

- [ ] A **preservation hold** on message and event data for the account and every subuser, from before the first
  abusive send to containment, beyond normal retention, with written confirmation of the hold.
- [ ] An **event-level export** of the whole window in CSV or JSON Lines (both are read), in UTC, with these fields:
  `api_key_id` filled on every row, `originating_ip` or `client_ip`, the user agent and protocol (HTTP or SMTP) of
  each send request, `recv_msgid`, `sg_message_id`, event type and timestamp, recipient, From, subject, outbound IP
  and reason.
- [ ] That export **twice**: filtered to the abused key, and unfiltered, so that other keys used in the window are
  visible.
- [ ] **One record per send request** (the `received` event): client IP, user agent, protocol, `recipient_count`
  and size.
- [ ] **Non-send activity** for the key and the account, with source IP and time: key validation calls, key
  creation and scope changes, teammate and subuser changes, console logins and 2FA changes, webhook, Parse and IP
  Access Management changes, and contact exports.
- [ ] **For each file**: row count, SHA-256, the query or filter that produced it, and a statement of whether the
  export is complete or capped.
- [ ] **Email Logs beyond 30 days**: whether messages older than the Email Logs retention can be searched or exported
  for the account, and for which plans.
- [ ] **The Event Webhook's deliveries**: for a webhook configured before the incident, the batches SendGrid posted
  in the window (it does not replay them to the endpoint), and the verification key in use at the time when
  signature verification has since been turned off or on.
- [ ] **Configuration history**: who created, changed or deleted API keys, teammates, subusers, webhooks, Parse
  settings, senders and IP Access Management entries in the window, with times and source IPs, since the API gives
  the current state only.

Hash every file on receipt. Keep the ticket thread with your slice manifest as the record of how the data was
obtained, and record the ticket in `--received-from` at intake.

## Not yet settled

These points decide how far an export can be trusted. Settle them with a test account or with support, and check
them against the report for your case:

- whether a capped Activity export keeps the newest or the oldest 1,000,000 events;
- whether `api_key_id` and `credential_id` are filled for each event type, and for SMTP sends as well as API sends;
- whether console exports are throttled, and how;
- Activity retention by plan;
- whether reseller and very high-volume accounts get only the legacy 500-event feed, which would rule out
  time-sliced exports;
- the resolution of the `processed` timestamp.

## Sources

- SendGrid OpenAPI specification: [`twilio/sendgrid-oai`](https://github.com/twilio/sendgrid-oai), commit `fb95a93`
  (2026-03-24).
- Archived SendGrid documentation: [`sendgrid/docs`](https://github.com/sendgrid/docs), commit `c3eb3fe`
  (2021-06-11).
- The `sendgrid` Python SDK 7.0.0rc2, generated from the specification (credits model, Email Activity endpoints).
- SendGrid support articles on the Email Activity CSV export and on investigating API key misuse
  (support.sendgrid.com), read through search excerpts.
