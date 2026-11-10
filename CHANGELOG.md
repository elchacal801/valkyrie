# Changelog

All notable changes to VALKYRIE are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version numbers follow
[Semantic Versioning](https://semver.org/) from 1.0.0.

## [Unreleased]

Development version: `valkyrie-ir` 0.2.0.dev1.

### Added

- **`valkyrie-ir`**, an offline command-line tool for SendGrid exports (`src/valkyrie_ir/`; Python 3.10 or later;
  depends on DuckDB). Commands:
  - `case init`: creates a case (`case.json`, `evidence/`, `analysis/valkyrie/`, `reports/`, and the hash-chained
    audit log `logs/valkyrie-audit.jsonl`).
  - `case repair` (with `--dry-run`): recovers a case after an interrupted intake. It restores the last recorded
    `case.json` from `logs/manifests/`, removes store rows and zip extractions that no manifest entry refers to, and
    refuses any other difference.
  - `sendgrid inspect`: shows how an export's columns map, without reading any values.
  - `intake`: hashes and parses Email Activity CSV exports (plain, `.gz` or `.zip`) and Stats API JSON, and records
    the requested window, export filter, supplier and collection time.
  - `evidence annotate`: records or corrects that metadata afterward; on a zip, for every member.
  - `sendgrid report`: writes the triage report as Markdown, JSON and CSV tables.
  - `show`: prints one verbatim record by its record ID.
  - `verify`: re-hashes evidence and outputs, re-checks every stored record against its original values, and checks
    the audit chain, optionally against a head recorded elsewhere (`--expect-head`).
  - `sendgrid recipients --include-personal-data` (and `--delete`), `sendgrid enrich-export`,
    `sendgrid enrich-import` and `sendgrid enrich-run` (below).
- **Intake** keeps the provenance of every record and refuses input it cannot account for:
  - every file is hashed before it is read, and `--expected-sha256` checks it against a collection-time hash;
  - every record keeps its evidence ID, position, record ID and a hash of its original values; records that do not
    parse are stored with their physical line numbers, not dropped;
  - every physical line is accounted for. Records swallowed by an unclosed quote stop the intake unless
    `--accept-unaccounted-lines` is given. A data row in place of a header is refused;
  - a file that is not valid UTF-8 is refused unless `--encoding` is given (`cp1252` for files re-saved by Excel).
    Little-endian UTF-16 is read; big-endian UTF-16 is refused;
  - `--ts-format` is tried before the built-in timestamp formats, and `--assume-tz` sets the zone of timestamps
    without an offset. Timestamps before 2009-01-01, or two days or more after the intake, are kept verbatim but not
    used as times;
  - zip members are parsed one by one. A member that is not the requested source, or cannot be parsed with the
    options given, is recorded as not parsed with the reason; intaking the zip again with other options parses only
    those members. Encrypted zips and unsupported compression methods (such as Deflate64) are refused;
  - a multi-file intake commits each file to the case and the audit log before reading the next. Re-running the
    same command skips files already in the case;
  - repeated Stats API values for one day, scope and metric are not added together: the highest is used and all are
    listed. Weekly and monthly Stats files are detected from their dates.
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
  (`analysis/valkyrie/shareable-key.secret`), so a reader cannot test guesses against them. Section 12 states how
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
  recipient addresses. It writes them to a folder under `analysis/valkyrie/restricted/` that only the owner can open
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
  - the Claude Code skill `/sendgrid-enrich` (`skills/sendgrid-enrich/`, linked from `.claude/skills/`) or
    `sendgrid enrich-run` fills the answers. `enrich-run` supports Anthropic, OpenAI, Gemini and OpenAI-compatible
    servers such as a local Ollama. It reads API keys from the environment only and refuses a key with a control,
    space or non-ASCII character; a reply that contains a secret key is not used or kept. It needs
    `--allow-external` for a hosted endpoint, checks the export before sending, never follows redirects (a redirect
    stops the run and is named by its target's host and port only, and without a host that holds part of a key or
    credential), refuses replies over 4 MB, bounds each whole request with `--timeout` (at most 3600 seconds), tries a request up to 3
    times on a network error or timeout and up to 5 times on HTTP 408, 409, 429, 500, 502, 503, 504 or 529, and
    keeps every request as sent, with its response or error, in a transcript. The privacy gate checks every answer
    value: one that holds a recipient address is rejected and asked again without the value (a wrong key or
    vocabulary value is not quoted back either), and in the others e-mail-like text becomes `<email>` and recipient
    names are masked; transcript responses are kept the same way, also read with their JSON escapes decoded, with a
    value that still holds a recipient address withheld. Answers received before a stop are kept and imported; after
    an interruption or an unexpected error they are kept and recorded, not imported, and the command that imports
    them is printed. It exits 1 when the evidence changed after the export;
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
- Documentation: getting started, the SendGrid triage guide, the SendGrid evidence sources reference, the roadmap,
  the host-forensics agent guide, and a synthetic SendGrid example (`examples/sendgrid/`).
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

- License: the Apache License 2.0 (`LICENSE`) replaces the MIT License. `NOTICE` holds the copyright and
  third-party notices. Copies obtained under the MIT License keep it.
- Scope: offline, evidence-preserving incident response and threat-intelligence analysis on evidence already
  collected, across host and endpoint, identity, cloud, SaaS, AI, email and messaging, network and edge, and threat
  intelligence, on one core. The SendGrid source pack is available; the other sources are planned, among them a
  host-forensics pack that imports SIFT tool output and Mulder case files (files only, never the Mulder package). See
  `docs/roadmap.md`.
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

  Files that earlier builds wrote with the former names still work. Those builds (up to commit 028703f) also report
  version 0.2.0.dev1, so the names in a file, not the version a case or report records, tell them apart.
  `sendgrid enrich-import` and `sendgrid enrich-run` read an enrichment export, answer files and model answers that
  use the column `organisation` or the sector `religious organisation` as `organization` and
  `religious organization` (an answer file with both column names is refused), and `sendgrid report` and `verify`
  read a case store and import copies that hold the former names.

### Deprecated

- The host-forensics MCP server, the `/investigate` skill and the hooks receive security and correctness fixes only.
- `analyze_cloud_logs` leaves the MCP server at v0.3.0 and is deleted at v1.0.

### Fixed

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
  includes the organization domain). Section 12 describes the series span rule the code uses (the 400-day stretch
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
  marked as lower bounds. In the comparison with the Stats API, a day no export covers and without sends reads
  `not covered` and `n/a` instead of "the exports hold 0 (0.0%)", also when it holds late opens or clicks; every day
  states how many of its minutes the covered intervals take up and in how many of them the exports hold sends ("have
  send events in N of them"); section 1 gives that number for a day covered only in part; and a day covered in part by a capped export whose missing records cannot be placed reads as a lower bound.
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
