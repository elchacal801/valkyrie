# Security policy

## Supported versions

VALKYRIE is pre-release. Only the default branch receives security fixes.

| Version | Supported |
|---|---|
| Default branch (`valkyrie-ir` 0.3.0.dev1) | Yes |
| 0.1.0 | No |

## Reporting a vulnerability

Report vulnerabilities **privately**, through GitHub private vulnerability reporting: on the repository's
**Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/elchacal801/valkyrie/security/advisories/new)).

- Do not open a public issue for a vulnerability.
- Do not include real case data or evidence. A minimal synthetic reproduction is best.

The maintainer aims to acknowledge reports within 7 days and agrees a disclosure timeline with the reporter.
Reporters are credited unless they prefer otherwise.

## Threat model

VALKYRIE analyzes **attacker-controlled data**. Exports, logs, disk images, memory, file names, e-mail subjects,
sender names, OAuth app names and user agents can all be crafted by the adversary under investigation. These are
vulnerabilities:

- **Evidence spoliation**: any way VALKYRIE code (`valkyrie-ir`, the MCP server, the hooks or the installer) can
  write to, modify or delete evidence.
- **Code or command execution** from tool inputs or evidence content: shell or code injection, unsafe
  deserialization, path traversal in output locations.
- **Audit-trail tampering**: forging, dropping or silently corrupting entries in `logs/valkyrie-audit.jsonl`,
  `logs/tool-execution.jsonl`, `logs/raw/` or `logs/claude-tool-calls.jsonl`.
- **Prompt injection that escalates**: evidence content that makes an agent act beyond analysis (writing outside
  the case directory, sending data out, disabling logging) through VALKYRIE's tools or configuration, including the
  permissions the installer writes and the tools a skill pre-approves.
- **Data exposure**:
  - `valkyrie-ir` opening a network connection from any command other than `sendgrid enrich-run`, or sending data
    to any endpoint other than the one named for it;
  - `valkyrie-ir` writing recipient addresses anywhere other than the restricted folder;
  - the host-forensics agent sending case data anywhere other than the model provider the operator configured.

Out of scope: vulnerabilities in Claude Code, in a model, or in third-party forensic tools (report those upstream),
and attacks that need the operator to disable the protections below on purpose.

## `valkyrie-ir` data handling

**Offline by default.** Every command runs without network access, except `sendgrid enrich-run`.

**Evidence is never written.**

- `valkyrie-ir` writes only `case.json` and files under the case's `analysis/`, `reports/` and `logs/` folders.
- Every output path is resolved (symbolic links followed) before it is opened. A path inside an evidence folder, on
  an evidence file, or on a hard link to an evidence file is refused. Output folders that are symbolic links are
  refused.
- Intake refuses evidence placed in a folder that `valkyrie-ir` writes to, and warns when an evidence file, or a
  file read with one (response or request headers, request lines, request bodies, a verification key), is writable.
  Make evidence read-only yourself: `chmod -R a-w CASE/evidence`.

**Every change is audited.**

- Every command that changes a case appends an entry to `logs/valkyrie-audit.jsonl`, a SHA-256 hash chain that
  records the hashes of the command's inputs and outputs.
- Most commands print the audit head when they finish, `valkyrie-ir verify` prints it too, and each report records
  the head it was made from. `valkyrie-ir verify CASE --expect-head HASH` checks the chain against a head recorded
  elsewhere.
- The chain has no key. Entries cut from the end, or a log rewritten with recomputed hashes, are detected only
  against a head recorded outside the case.

**No recipient addresses in shareable outputs.**

- Reports, CSV tables, enrichment exports and the question rows `enrich-run` sends show recipients only as counts
  and domains. E-mail-like text in subjects, bounce reasons and sender display names is replaced with `<email>`
  (including `(at)`, `&#64;`, `%40` and full-width forms), and so is a recipient address of the case written with
  spaces (`name at domain`).
- A privacy gate enforces this. Before a report or an enrichment export is hashed and recorded, it searches every
  file the command wrote for every recipient address of the case in any normalized form (any case or width,
  invisible characters, `mailto:`, a `+tag`, `(at)`, `%40`, `[.]`, `(.)` or `(dot)`, a Unicode domain with its
  accents or its `xn--` form, or at the end of a longer local part after `%`, `=`, `/`, `?`, `~` or `#`, as in
  `fe80::4%jo@domain`). One found refuses the command with exit code 3: the files just written are deleted,
  and the message names the file and line, never the value. `enrich-run` checks every question row the same way
  before its first request and sends nothing when one holds a recipient address.
- Model and analyst answers are checked the same way before they are written or imported: a value that holds a
  recipient address is rejected (`enrich-run`, which asks again once without repeating the value) or refuses the
  import (`enrich-import`, exit code 3, naming the file, line and column). In the other values, e-mail-like text
  becomes `<email>` and recipient names are masked. Each value is checked with its invisible and format characters
  removed, as the gate reads text, so a soft hyphen or zero-width space inside a name does not hide it. A stored
  answer that holds a recipient address is shown as `<withheld: holds a recipient address>`, and the report names
  its import and key.
- Recipient mailbox names are masked by lookup in a name set built per case: every local part, the same without its
  `+tag`; for a local part with `.`, `_`, `-` or `+`, its parts joined with a space and without separators (two parts
  also reversed); and two neighboring parts in either order with one separator (`first_last`, `Last, First`,
  `F. Last`). The parts themselves are used only next to their owner's domain or in their owner's records. Text is
  compared after Unicode NFKC, removal of invisible and format characters (zero-width characters, bidi controls, the
  soft hyphen, variation selectors, the blank Braille pattern), case folding, stripping of accents and enclosing
  marks, and a short hand-made table of look-alike letters; letters written apart are also read joined. In subjects,
  bounce reasons, From local parts, From domains (the labels in front of the public suffix, an `xn--` label in its
  Unicode form), display names and link hosts, a mailbox or joined name of 3 or more characters and a name pair are
  masked wherever they appear; the record's own recipient's names whatever their length; in text sent to an
  organization, the names of its recipients also inside a word written in camel case; a colleague's mailbox name of
  1 or 2 characters in text sent to the same organization domain (one that is a common word, such as `is`, only in
  text sent to at most three organization domains; for subjects decided over the subjects that are the same with
  their numbers read as one); and every name of a recipient whose domain the text names. A text's masks are decided
  once over every record that holds it and are the same in every row. After the outputs are written, the gate masks
  any name of 4 or more characters (with a letter) from the set, and any name pair, that is still outside a mask,
  before the outputs are hashed.
- The lookup does not know what a word means: an ordinary word that equals a recipient's mailbox name is masked in
  every text. It does not mask a mailbox name of 1 or 2 characters in text sent neither to that recipient nor to its
  colleagues, look-alike letters outside its short table, or other personal data that the sender wrote into a
  subject or display name, such as a person's name that is not a mailbox name or a phone number. Treat subjects as
  personal data.
- From addresses and recipient addresses are compared normalized (Unicode NFKC, case folded, invisible characters
  removed, trailing dot and `mailto:` removed, `%40`, `(at)` and `&#64;` read as `@`, display names stripped,
  internationalized domains in their ASCII form, a `+tag` ignored). A From address equal to the same record's
  recipient is withheld. One that is a recipient address anywhere in the case is shown as
  `<recipient address>@<domain>` and listed in full only in the restricted export. Campaign keys are hashes of the
  grouping sender and template, both masked, so they cannot be used to test guesses of a masked address. The
  shareable report, which leaves the grouping out, uses HMAC-SHA256 keys under a secret kept in the case
  (`analysis/valkyrie/shareable-key.secret`), so its readers cannot test guesses of a hidden sender domain, From
  local part or subject either.
- The shareable report never shows a value of the `originating_ip` column that is not a plain IP address (an
  address with a zone suffix, in brackets, or text), a link host that is not a host name (one that percent-encoding
  filled with a path or query, or with a label longer than DNS allows), nor a From domain that is not a domain name
  (one with a path, a query or white space after it); each kind is counted in one row. An organization with fewer
  than 5 recipients is folded, and its domain or label inside a sender or link domain (also with look-alike digits,
  split over labels or in the suffix) is shown as a placeholder. A person's name in an attacker's domain is shown
  unless it is a recipient's full name or the domain was made for that recipient.
- In both reports, a label of a From domain or link host that holds an e-mail address in hex or base64 (any letter
  case) is shown as `<email>`. Other encodings are not read.
- `valkyrie-ir sendgrid recipients --include-personal-data` is the only command that writes recipient addresses,
  and the only one that writes the personal data and secrets of configuration snapshots (the account's users, its
  sender identities, invite tokens, download links and full webhook URLs). The reports show those values masked, as
  counts or as hashes. It refuses to run without that flag. It writes to
  `analysis/valkyrie/restricted/recipients-<time>/` with
  owner-only permissions (folder 0700, files 0600) and hashes every file into the audit log; a symbolic link at
  `restricted/` or at the folder is refused. On Windows, Python cannot set these permissions: the folder keeps the
  access rights it inherits from the case folder. `sendgrid recipients --delete FOLDER` deletes such a folder and
  records the deletion; the addresses and the account data remain in the evidence and the store.
- Of the HTTP headers kept with Email Logs, Event Webhook and configuration files, the store keeps the values of
  `Date` and `X-RateLimit-*` (responses) and of the two signature headers, `Content-Type` and `User-Agent` (webhook
  POSTs). Of every other header, `Authorization` among them, it keeps the name only. The evidence file still holds
  the value: the report says how many webhook POSTs were saved with an `Authorization` header.
- The Event Webhook signature is checked offline, with the standard library, against the verification keys in the
  case. `valkyrie-ir` never opens a URL found in the evidence and never tests a token or key.
- `valkyrie-ir show` prints one record as stored at intake, which can contain personal data, to the terminal with
  a warning. Control and format characters in it are printed as JSON `\u` escapes.
  It writes no file and is recorded in the audit log.

**Enrichment.**

- `sendgrid enrich-export` writes organization domains, senders and subjects with their counts to
  `analysis/valkyrie/enrichment/export-<time>/`, with the masking described above, and the privacy gate checks the
  files before the export is recorded. It writes no recipient addresses. Subjects can still contain other personal
  data.
- `sendgrid enrich-run` sends only the question columns of that export (organization domains with counts and
  offline hints; senders, subject templates and example subjects with counts and a script and language guess), and
  only to the endpoint named with `--provider` and `--base-url`. With `--provider bedrock` that is Bedrock Runtime
  at `bedrock-runtime.<region>.amazonaws.com` in the customer's AWS account; with `--provider vertex` it is the
  Vertex AI endpoint of the region (`<region>-aiplatform.googleapis.com`; `aiplatform.googleapis.com` for `global`;
  `aiplatform.us.rep.googleapis.com` or `aiplatform.eu.rep.googleapis.com` for `us` or `eu`) in the customer's
  Google Cloud project. `--base-url` replaces either host.
- An endpoint on the same machine (a loopback address) is contacted directly. Any other endpoint, including one on
  the local network, needs `--allow-external` and must use `https`.
- Credentials are read from the environment: API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` or
  `GOOGLE_API_KEY`, and `VALKYRIE_LLM_API_KEY` for an OpenAI-compatible server), a Bedrock API key
  (`AWS_BEARER_TOKEN_BEDROCK`) or AWS access keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
  `AWS_SESSION_TOKEN`), and a Google OAuth access token (`GOOGLE_OAUTH_ACCESS_TOKEN`). `valkyrie-ir` reads no
  credential file or profile itself. For Vertex AI without that variable, `valkyrie-ir` runs `gcloud auth print-access-token` without a shell, with no input, a 60-second limit
  and a 64 KiB limit on what it prints, and discards its error output; `gcloud` may contact Google itself to refresh
  its token. Only the chosen provider's credentials are read. A key or credential holding a control character,
  space, quote, backslash or non-ASCII character is refused without being shown.
- Credentials go only to the provider's endpoint, in request headers, which are never kept. AWS secret keys never
  leave the machine: requests are signed with AWS Signature Version 4, which sends the access key ID and the
  signature, and for temporary credentials the session token (`X-Amz-Security-Token`). Redirects are never followed,
  so credentials and questions go only to the endpoint named. A redirect is reported by its target's host and port
  only, never its user name, password, path or query, and without a host when the `Location` holds a key,
  credential or request signature of 12 characters or more (as written or percent-decoded), when the host shares 6
  or more letters and digits in a row with one (case and other characters ignored), or when the URL or host is not
  valid.
- One rule covers the API key, every cloud credential and the signatures of the latest AWS requests: one of 12
  characters or more is a secret. A reply that contains a secret is neither used nor kept (the request counts as
  failed, and with HTTP 401 or 403 the run stops). The reply is checked as written, once its JSON is decoded, in the
  model's text with its text parts joined, and in the answers' JSON in that text once decoded, so a secret split
  across parts or written with JSON escapes is found. Error messages, the transcript and the audit log show
  `<api key>` or `<credential>` in place of a secret, so no secret is written to the case or printed. A shorter
  value, such as the placeholder `ollama` that local servers accept, is not treated as a secret.
- Replies over 4 MB are refused unread, and `--timeout` bounds each request to every provider as a whole.
- Every request body is kept, as sent, in `llm-<time>/transcript.jsonl` inside the export folder, with its response or
  its error, and the transcript is hashed into the audit log. The response is kept with e-mail-like text as `<email>`
  and recipient names masked; a value that still holds a recipient address is withheld. The model's text is also read
  with its text parts joined and its JSON escapes decoded, and as an answer value is read (control characters and line
  breaks as spaces): a recipient address or name that cannot be masked where it is written (split across parts, inside
  or outside the answers' JSON, with a control character or a line break inside it, also in the start kept of a reply
  over 256K characters) withholds the whole response. With recipient masking off (`--no-recipient-column`), every
  transcript record says so. The question files are checked against their recorded hashes before anything is sent.
- Answers are checked against the export's keys and fixed vocabularies and by the privacy gate (above) before they are
  written or imported, and reports show them in a section labeled "model-generated, unverified". Subjects and senders
  are attacker-controlled, so treat model answers as unverified context.
- The `/sendgrid-enrich` Claude Code skill has no `allowed-tools`: its file writes and commands go through your
  normal Claude Code permission settings.

## Host-forensics agent: boundaries and defense in depth

The host-forensics agent is the MCP server, the `/investigate` skill and the hooks. Each protection layer, and what
it holds against:

| Layer | Kind | What it covers |
|---|---|---|
| Read-only evidence (OS mount options, file ownership) | **Boundary** | The only control that holds against an agent with a shell. Always use it. |
| Claude Code permission rules (`Edit(//cases/**/evidence/**)` deny) | Boundary for Claude's file tools | Covers Claude Code's built-in file-editing tools and the shell file commands and redirections it recognizes. Does not constrain MCP tools or processes started from Bash. Covers only the paths it names: add a rule for evidence outside `/cases` or `/mnt/evidence`. Use the Claude Code Bash sandbox if Bash is enabled. |
| MCP server write guard (`denylist.check_write_path`) | Boundary for VALKYRIE's own tools | Requires `VALKYRIE_EVIDENCE_PATH` to be set when Claude Code starts. |
| PreToolUse hook (`.claude/hooks/pre_tool_use.py`) | Defense in depth | Parses common shell patterns. It cannot anticipate every command form, so never rely on it alone. |
| Audit logs: `logs/tool-execution.jsonl` (MCP server) and `logs/claude-tool-calls.jsonl` (`post_tool_use.py` hook) | Detection | Both are hash chains (`prev_hash`, `entry_hash`), checked with `mcp-server/audit_verify.py` and `post_tool_use.py --verify`. They make tampering detectable, not impossible: the chains have no key, so entries removed from the end, or a log rewritten with recomputed hashes, are detectable only against a head recorded outside the agent's reach (`--head`, then `--expect-head`). Files under `logs/raw/` are not chained; a `.out` file is checked against the `output_sha256` of its log entry, and RECmd's JSON (`.recmd.json`) has no hash in the log. The MCP log records runs that completed, timed out or could not start (missing binary), but not calls refused before running (denylist, invalid input). The hook logs tool calls that ran (succeeded or failed) and auto-mode denials; other calls rejected before they run (deny rules, the PreToolUse hook, manual denials) leave no entry. |

### Skill pre-approvals

A Claude Code skill's `allowed-tools` frontmatter **grants approvals**: the listed tools run without a permission
prompt for the whole turn that invokes the skill, and an autonomous `/investigate` run is a single turn. Deny and
ask rules still take precedence.

- `/investigate` lists only VALKYRIE's MCP tools, Read, Glob, Grep and the subagent tools. It does not list Bash or
  Write, so shell commands and file writes go through your normal permission settings.
- `/sendgrid-enrich` lists no tools.

Any change that adds a tool to `allowed-tools` is a security-relevant change. A bare `Bash` entry would pre-approve
every shell command, including interpreter one-liners that no deny rule or hook matches.

## Operator guidance

For `valkyrie-ir`:

- Copy exports into the case's `evidence/` folder and make them read-only (`chmod -R a-w CASE/evidence`).
- Record the latest audit head (printed by `valkyrie-ir verify CASE`) somewhere outside the case. Check it later with
  `valkyrie-ir verify CASE --expect-head HASH`.
- Run `valkyrie-ir verify CASE` before you share a report.
- Keep the restricted recipient files inside the case, and share them only with people who need them.
- Before `sendgrid enrich-run` with a hosted provider, confirm that the case owner allows sending organization
  domains, senders and subjects to that provider. A local model keeps the data on the machine.

For the host-forensics agent:

- Work on a **copy** of the evidence, mounted read-only, and record its hash before and after analysis.
- Export `VALKYRIE_CASE_DIR` and `VALKYRIE_EVIDENCE_PATH` before launching Claude Code, so auditing and the MCP
  write guard are active. If the evidence is outside `/cases` and `/mnt/evidence`, add an
  `Edit(//<evidence path>/**)` deny rule for it (see [Host-forensics agent](docs/host-forensics-agent.md)).
- At the end of a session, record the head of both audit logs
  (`python3 mcp-server/audit_verify.py --head <log>`, `python3 .claude/hooks/post_tool_use.py --head <log>`)
  somewhere the agent cannot write.
- Case data (tool output) is sent to the model provider. Check that this is permitted for the engagement, and
  minimize or redact where required.
