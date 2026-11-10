# User decisions and instructions about v0.3.0, with the recommendations they answered

Quotes are exact. Typed user messages are marked USER; the answers to the one multiple-choice question set are quoted from its tool result. Assistant text is quoted only where it is the recommendation or question the user answered, or where the assistant recorded a choice the user delegated to it. Material about the lab, test tenants, trial subscriptions, domains and an attached file is left out ([removed: privacy gate; present in log]).

Left out entirely under the privacy gate: four USER messages between 2026-10-11T21:03:50Z and 21:56:23Z, one at 2026-10-12T03:53:45Z, and the assistant replies to them (all about the lab and test tenants), plus the fourth question of the 18:30:48Z set (whether to create trial tenants) and its answer.

## 1. 2026-10-11T11:56:02Z USER

> While that’s going, what’s next?

### Assistant reply, 2026-10-11T11:56:29Z (the v0.3.0 part and the questions it asked; verbatim)

> **4. v0.3.0: Entra ID and Microsoft 365 (about January 2027)**
>
> This is the big one.
> - **Sources:**
>   - Entra ID: sign-in logs of all four types, the directory audit log and ID Protection.
>   - Microsoft 365: the Unified Audit Log and Exchange message trace.
>   - Tenant snapshots: rules, OAuth grants, auth methods, Conditional Access and app credentials.
>   - Read from Microsoft-Extractor-Suite, Graph, the admin portals and PowerShell exports.
> - **Session and token pivots** across sign-ins, audits and Microsoft 365 records.
> - **Core additions every later source reuses:**
>   - coverage codes;
>   - field states (missing column vs empty vs redacted);
>   - the time model;
>   - snapshot intake and diff;
>   - a findings ledger that re-checks every citation and only a person can approve.
> - **Playbooks:** adversary-in-the-middle (AiTM) session theft leading to business email compromise, help-desk takeover, device-code phishing, illicit consent, password spray and a persistence sweep.
> - **Detections:** at least ten, each with positive and negative test cases.
> - **Also:** a Claude Code plugin and a published evaluation.
> - **Retired:** `analyze_cloud_logs` leaves the MCP server.
>
> **What I need from you to start v0.3.0:**
> - **A test tenant or sanitized exports.** [removed: privacy gate; present in log]
> - **Which playbooks and detections come first** among the ten required. I'd suggest AiTM session theft leading to business email compromise, illicit consent and device-code phishing, as the most common now.
>
> I can start the v0.3.0 design (core additions and the Entra sign-in parser first) while the review runs and #7 waits. That work would sit on its own local branch, so nothing collides.

## 2. 2026-10-11T12:31:53Z USER (the instruction that started v0.3.0)

> Yes start, I don’t have test data now but can we build it? Also make sure we have coverage if not we can expand from 10 playbooks, so do research on this.

The main agent recorded it in its resume note at 12:36:37Z as (verbatim): `User asked: start v0.3.0; build test data without a tenant; research coverage, expand beyond 10 playbooks/detections if needed.`

### Assistant reply, 2026-10-11T12:36:48Z (verbatim; two sentences about a test tenant and its budget cut)

> I've started v0.3.0, and yes, we can build the test data ourselves.
>
> **Test data without a tenant.** The plan is a synthetic tenant generator, built like the SendGrid synthetic export but across all the Microsoft sources:
> - **Ordinary activity:** users, devices, apps, sign-ins, mail and files.
> - **Labeled attacks:** each scenario is marked so a test knows what should and shouldn't be found.
> - **Linked records:** the same session and token IDs appear in the sign-in logs, the audit logs and the M365 audit log, as in a real tenant.
> - **Every export format:** Graph JSON, Log Analytics exports, diagnostic storage files, M365 audit CSVs and Microsoft-Extractor-Suite output.
> - **Built-in collection problems:** truncated exports, missing fields and logs that have aged out, so the coverage checks get tested too.
>
> All of it comes from Microsoft's published schemas and is labeled as not a real capture. [removed: privacy gate; present in log]
>
> **Coverage check.** The earlier research this month defined 9 playbooks and 10 required detections. Six researchers are now testing that list against what attackers actually do in late 2026, each from a different angle:
> 1. Microsoft's own threat reports and named attacker groups.
> 2. Industry incident-response reports with numbers on how often each attack type happens.
> 3. Attacker tools, and the exact traces each leaves in the logs.
> 4. Detection rules others have already published, as a signal of agreement.
> 5. How practitioners structure these investigations.
> 6. What changed in 2025–2026 that the release must handle, such as Copilot and AI-agent audit records and Microsoft's logging changes.
>
> The results become a coverage table showing each attack pattern, how common it is, which logs show it and which playbook or detection covers it. From that comes a recommendation on whether to add playbooks or detections beyond the current 9 and 10, and which ones. Every cited source is then checked against its page, and a reviewer playing an experienced M365 incident responder challenges the recommendations.
>
> **Design.** The first v0.3.0 design will be written from those results and the current code. It covers the shared core, the Entra and M365 parsers, detections, playbooks, the findings record that only a person can approve, the generator, privacy and a build order. Two independent reviews will challenge it before it reaches you.
>
> Both this and the v0.2.0 review are running in the background. When they finish I'll bring you the coverage answer, the test-data plan and the design, including any decisions that are yours to make.

## 3. 2026-10-11T18:30:39Z assistant recommendation, then the 18:30:48Z question set

### Recommendation text (verbatim; the real-capture paragraph and the trial-window sentences are cut)

> **Do the current 9 playbooks and 10 detections cover the attacks that matter? Partly.**
>
> The plan assumed a well-licensed tenant (E5 or P1/P2) collected early. The common real case is different:
> - Entra ID Free or a Business plan.
> - Collected after the 7-day sign-in retention has expired and after remediation.
> - The M365 audit log is the main evidence.
>
> The plan neither starts from that case nor tests against it.
>
> **What the research recommends:**
>
> *Playbooks: 10*
> - P1–P5 become branches of one compromised-identity scoping playbook. At intake you rarely know how the attacker got in, and "initial access undetermined (sign-ins expired)" is a valid answer.
> - New P10: an investigation that starts from a phishing or payment-fraud message. It covers the frequent case where there may be no internal compromise at all.
> - The proposed admin-compromise playbook (P9) folds into the persistence sweep (P6).
> - Three wait for sources scheduled later: Teams-to-remote-access, insider theft and cloud-stage ransomware.
>
> *Detections: 12 required (up from 10), plus 11 "should"*
> - Required adds:
>   - D02-lite: first-seen infrastructure, built on the M365 audit log.
>   - A "password used without MFA" stage in D04.
>   - Federation backdoor (D10), audit half.
> - The should tier includes:
>   - tenant security controls switched off;
>   - authorization-code phishing that uses Microsoft's own apps;
>   - eDiscovery abuse;
>   - guest, cross-tenant and partner access;
>   - reuse of an existing service-principal secret;
>   - Teams external first contact.
> - Every required detection must give a result on audit-log-only evidence, or say "not evaluable".
>
> *Eight core items, without which detections go silently blind*
> - how Microsoft hides newer field values unless the export asks for them;
> - each collector's limits and caps;
> - schema changes by date;
> - dated reference files of app IDs and tool fingerprints;
> - your own IP-to-ASN file;
> - an actor model;
> - objects rebuilt from their creation events, so deleted ones still show;
> - a snapshot of deleted directory items.
>
> The completeness critic found more that I'd add:
> - alert, quarantine and outbound-spam records that are already in the audit log;
> - Exchange's own app permissions, which Entra's views miss;
> - SMTP AUTH settings per mailbox;
> - the timeline, pivot and IOC-sweep commands, which dropped out of the design.
>
> **Can we build the test data without a tenant? Yes, in three layers:**
> - **Real public captures**, committed as small excerpts with attribution: Splunk attack_data, OTRF, the Azure-Sentinel lab, Splunk BOTS v3, the CISA ScubaGear sample, and optionally the Invictus IR dataset (CC BY 4.0).
> - **A synthetic tenant generator** with 24 attack scenarios, each paired with harmless lookalikes. It writes the expected results alongside the data and deliberately breaks collection: caps, expired windows, missing fields, damaged exports.
> - **Limits:** synthetic data proves the logic but can't prove that real exports look as documented, or measure false positives. No parser ships until it has been compared with a real sample.
>
> [removed: privacy gate; present in log]
>
> **Schedule:** the design sizes the work at about 176 engineer-days. That figure assumes a human maintainer; our build pace differs. [removed: privacy gate; present in log] The design recommends splitting the release, which I agree with:
> - **v0.3.0:** intake and coverage only. This tells an analyst what the evidence covers and which retention deadlines are close.
> - **v0.3.1:** detections and playbooks.
>
> Of the 249 citations checked, 23 were only partly supported and 1 not at all. All were corrected in the revision.
>
> The full material is in the scratchpad under `v030/out/`: `coverage-answer.md`, `coverage-matrix.md`, `test-data-plan.md`, `design.md` and `critic.md`. I can also turn it into a single page if that's easier to read.
>
> Some of this is yours to decide:

### The questions as asked (AskUserQuestion, 2026-10-11T18:30:48Z; three of four shown)

**How should v0.3.0 ship?** (header `Release`, multiSelect False)

- `Split release (Recommended)`: v0.3.0 = Entra/M365 intake and coverage (audit log, portal sign-ins, Extractor-Suite output, coverage report and deadlines); v0.3.1 = detections and playbooks.
- `One full release`: Ship everything (core, parsers, 12 detections, 10 playbooks, plugin) together as v0.3.0, later date.

**Which of the completeness critic's additions should go into v0.3.0 scope?** (header `Scope adds`, multiSelect True)

- `Alert/quarantine/spam records`: Defender for Office, alert, quarantine and outbound-spam (restricted sender) records already in the audit log; feeds the phishing triage and blast radius.
- `Exchange app RBAC + SMTP AUTH`: Snapshots for Exchange's own app permissions (invisible to Entra views) and per-mailbox SMTP AUTH / legacy protocol settings.
- `Timeline, pivot, IOC sweep`: Analyst query commands (timeline, pivot by session/IP/app, tenant-wide IOC sweep) and a Timesketch/JSONL export.
- `Hawk / DFIR-O365RC files`: Recognize output of these collectors and mark completeness as not evaluable instead of misparsing it.

**The Invictus IR Microsoft 365 dataset is CC BY 4.0. May small excerpts be committed as test fixtures with attribution in NOTICE?** (header `Invictus`, multiSelect False)

- `Yes, with attribution (Recommended)`: Real capture excerpts with provenance; CC BY 4.0 data alongside Apache-2.0 code with a NOTICE line.
- `Shape reference only`: Use it to check field shapes and logic, never commit it.

### The user's answers (tool result, verbatim)

> The user answered: "How should v0.3.0 ship?"="Split release (Recommended)", [removed: privacy gate; present in log], "Which of the completeness critic's additions should go into v0.3.0 scope?"="I’ll let you choose, use your best judgment", "The Invictus IR Microsoft 365 dataset is CC BY 4.0. May small excerpts be committed as test fixtures with attribution in NOTICE?"="Yes, with attribution (Recommended)". Read the answers carefully — they may request clarification, changes, or that you not proceed — and follow what they actually say.

So the user decided:
- **Release:** "Split release (Recommended)": v0.3.0 is Entra ID and Microsoft 365 intake and coverage; v0.3.1 is detections and playbooks.
- **Scope additions from the critic:** "I’ll let you choose, use your best judgment" (delegated to the assistant; see section 4).
- **Invictus IR dataset:** "Yes, with attribution (Recommended)": small CC BY 4.0 excerpts may be committed, with a NOTICE line.

## 4. How the assistant used the delegated choice (2026-10-11T18:56)

Resume note written at 18:56:16Z (verbatim, one line cut):

~~~~
- v0.3.0 research done (outputs scratchpad/v030/out, copies in _keep/v030). USER DECISIONS: split release (v0.3.0 intake+coverage, v0.3.1 detections+playbooks);
  [removed: privacy gate; present in log]; Invictus CC BY 4.0 excerpts OK with NOTICE;
  scope adds delegated: v0.3.0 += MDO/alert/quarantine/hygiene UAL records, Hawk/DFIR-O365RC recognition, timeline+pivot+JSONL;
  v0.3.1 += Exchange app RBAC, CASMailbox/SMTP AUTH snapshots, IOC sweep.
~~~~

The binding decisions as given to the design-v2 agent of workflow `v030-m0` at 18:56:08Z (verbatim; MD-2 cut):

~~~~
THE MAINTAINER'S DECISIONS (binding):
1. Split release. v0.3.0 = Entra ID / Microsoft 365 intake and coverage: the core seam and hardening, core semantics (coverage codes, field states, time model, IP classes and analyst IP intelligence, actors, joins, knowledge files), the wave-1 activity parsers (Unified Audit Log shapes, Entra portal sign-in and audit downloads, Microsoft-Extractor-Suite output, message trace V2 CSV), \`m365 inspect\`, coverage with deadlines, P0 intake and coverage, and a coverage-centered \`m365 report\`. PLUS, added by the maintainer: parsing of the Defender for Office 365, alert, quarantine, user-submission and outbound-spam (HygieneEvent, restricted sender) record types already in the UAL, with their observability; recognition of Hawk and DFIR-O365RC output (completeness "not evaluable", never parsed under MES assumptions); \`timeline\` and \`pivot\` commands (by identity, session/token, IP, app, device, InternetMessageId) with a JSONL export Timesketch can import. v0.3.1 = the snapshot pack (with Exchange RBAC for Applications assignments, Get-CASMailbox protocol settings, Get-TransportConfig SMTP AUTH, the last-use reports appCredentialSignInActivities, servicePrincipalSignInActivities and user signInActivity), the findings ledger, the detections (12 required, 11 should), the 10 playbooks (P0 extended, the compromised-identity spine with P1–P5 as branches, P6 with actor mode, P7, P8, P10), the tenant-wide IOC sweep, the Claude Code plugin and published evaluation, and the withdrawal of analyze_cloud_logs from the MCP server (it was planned for v0.3.0; it now leaves with v0.3.1, when the detections that replace it exist).
2. [removed: privacy gate; present in log]
3. The Invictus IR Microsoft 365 dataset (CC BY 4.0) may be committed as small excerpts with attribution in NOTICE. Other public data only under licenses compatible with an Apache-2.0 repository (MIT, BSD, Apache-2.0, CC0, CC BY with attribution).
4. The proposed answers to the design's questions Q-2 to Q-19 are accepted unless the critic or a review shows one is wrong.
~~~~

## 5. 2026-10-11T20:58:28Z USER

> Once these are done, how far ahead of schedule are we? It’s 10/11/26 today

### Assistant reply, 2026-10-11T20:58:50Z (verbatim opening and the v0.3.1 row; the rest concerns the trial capture window and is cut)

> The short answer: about 3–4 weeks ahead on v0.2.0 and probably 1–2 months ahead on v0.3.0. The second number depends on two things only you control.
>
> [removed: privacy gate; present in log]
>
> | **v0.3.1** (detections and playbooks) | new; design v2 proposes a date | Too early to say; it depends on what the captures show. |

## 6. Choices the assistant took itself and offered for the user to overturn (2026-10-11T23:01:57Z, verbatim)

> **One addition to v0.2.0 before it ships.** The design asks for a version check so that older `valkyrie-ir` versions refuse a case written by a newer one, rather than misreading it. I'll add it to v0.2.0 along with the review fixes.
>
> **Smaller decisions I've taken, which you can overturn:**
> - Your own [removed: privacy gate; present in log] captures are licensed Apache-2.0, like the code.
> - [removed: privacy gate; present in log]
> - If no outside organization lends real data for measuring false positives, the release says "not measured" instead of guessing.

No user reply to these choices appears in the log.
