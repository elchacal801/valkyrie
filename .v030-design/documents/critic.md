# critic.md (recovered)

Original size: 16,183 bytes (printed at 2026-10-11T18:29:46Z). State: partial: the first 120 lines (11,609 bytes, about 72%) survive verbatim; the rest of the Sources list (after C1) is not recovered.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

## Passage 1 of 2: VERBATIM, lines 1 to 120

Source: main-agent Bash `cat critic.md | head -120` at 2026-10-11T18:29:51Z (tool_use ending `Aja6rPSv`). Cut under the privacy gate: one phrase in §3 item 2, the fix sentence of §4 item 1, §4 items 2 and 6, and §6 item 3, all about the planned test tenants.

~~~~
**Completeness critique of the v0.3.0 research and design, as of 2026-10-11**

**Verdict.** The core is thorough. Coverage codes, field states, the time model and caps are better specified than in most tools of this kind. The gaps are elsewhere:

- evidence already in the Unified Audit Log (UAL) that the design never reads;
- Exchange-side persistence that the Entra-side views cannot see;
- an analyst query surface that was dropped;
- retention-horizon behavior that a 30-day trial cannot capture;
- a few open questions from October that went missing.

## 1. Attack patterns and investigation types not considered

1. **Mail bombing, then Teams or phone vishing, then remote-control access.**
   - This is the Storm-1811 pattern and Microsoft's 2026 cross-tenant help-desk cases [C8, C9]. P2 and D26-lite have no mail-bombing precursor.
   - The UAL has more Teams signals than the design uses [C7]:
     - `UserAccepted`: first contact accepted;
     - `CreateThreadProbe`: an external user checks whether they can open a chat;
     - `TeamsImpersonationDetected` and `SecurityRiskInCallDetected`;
     - `CallParticipantDetail`;
     - `MeetingParticipantDetail` with the "take, give, or request control … accepted" events.
   - **Fix:** add these to D26-lite (should). The control-request events partly un-defer the reserved Teams remote-access playbook (R1).
2. **A compromised account sending outbound spam or phishing (the "restricted sender" case).** This is a common SMB trigger. UAL record type 51 (HygieneEvent) logs Listed and Delisted events for "users who are restricted from sending email" [C1].
   - **Fix:** a seed kind for the spine and P10 (must, cheap).
3. **Exchange RBAC for Applications.** These grants are "independent of the unscoped grants in Microsoft Entra ID", the effective permission is their union with the Entra grants, and Microsoft calls the consolidated Entra view "upcoming" [C4]. P6, D07 and D08 therefore cannot see this persistence path.
   - **Fix:** snapshot kinds for app assignees from `Get-ManagementRoleAssignment` and the Exchange `Get-ServicePrincipal` list; P6 inventory (must). Matching `New-ManagementRoleAssignment -App` records in the UAL: should.
4. **Legacy protocols and SMTP AUTH.**
   - Basic auth for SMTP AUTH is still "currently available" [C12], and it can be turned on per mailbox [C12].
   - The October scope's P8 residual path "app passwords" was dropped from the design.
   - **Fix:** add a `Get-CASMailbox` snapshot and the `Get-TransportConfig` setting `SmtpClientAuthenticationDisabled` (must). The EAC SMTP AUTH clients report covers up to 90 days and is described as "susceptible to being used to send email from compromised accounts" [C12]: record it as `ui_only`.
5. **Direct Send spoofing in P10 (payment fraud without a compromise).** Classifying it needs the `RejectDirectSend` organization setting, which exists [C13], plus message-trace connector and authentication fields. How attackers abuse Direct Send is unverified (the Exchange blog was unreachable).
6. **File exfiltration through sharing links, and shared-mailbox BEC.**
   - P7 defines only the mailbox side. The file side (FileAccessed, FileDownloaded, sync, anonymous and external links, keyed to the site owner) is undefined.
   - A Purview **Users** filter misses shared-mailbox activity: Microsoft says to search on Keywords instead [C11].
   - Resource and public-folder mailboxes are not audited at all [C10].
   - **Fix:**
     - an `owner:` scope is never derived from a Users-filtered export;
     - add `not_observable` rows to `observability.json`;
     - add a shared-mailbox twin to S12.

## 2. Sources needed but not planned (all verified)

1. **Defender for Office 365 (MDO), alert and quarantine records already in the UAL** [C1]. None of these is parsed, and they give P10 delivery and blast-radius data past the message trace's 90 days:
   - record types 28, 41, 47, 64 (MDO; the email events carry `InternetMessageId`, `Recipients`, `Latest Delivery location` and a "Mail bombing" detection technology);
   - 40 (alerts), 51 (outbound spam), 61 (compromised user alerts), 65 (quarantine) and 29 (user submissions).
   - Business Premium includes Defender for Office 365 Plan 1 [C1].
2. **Last-use reports that outlive sign-in retention (all need P1 or P2):**
   - `appCredentialSignInActivities` gives the last use per `keyId` [C2]. This makes D08's "which credential" and D41 evaluable in `p1-mid` and the E5 profiles after service-principal sign-ins have expired.
   - `servicePrincipalSignInActivities` [C2].
   - User `signInActivity`, which Entra keeps "for as long as the user object exists" [C3]. P8 can use it for access after containment and for dormant attacker-created accounts.
3. **`Get-MessageTraceDetailV2`** for D27 forward and redirect proof. The October digest rated it P1; the design has the summary trace only.
4. **Hawk and DFIR-O365RC output.** Both are maintained, and the October digests rated their output P1 ingest formats [C17]. The design does not mention them. At minimum, recognize these files and record "collector unknown: completeness not evaluable", so they are not parsed as `ual.sual_csv_full` under MES assumptions.

## 3. Claims left unverified, and contradictions

1. **How far back `Search-UnifiedAuditLog` reaches (90, 180 or 365 days).** October left this open [C6], and the design's Appendix C dropped it. The cmdlet has an undocumented `-LongerRetentionEnabled` parameter, whose description reads "{{ Fill LongerRetentionEnabled Description }}" [C5].
   - The anchor bundle and D02-lite's 180-day baseline depend on the answer. A shorter reach yields a short baseline that looks complete.
   - **Fix:** treat it as a capture item. Until it is answered, D02-lite reports the observed span, not 180 days.
2. **`ChatCreated` conflict.**
   - The design keys nothing on `ChatCreated`, because Teams-client chats are not logged; it is logged only when created through Graph [C7].
   - Microsoft's 2026-04-18 blog says "We regularly see a 'ChatCreated' event to indicate a first contact situation" [C8], possibly in Defender data.
   - **Fix:** a capture item [removed: privacy gate; present in log].
3. **Record type 28 on Exchange Online Protection-only tenants (Business Standard).** The record-type table says these events come from the built-in protection for all cloud mailboxes, but the schema section says the events need Defender for Office 365 [C1].
4. **Localized portal CSV headers.** Unverified. The recognizer requires English headers (`Date (UTC)`), so a non-English export would be refused rather than misread. **Fix:** one capture with a de-DE portal.
5. **P7 absence claims.** Microsoft warns that mailbox events "for some users aren't found in audit log searches" even when auditing is on [C15]. P7 must never treat an empty result as "not accessed", including when coverage is complete.

## 4. Test scenarios that cannot catch the bugs that matter

1. **Horizon logic.** "Trial-only tenants are limited to 30 days" (test plan, source 47). No capture can therefore contain a record older than 30 days. That leaves these tested only on synthetic data:
   - `expired`, `retention_not_established` and per-user retention after day 180;
   - D02-lite's 180-day baseline;
   - Search-UnifiedAuditLog reach;
   - the 30-day hard delete of deleted items;
   - the message-trace window older than 10 days;
   - the boundary before 2023-10-17.

   These are where silent false negatives arise. [removed: privacy gate; present in log]
2. [removed: privacy gate; present in log]
3. **No metamorphic or property tests.** Only order independence is listed. Add:
   - removing any file never turns `capped` or a gap into `logged_none_found`, and never adds certainty;
   - splitting, merging or duplicating files changes no result;
   - truncating a file at any cap makes it `capped`;
   - shifting all timestamps by Δ shifts results by Δ;
   - adding lookalikes never removes a true lead;
   - mutation tests on detection SQL (for example, an inner join or a dropped filter) must fail at least one truth test. The D12 inner-join bug was caught by review, not by a test.
4. **The lead-rate gate may be impossible to meet.**
   - Invictus (2021) has no `AppAccessContext`, so D01 uses only the heuristic join and D15 is not evaluable there.
   - The design-partner dataset is unconfirmed (Q-12).
   - No fallback is defined for when no partner exists at the checkpoint.
5. **Missing fixtures:**
   - `UserId` case variants (Invictus has 308 user-days raw against 301 case-folded [C18]);
   - UPN renames, `#EXT#` guest UPNs, `ServicePrincipal_` actors;
   - a Users-filtered export over a shared mailbox.
6. [removed: privacy gate; present in log]


## 5. Design parts left undefined

1. **No analyst query surface.** There is no `timeline`, `pivot`, `sessions`, `search` or `ioc-sweep` command, and no JSONL or Timesketch export. All were MVP in the October scope [C16]. Detections emit "timeline entries" with no defined output, and without an MCP server the plugin can only read reports.
2. **Identity resolution.** There is no resolver for objectId, UPN history, PUID (`UserKey`), mailbox GUID, SID and alias. D02-lite's per-identity baselines, the scopes and P7's owner keys all depend on one.
3. **Seed kinds for the spine and P10 are not enumerated:** UPN, IP, `InternetMessageId`, appId, `keyId`, deviceId, alert record, restricted sender, user-reported message.
4. **Multi-tenant cases.** Undefined: GDAP partner and customer tenants, evidence that holds two tenant IDs, attacker-tenant artifacts.

## 6. Decisions the maintainer must make that are not listed

1. Hawk and DFIR-O365RC output: parse, recognize only, or out of scope.
2. Timeline, pivot and export commands: in v0.3.0, or deferred, and if deferred, how the plugin investigates.
3. [removed: privacy gate; present in log]
4. Lead-rate gate fallback if there is no design partner (block the release, or publish "not measured").
5. Whether MDO, alert and hygiene record types (28, 40, 41, 51, 61, 65, 29) are in v0.3.0 scope.
6. Exchange RBAC for Applications and the per-mailbox protocol snapshot in the required snapshot list.
7. Host-track dates. Roadmap milestone M3 is the v0.3.0 core, and M5 (the first host release) is v0.3.x. Q-1 moves both, and that knock-on effect is not stated.
8. One tenant per case, or several.

## 7. Inconsistencies between the documents

- **Schedule.** The test plan's §6.4 and §9 dates assume a pre-release about January 2027. The design gives about 2027-07-16 for one maintainer. The test plan needs re-dating once Q-1 is answered.
- **Playbook count.** The design says "Playbooks (10)" but lists P0, S, P1–P5, P6, P7, P8 and P10: 11 IDs. The test plan counts the spine as a mode, not a playbook. Fix one convention, and note in the roadmap that P9 is retired.

## Sources (fetched 2026-10-11)

- **C1** https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema
~~~~

## Passage 2 of 2: lines 121 to the end

[not recovered] The remaining Sources entries (C2 to at least C18; the text cites C1 to C18) and anything after them were not printed. Only C1's URL is in the log.

## Agent preview

The `critic` agent's resultPreview (task ws1voxprn) matches the start of passage 1:

~~~~
**Completeness critique of the v0.3.0 research and design, as of 2026-10-11**

**Verdict.** The core is thorough. Coverage codes, field states, the time model and caps are better specified than in most tools of this kind. The gaps are elsewhere:

- evidence already in the Unified Audit Log (UAL) that the design never reads;
- Exchange-side persistence that the Entra-side views cannot see;
- an ana…
~~~~
