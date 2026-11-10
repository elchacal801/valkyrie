# coverage-matrix.md (recovered)

Original size: 10,783 bytes. State: not recovered.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

[not recovered] The matrix itself (technique or pattern x prevalence x evidence sources x playbook x detection x gap) was never printed. Nor were `coverage-report.md` (27,968 bytes) or `recommendations.json` (81,749 bytes).

## Related VERBATIM text: the 60 recommendations behind the matrix (one line each)

Source: the summary printed when the workflow output was split, 2026-10-11T18:29:46Z (tool_use ending `vU4tncsm`). Columns: kind (first four letters), id, change, tier, title (cut at 90 characters by the print). This is the list of recommendations from the same agent result, not the matrix.

~~~~
60 recommendations Counter({('detection', 'v0.3.0-must'): 12, ('playbook', 'v0.3.0-must'): 11, ('detection', 'v0.3.0-should'): 10, ('core', 'v0.3.0-must'): 7, ('detection', 'v0.3.x'): 4, ('source', 'v0.3.0-must'): 4, ('playbook', 'v0.4+'): 3, ('source', 'v0.4+'): 3, ('playbook', 'not-planned'): 1, ('detection', 'not-planned'): 1, ('detection', 'v0.4+'): 1, ('source', 'v0.3.0-should'): 1, ('source', 'v0.3.x'): 1, ('out-of-scope', 'not-planned'): 1})
play                 P0      extend   v0.3.0-must  Intake and coverage: edition, audit status, collection timing, collector profiles, actor k
play NEW-identity-scoping-spine         add   v0.3.0-must  Compromised-identity scoping spine (runs P1–P5 as branches)
play                 P1      extend   v0.3.0-must  AiTM to BEC branch: interrupts as context, UAL-only path, idle sessions
play                 P2      extend   v0.3.0-must  Help-desk, vishing and SSPR branch, with Teams first contact
play                 P3      extend   v0.3.0-must  OAuth token-flow branch: device code, authorization code, device registration, PRT
play                 P4      extend   v0.3.0-must  Consent, app and workload-identity branch
play                 P5      extend   v0.3.0-must  Spray and MFA-abuse branch: password used without MFA, low-and-slow, fatigue
play                 P6      extend   v0.3.0-must  Persistence sweep with event-sourced inventory and actor-centric mode (absorbs P9)
play                 P7      extend   v0.3.0-must  Data-exposure scoping: license-aware MailItemsAccessed, owner keying, eDiscovery, search, 
play                 P8      extend   v0.3.0-must  Post-containment: correct token grace, failures after revocation, deactivated and restored
play NEW-P10-message-seeded-triage         add   v0.3.0-must  P10 Message-seeded phishing and payment-fraud triage
play NEW-P9-admin-tenant-review        drop   not-planned  P9 Privileged-admin compromise and tenant-control review
play NEW-teams-remote-access         add         v0.4+  Teams external contact to remote access (full chain with host join)
play        NEW-insider         add         v0.4+  Insider and departing-employee data theft
play NEW-cloud-stage-ransomware         add         v0.4+  Hybrid and cloud-stage ransomware and destruction
dete                D01      extend   v0.3.0-must  Session/token replay (AiTM), with a UAL-only variant
dete                D02 move-earlier   v0.3.0-must  D02-lite: first-seen infrastructure per identity over 180 days of UAL
dete                D03      extend   v0.3.0-must  Device-code/token-flow use to device registration to PRT
dete                D04      extend   v0.3.0-must  Password spray, password-known, and password used without MFA (absorbs D40)
dete NEW-password-used-without-mfa        drop   not-planned  D40 password used without MFA (separate detection)
dete                D06      extend   v0.3.0-must  Authentication-method manipulation
dete                D07      extend   v0.3.0-must  High-risk consent and grant, consent rights from the snapshot, abused legitimate apps
dete                D08      extend   v0.3.0-must  App/SP credential added with proof of use, UAL fallback
dete                D10 move-earlier   v0.3.0-must  Federated-domain backdoor: audit half required, sign-in half should
dete                D12      extend   v0.3.0-must  BEC mailbox manipulation and cover-up
dete                D14      extend   v0.3.0-must  Audit-configuration tampering versus never enabled
dete                D15      extend   v0.3.0-must  Scripted/bulk SharePoint and OneDrive access
dete                D19      extend   v0.3.0-must  LLM-targeted text in evidence
dete NEW-sp-existing-credential-anomaly  move-later v0.3.0-should  D41 existing service-principal credential used from new infrastructure (own-tenant apps)
dete                D09      extend v0.3.0-should  Privileged role assignment, elevate access, new-account roles
dete                D27      extend v0.3.0-should  Forward-delivery proof and internal-phishing blast radius
dete                D05 move-earlier v0.3.0-should  Minimal MFA fatigue / denial / TOTP brute force
dete                D26 move-earlier v0.3.0-should  UAL-only Teams external first contact (D26-lite)
dete NEW-tenant-control-tampering         add v0.3.0-should  D42 tenant security-control weakening
dete NEW-authcode-firstparty-phishing         add v0.3.0-should  D43 authorization-code phishing with first-party public clients
dete NEW-ediscovery-abuse         add v0.3.0-should  D44 eDiscovery search, export and purge by unexpected actors
dete NEW-cross-tenant-guest-partner         add v0.3.0-should  D45 guest, B2B, cross-tenant and partner (GDAP) access changes
dete NEW-oauth-redirect-lure         add v0.3.0-should  D46 users who clicked an OAuth-redirect lure (65001 to a foreign app), as a P10 step
dete   NEW-foci-hopping         add        v0.3.x  FOCI refresh-token hopping burst
dete  NEW-portal-fanout         add        v0.3.x  First-party portal fan-out before method registration
dete NEW-sync-identity-anomaly         add        v0.3.x  Entra Connect sync identity anomalies
dete NEW-bitlocker-laps-reads         add        v0.3.x  BitLocker key and cloud LAPS password reads
dete NEW-m365-mass-deletion         add         v0.4+  SharePoint/OneDrive mass deletion or encryption
sour NEW-wave1-ual-first      extend   v0.3.0-must  UAL as the main source; first-wave export shapes
sour NEW-deleted-items-snapshot         add   v0.3.0-must  Deleted-items snapshot (directory recycle bin)
sour NEW-exchange-tenant-snapshots      extend   v0.3.0-must  Exchange and tenant snapshots for the v0.3.0 list
sour NEW-message-trace-shapes      extend   v0.3.0-must  Message trace: V2 CSV required for P10; Graph JSON should
sour NEW-log-analytics-conflict  move-later         v0.4+  Resolve the roadmap conflict: Log Analytics exports at v0.4
sour NEW-copilotinteraction move-earlier v0.3.0-should  CopilotInteraction (RT 261) and PowerPlatform Bot* records
sour NEW-graph-activity-pivot move-earlier         v0.4+  Graph and AAD Graph activity logs: pivot-only ingest
sour   NEW-intune-audit         add         v0.4+  Intune audit logs
sour NEW-entra-backup-diff         add        v0.3.x  Entra Backup and Recovery difference reports
core   NEW-enum-masking         add   v0.3.0-must  Evolvable-enum masking (Prefer header) as a field state
core NEW-collector-profiles-caps         add   v0.3.0-must  Collector profiles and per-path cap table
core NEW-time-model-boundaries         add   v0.3.0-must  Date-dependent schema and semantics table
core NEW-knowledge-fingerprints         add   v0.3.0-must  Dated knowledge files: client IDs, FOCI, tool fingerprints, abused legitimate apps, hostin
core NEW-ip-intel-intake move-earlier   v0.3.0-must  Analyst-supplied IP-to-ASN intake and an explicit IP class rule (from v0.4)
core NEW-m365-actor-subset move-earlier   v0.3.0-must  Microsoft 365 subset of the actor model (from v0.4)
core NEW-event-sourced-inventory         add   v0.3.0-must  Event-sourced inventory: objects rebuilt from creation events
out-   NEW-unobservable        keep   not-planned  Actor tokens, unauthenticated recon, PTA/Seamless SSO key, Copilot prompts
~~~~
