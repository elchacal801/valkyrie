# coverage-answer.md (recovered)

Original size: 4,316 bytes (printed at 2026-10-11T18:29:46Z). State: complete verbatim, with one privacy cut.

Markers: `[removed: privacy gate; present in log]` means the log holds the text but it is withheld here; `[not recovered]` means the log does not hold it.

## Passage 1 of 1: VERBATIM, whole file

Source: main-agent Bash `cat coverage-answer.md` at 2026-10-11T18:29:51Z (tool_use ending `Aja6rPSv`). The printed text is exactly 4,316 bytes, equal to the original size. The final four bullets (the planned trial tenants, their cost and their timing) are cut under the privacy gate.

~~~~
**Partly.** The plan covers the most common Entra ID and Microsoft 365 intrusions, but it was designed around a tenant that holds E5 or P1/P2 licenses and was collected early. Most real cases look different. The typical case is Entra ID Free or a Business plan, collected after the 7-day sign-in retention has run out and after remediation. Here the Unified Audit Log (UAL) is the main source. The plan neither anchors on this case nor tests against it.

**Playbooks.** The plan has **nine** (P0–P8); the "10" in the request is the number of required detections. Recommendation: **ten playbooks**.
- P0–P8, plus **P10, message-seeded and payment-fraud triage** (must).
- P1–P5 run as branches of one **compromised-identity scoping spine**. At intake the analyst rarely knows how the attacker got in, and "initial access undetermined (sign-ins expired)" is a valid result.
- The proposed P9 (admin compromise and tenant-control review) folds into P6 as an actor-centric mode.
- Three more playbooks come later because they need later sources: Teams remote access with the host join, insider, and cloud-stage ransomware.

**Covered by a playbook, a detection and v0.3.0 evidence:**
- BEC mailbox manipulation
- AiTM replay
- password spray
- help-desk and vishing takeover
- device-code phishing to a PRT
- consent phishing
- bulk SharePoint collection

**Visible in v0.3.0 sources but not yet covered:**
- password used without MFA
- an existing service-principal secret reused
- first-party authorization-code phishing
- tenant-control weakening
- Teams external contact
- eDiscovery abuse
- guest, cross-tenant and partner access
- an actor-centric admin review
- payment fraud with no internal compromise

**Detections:**
- **12 required:** D01, D02-lite (new: first-seen infrastructure over the UAL), D03, D04 (its last stage is now "password used without MFA"), D06, D07, D08, D10 (audit-log half), D12, D14, D15, D19. Each must state its result when only the UAL is available: either a UAL-only variant or "not evaluable".
- **11 "should"** (moved to v0.3.x if not done by the checkpoint): D05 (minimal), D09, the D10 sign-in half, D26-lite, D27, D41 (existing SP credential, own-tenant apps only), D42 tenant-control tampering, D43 first-party authorization-code phishing, D44 eDiscovery, D45 cross-tenant and partner access, and D46 OAuth-redirect lure (run as a P10 step).

**Eight must-have core and source items.** Without them, detections give silent false negatives:
- Graph enum masking (the Prefer header)
- collector profiles and per-path caps
- date-dependent schema boundaries
- dated knowledge files (including abused legitimate apps and hosting ASNs)
- analyst-supplied IP-to-ASN intake, pulled forward from v0.4
- the Microsoft 365 subset of the actor model, pulled forward from v0.4
- event-sourced inventory (rebuilding deleted objects from their creation events)
- a deleted-items snapshot (30-day window)

**Calendar.** v0.2.0 ships 2026-11-06, and v0.3.0 is due about January 2027. The must tier is still heavy for that window.
- **Cuts already made:** Log Analytics exports move to v0.4; raw Graph pages and PT1H.json move to the second fixture wave; P9 is folded into P6; fixtures are built by mutating captures rather than rendering from schemas.
- **If must items still slip, move the date** rather than ship silent false negatives.

**Deferred:** Graph reconnaissance, Azure destruction, Intune wipe and insider cases need sources scheduled for later releases. For these, v0.3.0 reports "expected source missing" instead of a detection.

**Test data: yes, it can be built.**
- **Anchor fixture bundle:** "SMB, late" — Entra Free, UAL-centric, no IP-intelligence file. The E5 bundle becomes the variant.
[removed: privacy gate; present in log] (four bullets on the planned trial tenants, their cost and timing)
~~~~

## Earlier version (preview only)

The first, unrevised answer of agent `synthesize:coverage` (task ws1voxprn) survives as a 400-character preview:

~~~~
{"answer_md":"**Partly. The plan covers the most common Entra and Microsoft 365 intrusions, but not all of them.** The current plan has **nine** playbooks (P0–P8). The \"10\" in the request is the number of required detections. Here is how the plan lines up with the attacks that make up most cases:\n\n- **Covered:**\n  - BEC mailbox manipulation, AiTM session replay, spray, help-desk and vishing t…
~~~~
