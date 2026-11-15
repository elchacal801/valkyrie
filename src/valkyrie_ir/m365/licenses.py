"""What the coverage-input snapshots of a case state, and the license rules that read them (design sections 3, 4.1,
6.5 and 6.8; Q19): Defender for Office 365 for the UAL security record types, the per-user UAL retention class, the
auditing status at collection and the federated domains.

**The snapshot state** (state): for each kind of valkyrie_ir.m365.snapshot, the latest snapshot that holds it (by
collection time), its completeness there (valkyrie_ir.snapshots.completeness: a kind is ``complete`` in a snapshot
only when every file of it is, and files of one label collected more than SNAPSHOT_SPAN_S apart are
``incomplete``), its merged objects and its evidence IDs. A snapshot is the state at collection: nothing here says
what held on an earlier day.

**Defender for Office 365** (defender): a plan is ``shown`` when a ``graph.subscribed_skus`` object in force
(``capabilityStatus`` Enabled) holds a service plan of knowledge/m365/licenses.json that grants it, with
``provisioningStatus`` Success; ``not_shown`` when the kind is ``complete`` in its snapshot, every status is one the
pages define (in force, or not: ``LockedOut``; ``Disabled`` and the plans not provisioned) and none shows it;
``not_established`` otherwise (no snapshot, an incomplete or not evaluable one, or a status the pages do not define,
such as ``Warning``, ``Suspended``, ``Deleted`` or ``PendingActivation``).

**Absence of a security record type** (absence, by its license rule in knowledge/m365/security_record_types.json):

- ``defender_or_builtin`` (28, ThreatIntelligence): ``evaluable`` only when Defender for Office 365 (either plan) is
  shown. Otherwise ``not_evaluable``, with a license snapshot or without: the type's description names the built-in
  protection of every cloud mailbox and Defender for Office 365, while the Defender section says its events need
  Defender for Office 365, so its absence is never "no detections" [B4] (Q19);
- ``defender_any`` (41, 47): ``evaluable`` when either plan is shown, ``license_excludes`` when neither is shown by a
  complete snapshot, else ``not_evaluable``;
- ``defender_plan2`` (64, AIR): the same with Plan 2;
- ``all_exchange_online`` and ``not_stated`` (29, 40, 51, 61, 65): no license rule; ``evaluable`` as far as licenses
  go (the other coverage rules still apply);
- a type whose records the case holds is ``present``: records of it exist, so no license rule removes it.

coverage_findings turns these into valkyrie_ir.coverage findings for the record class ``security.rt<type>``:
``not_evaluable`` gives ``recording_not_established`` and ``license_excludes`` gives ``not_recording`` with the cause
``license_excludes``, over the window asked, so that an empty query over the class answers with that code
(coverage.query_answer), never "none".

**Per-user retention** (user_retention): ``e5_class_user`` when a license in force of the user (from
``graph.user_licenses``, its SKU found in ``graph.subscribed_skus``) is a product the retention page names
(licenses.json ``retention_class``) and its M365_ADVANCED_AUDITING plan is not disabled; ``audit_standard`` when every
license of the user is found, in force or not, and none is such a product or holds that plan; ``not_established`` otherwise (the user
or a SKU not in a snapshot, ``assignedLicenses`` not in the export, the plan only through a product the page does not
name, or the plan disabled on a named product). Custom retention policies are not in any snapshot of v0.3.0, so the
class is the default policy's.

Pure Python over the store's rows; no network.
"""

import json
from datetime import datetime

from valkyrie_ir import snapshots
from valkyrie_ir.m365 import snapshot as snap

SNAPSHOT_SPAN_S = 3600   # as the SendGrid configuration pack: the files of one snapshot label lie within this
EVALUABLE, NOT_EVALUABLE, LICENSE_EXCLUDES, PRESENT = "evaluable", "not_evaluable", "license_excludes", "present"
SHOWN, NOT_SHOWN, NOT_ESTABLISHED = "shown", "not_shown", "not_established"


def _utc(text):
    if not isinstance(text, str):
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)


def _knowledge():
    from valkyrie_ir.knowledge import dated
    return dated.m365("licenses"), dated.m365("security_record_types")


def state(case, con) -> dict:
    """{kind: {"snapshot", "completeness", "reason", "objects": {key: attrs}, "evidence_ids"}} for every kind a
    snapshot of the case holds (module docstring)."""
    entries = [e for e in case.data.get("evidence") or [] if isinstance(e, dict) and e.get("source_type") == snap.SOURCE
               and e.get("role") == "parsed" and e.get("snapshot_kind") in snap.KINDS]
    responses = [{"evidence_id": e["evidence_id"], "kind": e["snapshot_kind"], "snapshot": e.get("snapshot"),
                  "view": None, "collected_utc": _utc(e.get("collected_utc")), "date_utc": None, "failed": False,
                  "records_rejected": e.get("records_rejected") or 0, "completeness": e.get("completeness"),
                  "completeness_reason": e.get("completeness_reason"),
                  "powershell_session": e.get("powershell_session")} for e in entries]
    out = {}
    for kind, spec in snap.KINDS.items():
        groups = snapshots.group([r for r in responses if r["kind"] == kind], SNAPSHOT_SPAN_S)
        if not groups:
            continue
        g = groups[-1]   # the latest snapshot that holds the kind
        c = snapshots.completeness(spec, g["responses"], SNAPSHOT_SPAN_S)
        objs = {}
        if g["evidence_ids"]:
            rows = con.execute(f"SELECT evidence_id, ordinal, record_id, object_key, attrs FROM {snap.OBJECT_TABLE} "
                               f"WHERE kind = ? AND evidence_id IN ({', '.join('?' * len(g['evidence_ids']))}) "
                               f"ORDER BY evidence_id, ordinal", [kind, *g["evidence_ids"]]).fetchall()
            for _eid, _n, _rid, key, attrs in rows:   # a later copy of an object supersedes an earlier one
                objs[key] = json.loads(attrs)
        out[kind] = {"snapshot": g["snapshot"], "completeness": c["state"], "reason": c["reason"], "objects": objs,
                     "evidence_ids": g["evidence_ids"],
                     # the PowerShell sessions the analyst states for its files (None: not stated)
                     "sessions": sorted({r["powershell_session"] for r in g["responses"]}, key=str)}
    return out


def _in_force(lic, status_id: str, value) -> bool | None:
    """True for a status value the page defines as in force, False for one it defines as not, None otherwise
    (licenses.json ``in_force`` and ``not_in_force``)."""
    st = lic.entry(status_id)
    if value in st["in_force"]:
        return True
    if value in st["not_in_force"]:
        return False
    return None


def defender(st: dict) -> dict:
    """{"plan1": SHOWN | NOT_SHOWN | NOT_ESTABLISHED, "plan2": ..., "reason", "evidence_ids"} (module docstring).
    ``plan1`` is Defender for Office 365 of either plan (Plan 2 SKUs hold the Plan 1 service plan too, and the
    record types read here need Defender for Office 365, not its Plan 1)."""
    lic, _ = _knowledge()
    k = st.get(snap.SKUS)
    if k is None:
        return {"plan1": NOT_ESTABLISHED, "plan2": NOT_ESTABLISHED, "evidence_ids": [],
                "reason": "the case holds no license snapshot (graph.subscribed_skus)"}
    grants = {e["service_plan_id"]: e["grants"] for e in lic.entries if e["kind"] == "service_plan"}
    shown, unknown = set(), False
    for attrs in k["objects"].values():
        sku_ok = _in_force(lic, "status.capability", attrs.get("capabilityStatus"))
        plans = attrs.get("servicePlans")
        if sku_ok is None or not isinstance(plans, list):
            unknown = True
            continue
        for p in plans:
            g = grants.get(str(p.get("servicePlanId", "")).lower()) if isinstance(p, dict) else None
            if g not in ("defender_plan1", "defender_plan2"):
                continue
            ok = _in_force(lic, "status.provisioning", p.get("provisioningStatus"))
            if ok is None:
                unknown = True
            elif ok and sku_ok:
                shown.add(g)
    complete = k["completeness"] == snapshots.COMPLETE and not unknown
    why = (f"snapshot {k['snapshot']}: graph.subscribed_skus is {k['completeness']}"
           + ("; a capabilityStatus or provisioningStatus value the pages do not list" if unknown else ""))

    def one(*gs):
        if shown & set(gs):
            return SHOWN
        return NOT_SHOWN if complete else NOT_ESTABLISHED
    return {"plan1": one("defender_plan1", "defender_plan2"), "plan2": one("defender_plan2"), "reason": why,
            "evidence_ids": k["evidence_ids"]}


def rule_of(record_type: int) -> dict:
    _, rts = _knowledge()
    return rts.entry(f"rt.{record_type}")


def absence(record_type: int, dfo: dict, present: bool = False) -> dict:
    """{"answer": EVALUABLE | NOT_EVALUABLE | LICENSE_EXCLUDES | PRESENT, "reason", "claims"} for the absence of a
    record type from the case's UAL evidence (module docstring)."""
    e = rule_of(record_type)
    rule, claims = e["license_rule"], e.get("claims", [])
    if present:
        return {"answer": PRESENT, "reason": "the case holds records of the type", "claims": claims}
    if rule in ("all_exchange_online", "not_stated"):
        return {"answer": EVALUABLE, "reason": f"no license rule ({rule})", "claims": claims}
    need = "plan2" if rule == "defender_plan2" else "plan1"
    got = dfo[need]
    what = "Defender for Office 365 Plan 2" if need == "plan2" else "Defender for Office 365"
    if got == SHOWN:
        return {"answer": EVALUABLE, "reason": f"a license snapshot shows {what} ({dfo['reason']})", "claims": claims}
    if rule == "defender_or_builtin":
        return {"answer": NOT_EVALUABLE, "claims": claims,
                "reason": (f"no license snapshot shows {what} ({dfo['reason']}); the type's description names the "
                           f"built-in protection and Defender for Office 365, and the Defender section says its "
                           f"events need Defender for Office 365, so its absence is not evaluable, never 'no "
                           f"detections'")}
    if got == NOT_SHOWN:
        return {"answer": LICENSE_EXCLUDES, "claims": claims,
                "reason": f"a complete license snapshot shows no {what} ({dfo['reason']}); state at collection"}
    return {"answer": NOT_EVALUABLE, "claims": claims, "reason": f"whether the tenant has {what} is not established "
                                                                 f"({dfo['reason']})"}


def coverage_findings(window, dfo: dict, present_types=(), path: str = "any", principal_set=None) -> list:
    """valkyrie_ir.coverage findings over ``window`` for each security record type whose absence is not evaluable
    or excluded by the license (module docstring), with the record class ``security.rt<type>``, for the UAL export
    path ``path`` (a collector token such as ``search-unifiedauditlog``; ``any`` for a case without a UAL file) and
    ``principal_set`` (the tenant by default)."""
    from valkyrie_ir import coverage
    from valkyrie_ir.m365.ual import security
    ps = principal_set or coverage.TENANT
    out = []
    for rt in sorted(security.MEMBERS):
        a = absence(rt, dfo, rt in set(present_types))
        if a["answer"] not in (NOT_EVALUABLE, LICENSE_EXCLUDES):
            continue
        scope = coverage.Scope("ual", path, f"security.rt{rt}", ps)
        if a["answer"] == NOT_EVALUABLE:
            out.append(coverage.Finding(scope, window.start, window.end, "recording_not_established",
                                        evidence_ids=tuple(dfo["evidence_ids"]), basis=tuple(a["claims"])))
        else:
            out.append(coverage.Finding(scope, window.start, window.end, "not_recording", cause="license_excludes",
                                        evidence_ids=tuple(dfo["evidence_ids"]), basis=tuple(a["claims"])))
    return out


def present_types(con) -> set:
    """The security record types the case's UAL rows hold (the RecordType of each stored copy); none in a case without
    the m365_ual table (a case that holds no UAL entry, or no store)."""
    from valkyrie_ir import store
    from valkyrie_ir.m365.ual import security
    if con is None or "m365_ual" not in store.existing_tables(con):
        return set()
    rows = con.execute("SELECT DISTINCT record_type FROM m365_ual WHERE record_type IS NOT NULL").fetchall()
    return {t for (v,) in rows if (t := security.record_type_of(v)) is not None}


def user_retention(st: dict, *, object_id: str | None = None, upn: str | None = None) -> dict:
    """{"class": "e5_class_user" | "audit_standard" | NOT_ESTABLISHED, "reason"} of one user (module docstring);
    the user is found by object ID, else by user principal name as written."""
    lic, _ = _knowledge()
    users, skus = st.get(snap.USERS), st.get(snap.SKUS)
    if users is None or skus is None:
        return {"class": NOT_ESTABLISHED, "reason": "the case holds no graph.user_licenses and graph.subscribed_skus "
                                                    "snapshots"}
    user = None
    if object_id:
        user = users["objects"].get(object_id.lower())
    if user is None and upn:
        user = next((a for a in users["objects"].values() if a.get("userPrincipalName") == upn), None)
    if user is None:
        return {"class": NOT_ESTABLISHED, "reason": "the user is not in the graph.user_licenses snapshot"}
    assigned = user.get("assignedLicenses")
    if not isinstance(assigned, list):
        return {"class": NOT_ESTABLISHED, "reason": "the user's assignedLicenses are not in the export"}
    named = {e["sku_id"]: e["retention_class"] for e in lic.entries if e["kind"] == "sku"}
    audit_plan = next(e["service_plan_id"] for e in lic.entries if e.get("grants") == "advanced_auditing")
    by_sku = {str(a.get("skuId", "")).lower(): a for a in skus["objects"].values()}
    found_named = found_plan_only = False
    for al in assigned:
        sid = str(al.get("skuId", "")).lower() if isinstance(al, dict) else ""
        sku = by_sku.get(sid)
        if sku is None:
            return {"class": NOT_ESTABLISHED, "reason": "a SKU of the user's licenses is not in the "
                                                        "graph.subscribed_skus snapshot"}
        force = _in_force(lic, "status.capability", sku.get("capabilityStatus"))
        if force is None:
            return {"class": NOT_ESTABLISHED, "reason": "a capabilityStatus value the page does not list"}
        disabled = {str(x).lower() for x in al.get("disabledPlans") or []}
        plans = {str(p.get("servicePlanId", "")).lower() for p in sku.get("servicePlans") or [] if isinstance(p, dict)}
        has_plan = audit_plan in plans and audit_plan not in disabled
        if not force:
            continue
        if named.get(sid) == "e5_class_user":
            if audit_plan in disabled:
                return {"class": NOT_ESTABLISHED, "reason": "M365_ADVANCED_AUDITING is disabled on a license the "
                                                            "retention page names"}
            found_named = True
        elif has_plan:
            found_plan_only = True
    if found_named:
        return {"class": "e5_class_user", "reason": "a license in force that the retention page names"}
    if found_plan_only:
        return {"class": NOT_ESTABLISHED, "reason": "M365_ADVANCED_AUDITING through a product the retention page does "
                                                    "not name"}
    return {"class": "audit_standard", "reason": "no license in force that the retention page names or that holds "
                                                 "M365_ADVANCED_AUDITING"}


ON_AT_COLLECTION, OFF_AT_COLLECTION = "on_at_collection", "off_at_collection"


def auditing_at_collection(st: dict) -> dict:
    """{"state": ON_AT_COLLECTION | OFF_AT_COLLECTION | NOT_ESTABLISHED, "reason", "stated_by_analyst",
    "evidence_ids"} from exo.admin_audit_log_config. True is on at collection. False is off at collection only when
    every file of the snapshot is stated (--powershell-session) to come from Exchange Online PowerShell: in Security &
    Compliance PowerShell "the UnifiedAuditLogIngestionEnabled property is always False, even when auditing is turned
    on" (audit-log-enable-disable). True stated as Security & Compliance PowerShell contradicts that page and is not
    established. Neither value says since when."""
    k = st.get(snap.AALC)
    if k is None or not k["objects"]:
        return {"state": NOT_ESTABLISHED, "reason": "no Get-AdminAuditLogConfig snapshot", "stated_by_analyst": False,
                "evidence_ids": []}
    ids = k["evidence_ids"]
    sessions = k.get("sessions") or [None]
    v = snap.bool_value(next(iter(k["objects"].values())).get("UnifiedAuditLogIngestionEnabled"))
    stated = any(x is not None for x in sessions)
    if v is True and "security-compliance" in sessions:
        return {"state": NOT_ESTABLISHED, "stated_by_analyst": True, "evidence_ids": ids,
                "reason": "UnifiedAuditLogIngestionEnabled True in output stated as Security & Compliance PowerShell, "
                          "where the page says it is always False: the statement and the value disagree"}
    if v is True:
        return {"state": ON_AT_COLLECTION, "reason": "UnifiedAuditLogIngestionEnabled True at collection",
                "stated_by_analyst": stated, "evidence_ids": ids}
    if v is False and sessions == ["exchange-online"]:
        return {"state": OFF_AT_COLLECTION, "stated_by_analyst": True, "evidence_ids": ids,
                "reason": "UnifiedAuditLogIngestionEnabled False at collection, in Exchange Online PowerShell as the "
                          "analyst states"}
    if v is False:
        return {"state": NOT_ESTABLISHED, "stated_by_analyst": stated, "evidence_ids": ids,
                "reason": ("UnifiedAuditLogIngestionEnabled False in Security & Compliance PowerShell, where it is "
                           "always False" if "security-compliance" in sessions else
                           "UnifiedAuditLogIngestionEnabled False, which Security & Compliance PowerShell always "
                           "returns; no session is stated (--powershell-session)")}
    return {"state": NOT_ESTABLISHED, "reason": "UnifiedAuditLogIngestionEnabled is not read",
            "stated_by_analyst": stated, "evidence_ids": ids}


def mailbox_auditing_at_collection(st: dict) -> dict:
    """{"state": ON_AT_COLLECTION | OFF_AT_COLLECTION | NOT_ESTABLISHED, "reason", "audit_enabled_reading",
    "evidence_ids"} from exo.organization_config: AuditDisabled False is mailbox auditing on by default turned on at
    collection, True turned off ("From the time you turn off mailbox auditing on by default, no mailbox actions are
    audited, even if mailbox auditing is enabled on a mailbox"; audit-mailboxes). Neither says since when.
    ``audit_enabled_reading`` says how Get-Mailbox AuditEnabled reads: it never shows Set-Mailbox -AuditEnabled $true
    on a mailbox (with the default on it "always displays True"; with it off, setting it to True "is ignored"), so it
    never lifts the search_path_excludes of non-E5 mailbox events [B9]."""
    k = st.get(snap.ORGCFG)
    v = (snap.bool_value(next(iter(k["objects"].values())).get("AuditDisabled"))
         if k is not None and k["objects"] else None)
    ids = k["evidence_ids"] if k is not None else []
    if v is False:
        return {"state": ON_AT_COLLECTION, "evidence_ids": ids,
                "reason": "AuditDisabled False at collection: mailbox auditing on by default is on",
                "audit_enabled_reading": "AuditEnabled always displays True while mailbox auditing on by default is "
                                         "on, so it does not show a mailbox set with Set-Mailbox -AuditEnabled $true"}
    if v is True:
        return {"state": OFF_AT_COLLECTION, "evidence_ids": ids,
                "reason": "AuditDisabled True at collection: mailbox auditing on by default is off, and no mailbox "
                          "action is audited from the time it was turned off, which the snapshot does not show",
                "audit_enabled_reading": "with mailbox auditing on by default off, AuditEnabled True is ignored: no "
                                         "mailbox action is audited"}
    return {"state": NOT_ESTABLISHED, "evidence_ids": ids,
            "reason": "no Get-OrganizationConfig snapshot" if k is None else "AuditDisabled is not read",
            "audit_enabled_reading": "AuditEnabled does not show a mailbox set with Set-Mailbox -AuditEnabled $true "
                                     "(it always displays True while mailbox auditing on by default is on)"}


def federated_domains(st: dict) -> dict:
    """{"domains": [...], "state": complete or not} of the graph.domains snapshot: the domains whose
    authenticationType is Federated (sign-in failures of their users are at the identity provider [C5])."""
    k = st.get(snap.DOMAINS)
    if k is None:
        return {"domains": [], "state": NOT_ESTABLISHED}
    return {"domains": sorted(key for key, a in k["objects"].items() if a.get("authenticationType") == "Federated"),
            "state": k["completeness"]}
