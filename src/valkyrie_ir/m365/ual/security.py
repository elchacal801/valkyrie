"""The UAL security record types of design section 4.1: 28 ThreatIntelligence, 29 MailSubmission, 40
SecurityComplianceAlerts, 41 ThreatIntelligenceUrl, 47 ThreatIntelligenceAtpContent, 51 HygieneEvent, 61
InformationWorkerProtection, 64 AirInvestigation and 65 Quarantine (knowledge/m365/security_record_types.json).

They arrive through every ``m365-ual`` shape. A record whose ``RecordType`` is one of them (the number, as the
common schema writes it, or the member name of the AuditLogRecordType table) is read by the common schema as every
record is (valkyrie_ir.m365.ual.derive), and then by the AuditData keys of its type's schema section on the Office
365 Management Activity API schema page (MGMT_SCHEMA_URL; FIELD_MAPS). The page does not map a record type to a
section: the section of each type is inferred from the names of both, and the knowledge file says so
(``schema_basis``).

**Fields** (FIELD_MAPS; field names ``rt<type>_<field>`` in ``m365_field_stats``, so that no record of another type
gets a state for them):

- 28, the email message events table: ``AttachmentData``, ``DetectionType``, ``DetectionMethod``,
  ``InternetMessageId``, ``NetworkMessageId``, ``P1Sender``, ``P2Sender``, ``Policy``, ``Recipients``, ``SenderIp``,
  ``Subject``, ``Verdict``, ``MessageTime``, ``EventDeepLink``, ``Delivery Action``, ``Original Delivery location``,
  ``Latest Delivery location``, ``Directionality``, ``ThreatsAndDetectionTech``, ``AdditionalActionsAndResults``,
  ``Connectors``, ``AuthDetails``, ``SystemOverrides`` and ``Phish Confidence Level``. Keys are read as the page
  writes them, with their spaces: no capture shows how a record spells them, so a record that holds them under
  another spelling counts them among the keys outside its schema (``keys_not_in_schema``) and the page's key reads
  ``not_in_export``. The page lists ``Policy`` twice, the second time with the type ``Self.PolicyAction``; that
  second key's name is not stated, so it is not read.
- 41, the URL time-of-click events table: ``AppName``, ``URLClickAction``, ``SourceId``, ``TimeOfClick``, ``URL`` and
  ``UserIp`` (``UserId`` is a common-schema key).
- 47, the file events table: ``FileData``, ``SourceWorkload``, ``DetectionMethod``, ``LastModifiedDate``,
  ``LastModifiedBy`` and ``EventDeepLink``.
- 40, the Security and Compliance Alerts table: ``AlertId``, ``AlertType``, ``Name``, ``PolicyId``, ``Status``,
  ``Severity``, ``Category``, ``Source``, ``Comments``, ``Data``, ``AlertEntityId`` and ``EntityType``.
- 51, the hygiene events table: ``Audit``, ``Event``, ``EventId``, ``EventValue`` and ``Reason``.
- 64, the main investigation table of the AIR section: ``InvestigationId``, ``InvestigationName``,
  ``InvestigationType``, ``LastUpdateTimeUtc``, ``StartTimeUtc``, ``Status``, ``DeeplinkURL``, ``Actions`` and
  ``Data`` (its entities are in the ``Data`` string, whose layout the page does not give, so they are not read).
- 65, the quarantine table: ``RequestType``, ``RequestSource``, ``NetworkMessageId`` and ``ReleaseTo``.
- 29 and 61: no key past the common schema. The Submission table lists event names (``AdminSubmissionRegistered``
  and the others), not keys of a record, and the page has no section for 61.

**Identity observations** (valkyrie_ir.identity, key type ``smtp_address``, which never merges with a UPN): each
entry of a 28 record's ``Recipients`` (role ``recipient``, subject ``recipient[i]``), its ``P1Sender`` (the
envelope sender, subject ``p1_sender``) and ``P2Sender`` (the From address, subject ``p2_sender``), both role
``sender``, and a 65 record's ``ReleaseTo`` (``recipient``). ``LastModifiedBy`` (47) and ``EventValue`` (51) are not
read as identities: the page calls the first an "Identifier (for example, an email address)" and the second "The
user who was impacted", which name no key type.

Pure Python: no DuckDB. Values from the record are never put in a message.
"""

from valkyrie_ir import fields, identity

MGMT_SCHEMA_URL = ("https://learn.microsoft.com/office/office-365-management-api/"
                   "office-365-management-activity-api-schema")
# The member names of the AuditLogRecordType table for these types
MEMBERS = {28: "ThreatIntelligence", 29: "MailSubmission", 40: "SecurityComplianceAlerts", 41: "ThreatIntelligenceUrl",
           47: "ThreatIntelligenceAtpContent", 51: "HygieneEvent", 61: "InformationWorkerProtection",
           64: "AirInvestigation", 65: "Quarantine"}
BY_MEMBER = {v: k for k, v in MEMBERS.items()}
RECORD_TABLE = "m365_ual"

F = fields.FieldSpec
_SPECS = {
    28: (F("attachment_data", "AttachmentData", "other"), F("detection_type", "DetectionType", "other"),
         F("detection_method", "DetectionMethod", "other"), F("internet_message_id", "InternetMessageId", "other"),
         F("network_message_id", "NetworkMessageId", "other"),
         F("p1_sender", "P1Sender", "identity", role="sender"), F("p2_sender", "P2Sender", "identity", role="sender"),
         F("policy", "Policy", "other"), F("recipients", "Recipients", "identity", role="recipient", multi=True),
         F("sender_ip", "SenderIp", "ip", role="sender"), F("subject", "Subject", "other"),
         F("verdict", "Verdict", "other"), F("message_time", "MessageTime", "time", ts_role="occurred"),
         F("event_deep_link", "EventDeepLink", "other"), F("delivery_action", "Delivery Action", "other"),
         F("original_delivery_location", "Original Delivery location", "other"),
         F("latest_delivery_location", "Latest Delivery location", "other"),
         F("directionality", "Directionality", "other"),
         F("threats_and_detection_tech", "ThreatsAndDetectionTech", "other"),
         F("additional_actions_and_results", "AdditionalActionsAndResults", "other"),
         F("connectors", "Connectors", "other"), F("auth_details", "AuthDetails", "other"),
         F("system_overrides", "SystemOverrides", "other"),
         F("phish_confidence_level", "Phish Confidence Level", "other")),
    41: (F("app_name", "AppName", "other"), F("url_click_action", "URLClickAction", "other"),
         F("source_id", "SourceId", "other"), F("time_of_click", "TimeOfClick", "time", ts_role="occurred"),
         F("url", "URL", "other"), F("user_ip", "UserIp", "ip", role="device")),
    47: (F("file_data", "FileData", "other"), F("source_workload", "SourceWorkload", "other"),
         F("detection_method", "DetectionMethod", "other"),
         F("last_modified_date", "LastModifiedDate", "time", ts_role="unstated"),
         F("last_modified_by", "LastModifiedBy", "other"), F("event_deep_link", "EventDeepLink", "other")),
    40: (F("alert_id", "AlertId", "other"), F("alert_type", "AlertType", "other"), F("name", "Name", "other"),
         F("policy_id", "PolicyId", "other"), F("status", "Status", "other"), F("severity", "Severity", "other"),
         F("category", "Category", "other"), F("source", "Source", "other"), F("comments", "Comments", "other"),
         F("data", "Data", "other"), F("alert_entity_id", "AlertEntityId", "other"),
         F("entity_type", "EntityType", "other")),
    51: (F("audit", "Audit", "other"), F("event", "Event", "other"), F("event_id", "EventId", "other"),
         F("event_value", "EventValue", "other"), F("reason", "Reason", "other")),
    64: (F("investigation_id", "InvestigationId", "other"), F("investigation_name", "InvestigationName", "other"),
         F("investigation_type", "InvestigationType", "other"),
         F("last_update_time_utc", "LastUpdateTimeUtc", "time", ts_role="unstated"),
         F("start_time_utc", "StartTimeUtc", "time", ts_role="unstated"), F("status", "Status", "other"),
         F("deeplink_url", "DeeplinkURL", "other"), F("actions", "Actions", "other"), F("data", "Data", "other")),
    65: (F("request_type", "RequestType", "other"), F("request_source", "RequestSource", "other"),
         F("network_message_id", "NetworkMessageId", "other"),
         F("release_to", "ReleaseTo", "identity", role="recipient")),
    29: (),
    61: (),
}
FIELD_MAPS = {t: fields.FieldMap(f"ual.rt{t}", tuple(F(f"rt{t}_{s.name}", s.source, s.kind, s.role, s.multi,
                                                        s.ts_role) for s in specs)).check()
              for t, specs in _SPECS.items()}
# The keys of the common schema, the AppAccessContext type and the keys every record may carry beside them (the
# common schema page's table; Version, as the sample records show it): a key of a security record outside these and
# its type's table is counted, never read
COMMON_KEYS = frozenset(("Id", "RecordType", "CreationTime", "Operation", "OrganizationId", "UserType", "UserKey",
                         "Workload", "ResultStatus", "ObjectId", "UserId", "ClientIP", "Scope", "AppAccessContext",
                         "Version"))


def record_type_of(value) -> int | None:
    """The security record type a RecordType value names (a number, its text, or a member name), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value in MEMBERS else None
    if isinstance(value, str):
        v = value.strip()
        if v.isascii() and v.isdigit() and len(v) <= 4:
            n = int(v)
            return n if n in MEMBERS else None
        return BY_MEMBER.get(v)
    return None


def read(ad: dict, rid: str, synthetic: bool = False):
    """(record type, states, observations, keys outside the schema) of a security record, or None for a record of
    another type. ``ad`` is the parsed AuditData object."""
    rt = record_type_of(ad.get("RecordType"))
    if rt is None:
        return None
    fmap = FIELD_MAPS[rt]
    states, obs = {}, []
    for f in fmap.fields:
        v = ad.get(f.source, fields.MISSING)
        states[f.name] = fields.classify(v, source="json")
    known = COMMON_KEYS | {f.source for f in fmap.fields}
    outside = sum(1 for k in ad if k not in known)
    O = identity.Observation

    def add(fname, value, role, subject):
        if isinstance(value, str) and value.strip():
            obs.append(O(RECORD_TABLE, rid, fname, "smtp_address", value, role, subject, synthetic).check())
    if rt == 28:
        if states["rt28_p1_sender"] == "populated":
            add("rt28_p1_sender", ad["P1Sender"], "sender", "p1_sender")
        if states["rt28_p2_sender"] == "populated":
            add("rt28_p2_sender", ad["P2Sender"], "sender", "p2_sender")
        r = ad.get("Recipients")
        if isinstance(r, list):
            for i, x in enumerate(r):
                add("rt28_recipients", x, "recipient", f"recipient[{i}]")
        elif states["rt28_recipients"] == "populated":
            states["rt28_recipients"] = "unparseable"   # the page types it Collection(Edm.String)
    elif rt == 65 and states["rt65_release_to"] == "populated":
        add("rt65_release_to", ad["ReleaseTo"], "recipient", "release_to")
    return rt, states, obs, outside
