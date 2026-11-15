"""The Entra ID shapes of ``--source entra-signins`` and ``--source entra-audit``: the Microsoft Graph ``signIns``
and ``directoryAudits`` lists in v1.0 and beta (valkyrie_ir.m365.graph reads the response bodies), and the columns,
field states and identity observations of each record.

**Shapes read** (SHAPES; ``knowledge/m365/shapes.json`` gives each its status, ``schema-derived``):
``signin.graph_v1``, ``signin.graph_beta``, ``diraudit.graph_v1`` and ``diraudit.graph_beta``. The portal downloads
and Microsoft-Extractor-Suite output of the design (NO_PARSER) have no parser: no checked page gives the columns
or keys of a portal download (the download page names its formats, CSV and JSON, and its caps, not its layout), and
MES layouts are known only from captures, so such a file is refused with that reason, never read under a Graph
shape's assumptions.

**Schemas.** The properties of each resource and API version (KEYS) are those its Microsoft Learn resource page
lists (SIGNIN_V1_URL, SIGNIN_BETA_URL, AUDIT_V1_URL, AUDIT_BETA_URL), together with those the ``$metadata`` of
microsoftgraph/msgraph-metadata at commit 06a4f0c (METADATA_COMMIT) declares for the entity type: the v1.0
``$metadata`` declares ``homeTenantId``, ``resourceTenantId``, ``servicePrincipalId``, ``servicePrincipalName``,
``userAgent``, ``authenticationAppDeviceDetails`` and ``riskEventTypes`` on v1.0 ``signIn``, which the v1.0 page does
not list, so a v1.0 record can hold them. A field whose key is in neither for the record's version is
``not_in_schema`` (for example ``sessionId`` in a v1.0 sign-in list [C2]); a key of the schema missing from a record
is ``not_in_export``. Keys of a record that neither lists are counted per entry (``keys_not_in_schema``), never
dropped: ``raw`` holds the record as parsed.

**The Prefer header** (knowledge/m365/evolvable_enums.json; design sections 6.6 and 6.9). An evolvable enum of the
record's version and resource read from a list whose request did not carry ``Prefer: include-unknown-enum-members``,
or where that is not recorded (``--prefer-header no`` or ``unknown``), gets the field state ``enum_mask_possible``:
"By default, a GET operation returns only known members", and the pages do not say what is returned in place of a
member left out, so no value of the field is read as the member it names. The value is kept in the column as written.
A value that holds a member the pages list as returned only with the header (a flags enum's value is split at its
commas) is read as written, and counted (``enum_members_needing_header``): the header was sent for that response,
whatever was stated. With ``--prefer-header yes`` the sentinel (``unknownFutureValue``, written
``UnknownFutureValue`` in ``tokenIssuerType``) is ``vendor_placeholder`` (knowledge/m365/placeholders.json). In every
other enum-typed property (ENUM_PROPERTIES: those the ``$metadata`` types with an enum, such as ``riskState``,
``conditionalAccessStatus``, ``userType``, ``originalTransferMethod`` and the directory audit's ``result``) the
sentinel is ``vendor_placeholder`` whatever the header, never a populated value.

**Time** (valkyrie_ir.timemodel): ``createdDateTime`` is the time "the sign-in was initiated" and
``activityDateTime`` the time "the activity was performed", both "always in UTC" (the resource pages), so their
``ts_role`` is ``occurred``; a value with ``Z`` or an offset gets ``ts_basis`` ``offset_in_value``, one without
``utc_by_schema``.

**Sign-in kind.** ``signInEventTypes`` (beta only) with one member gives ``interactive``, ``non_interactive``,
``service_principal`` or ``managed_identity``; every other record (every v1.0 record) is ``not_established``.

**Identity observations** (valkyrie_ir.identity). Sign-ins: ``userId`` (object ID), ``userPrincipalName`` (UPN) and
``userDisplayName`` of subject ``user`` as the actor; ``appId`` as the client application; ``resourceId`` as the
resource, read as an application ID (assumption: the page says "ID of the resource", and its example value is the
application ID of Microsoft Graph). ``servicePrincipalId`` is not read as an identity: the beta page calls it "The
application identifier used for sign-in", which names neither an application ID nor a service principal's object
ID. Directory audits: ``initiatedBy.user`` (``id``, ``userPrincipalName``, ``displayName``) of subject
``initiator_user`` and ``initiatedBy.app`` (``appId``, ``servicePrincipalId``, ``displayName``) of subject
``initiator_app``, as actors; each entry of ``targetResources`` as its own subject, by its ``type``: ``User``,
``Group``, ``Device`` and ``Application`` entries give an object ID, ``ServicePrincipal`` entries a service
principal object ID, a ``User`` entry's ``userPrincipalName`` a UPN; entries of other types are counted.

**Tenants.** No property of either resource names the organization a record belongs to. Beta sign-ins hold
``homeTenantId`` ("The tenant identifier of the user initiating the sign-in") and ``resourceTenantId``; they are
stored and listed per entry (``home_tenant_ids``, ``resource_tenant_ids``), not as the entry's ``tenant_ids``.

Pure Python: no DuckDB. Messages name lines, records and keys, never a value from the file.
"""

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from valkyrie_ir import fields, identity, timemodel

SIGNIN_SOURCE = "entra-signins"
AUDIT_SOURCE = "entra-audit"
# 2 (M4 run 1): unknownFutureValue in an enum-typed property is vendor_placeholder; a homeTenantId or
# resourceTenantId that is not a GUID is unparseable and not listed; numbers too large to be finite and integers past
# jsonread.MAX_INT_DIGITS refuse the body (valkyrie_ir.m365.graph)
SHAPE_VERSION = 2
GUID = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
RECOGNIZED = "recognized"
STATED = "stated by analyst, not reproduced"
METADATA_COMMIT = "06a4f0cac6c8e5bcb7c9149bcfaa32a6e360a174"
METADATA_URL = f"https://github.com/microsoftgraph/msgraph-metadata/tree/{METADATA_COMMIT}"
SIGNIN_V1_URL = "https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-1.0"
SIGNIN_BETA_URL = "https://learn.microsoft.com/graph/api/resources/signin?view=graph-rest-beta"
AUDIT_V1_URL = "https://learn.microsoft.com/graph/api/resources/directoryaudit?view=graph-rest-1.0"
AUDIT_BETA_URL = "https://learn.microsoft.com/graph/api/resources/directoryaudit?view=graph-rest-beta"
TS_ROLE = "occurred"
PREFER = ("yes", "no", "unknown")
SENTINELS = ("unknownFutureValue", "UnknownFutureValue")
_TIME = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?"
                   r"(Z|[+-][0-9]{2}:[0-9]{2})?$")

# ----- the schemas ----------------------------------------------------------------------------------------------
_SIGNIN_V1 = frozenset((
    # the v1.0 resource page (properties and JSON representation)
    "appDisplayName", "appId", "appliedConditionalAccessPolicies", "clientAppUsed", "conditionalAccessStatus",
    "correlationId", "createdDateTime", "deviceDetail", "id", "ipAddress", "isInteractive", "location",
    "resourceDisplayName", "resourceId", "riskDetail", "riskEventTypes", "riskEventTypes_v2", "riskLevelAggregated",
    "riskLevelDuringSignIn", "riskState", "status", "userDisplayName", "userId", "userPrincipalName",
    # the v1.0 $metadata (METADATA_COMMIT) adds
    "authenticationAppDeviceDetails", "homeTenantId", "resourceTenantId", "servicePrincipalId",
    "servicePrincipalName", "userAgent"))
_SIGNIN_BETA = frozenset((
    "agent", "appDisplayName", "appId", "appliedConditionalAccessPolicies", "appliedEventListeners",
    "appOwnerTenantId", "appTokenProtectionStatus", "authenticationAppDeviceDetails",
    "authenticationAppPolicyEvaluationDetails", "authenticationContextClassReferences", "authenticationDetails",
    "authenticationMethodsUsed", "authenticationProcessingDetails", "authenticationProtocol",
    "authenticationRequirement", "authenticationRequirementPolicies", "autonomousSystemNumber", "azureResourceId",
    "clientAppUsed", "clientCredentialType", "clientSessionId", "conditionalAccessAudiences",
    "conditionalAccessStatus", "correlationId", "createdDateTime", "crossTenantAccessType", "deviceDetail",
    "federatedCredentialId", "flaggedForReview", "globalSecureAccessIpAddress", "homeTenantId", "homeTenantName",
    "id", "incomingTokenType", "ipAddress", "ipAddressFromResourceProvider", "isInteractive", "isTenantRestricted",
    "isThroughGlobalSecureAccess", "location", "managedServiceIdentity", "mfaDetail", "networkLocationDetails",
    "originalRequestId", "originalTransferMethod", "privateLinkDetails", "processingTimeInMilliseconds",
    "resourceDisplayName", "resourceId", "resourceOwnerTenantId", "resourceServicePrincipalId", "resourceTenantId",
    "riskDetail", "riskEventTypes_v2", "riskLevelAggregated", "riskLevelDuringSignIn", "riskState", "rootActorId",
    "servicePrincipalCredentialKeyId", "servicePrincipalCredentialThumbprint", "servicePrincipalId",
    "servicePrincipalName", "sessionId", "sessionLifetimePolicies", "signInEventTypes", "signInIdentifier",
    "signInIdentifierType", "signInTokenProtectionStatus", "status", "tokenIssuerName", "tokenIssuerType",
    "tokenProtectionStatusDetails", "uniqueTokenIdentifier", "userAgent", "userDisplayName", "userId",
    "userPrincipalName", "userType"))
# The beta-only sign-in properties of [C2]: in neither the v1.0 page nor the v1.0 $metadata
SIGNIN_BETA_ONLY = frozenset(("sessionId", "uniqueTokenIdentifier", "authenticationProcessingDetails",
                              "incomingTokenType", "originalTransferMethod", "signInEventTypes",
                              "authenticationProtocol"))
_AUDIT_V1 = frozenset(("activityDateTime", "activityDisplayName", "additionalDetails", "category", "correlationId",
                       "id", "initiatedBy", "loggedByService", "operationType", "result", "resultReason",
                       "targetResources"))
# beta adds userAgent (its page and $metadata) and performedBy ($metadata only)
_AUDIT_BETA = _AUDIT_V1 | {"userAgent", "performedBy"}
AUDIT_BETA_ONLY = frozenset(("userAgent", "performedBy"))
# The properties of each resource and API version whose type is an enum type of the $metadata at METADATA_COMMIT
# (each of those enum types has the member unknownFutureValue). A value unknownFutureValue in one of them is the
# sentinel, never a member read as written: vendor_placeholder (knowledge/m365/placeholders.json). The evolvable enums
# of knowledge/m365/evolvable_enums.json keep their own rule (_states).
ENUM_PROPERTIES = {
    ("signIn", "v1.0"): frozenset(("conditionalAccessStatus", "riskDetail", "riskEventTypes", "riskLevelAggregated",
                                   "riskLevelDuringSignIn", "riskState")),
    ("signIn", "beta"): frozenset(("appTokenProtectionStatus", "authenticationProtocol", "clientCredentialType",
                                   "conditionalAccessStatus", "crossTenantAccessType", "incomingTokenType",
                                   "originalTransferMethod", "riskDetail", "riskLevelAggregated",
                                   "riskLevelDuringSignIn", "riskState", "signInIdentifierType",
                                   "signInTokenProtectionStatus", "tokenIssuerType", "userType")),
    ("directoryAudit", "v1.0"): frozenset(("result",)),
    ("directoryAudit", "beta"): frozenset(("result",)),
}
KEYS = {("signIn", "v1.0"): _SIGNIN_V1, ("signIn", "beta"): _SIGNIN_BETA,
        ("directoryAudit", "v1.0"): _AUDIT_V1, ("directoryAudit", "beta"): _AUDIT_BETA}
assert not SIGNIN_BETA_ONLY & _SIGNIN_V1 and SIGNIN_BETA_ONLY <= _SIGNIN_BETA
assert not AUDIT_BETA_ONLY & _AUDIT_V1

F = fields.FieldSpec
SIGNIN_MAP = fields.FieldMap("signin.graph", (
    F("id", "id", "other"),
    F("created_date_time", "createdDateTime", "time", ts_role=TS_ROLE),
    F("user_id", "userId", "identity", role="actor"),
    F("user_principal_name", "userPrincipalName", "identity", role="actor"),
    F("user_display_name", "userDisplayName", "identity", role="actor"),
    F("app_id", "appId", "identity", role="client_app"),
    F("resource_id", "resourceId", "identity", role="resource"),
    F("ip_address", "ipAddress", "ip", role="device"),
    F("correlation_id", "correlationId", "other"),
    F("status_error_code", "status.errorCode", "other"),
    F("conditional_access_status", "conditionalAccessStatus", "other"),
    F("is_interactive", "isInteractive", "other"),
    F("client_app_used", "clientAppUsed", "other"),
    F("device_id", "deviceDetail.deviceId", "other"),
    F("user_agent", "userAgent", "other"),
    F("home_tenant_id", "homeTenantId", "other"),
    F("resource_tenant_id", "resourceTenantId", "other"),
    F("risk_detail", "riskDetail", "other", enum=True),
    F("risk_state", "riskState", "other"),
    F("user_type", "userType", "other"),
    F("session_id", "sessionId", "other"),
    F("unique_token_identifier", "uniqueTokenIdentifier", "other"),
    F("sign_in_event_types", "signInEventTypes", "other"),
    F("incoming_token_type", "incomingTokenType", "other", enum=True),
    F("authentication_protocol", "authenticationProtocol", "other", enum=True),
    F("cross_tenant_access_type", "crossTenantAccessType", "other", enum=True),
    F("token_issuer_type", "tokenIssuerType", "other", enum=True),
    F("original_transfer_method", "originalTransferMethod", "other"),
)).check()
AUDIT_MAP = fields.FieldMap("diraudit.graph", (
    F("id", "id", "other"),
    F("activity_date_time", "activityDateTime", "time", ts_role=TS_ROLE),
    F("activity_display_name", "activityDisplayName", "other"),
    F("category", "category", "other"),
    F("correlation_id", "correlationId", "other"),
    F("result", "result", "other"),
    F("result_reason", "resultReason", "other"),
    F("logged_by_service", "loggedByService", "other"),
    F("operation_type", "operationType", "other"),
    F("initiated_by", "initiatedBy", "other"),
    F("initiator_user_id", "initiatedBy.user.id", "identity", role="actor"),
    F("initiator_upn", "initiatedBy.user.userPrincipalName", "identity", role="actor"),
    F("initiator_display_name", "initiatedBy.user.displayName", "identity", role="actor"),
    F("initiator_ip", "initiatedBy.user.ipAddress", "ip", role="device"),
    F("initiator_app_id", "initiatedBy.app.appId", "identity", role="actor"),
    F("initiator_sp_id", "initiatedBy.app.servicePrincipalId", "identity", role="actor"),
    F("initiator_app_name", "initiatedBy.app.displayName", "identity", role="actor"),
    F("target_resources", "targetResources", "identity", role="target", multi=True),
    F("user_agent", "userAgent", "other"),
)).check()


@dataclass(frozen=True)
class Shape:
    name: str
    source_type: str
    version: str
    resource: str          # the Graph entity type
    list_path: str         # the list's path under the version, as @odata.context and request lines name it
    table: str
    fmap: fields.FieldMap
    coverage_fields: tuple
    beta_only: frozenset
    collector: str = "graph"


_SIGNIN_COV = ("id", "created_date_time", "user_id", "user_principal_name", "app_id", "ip_address",
               "status_error_code")
_AUDIT_COV = ("id", "activity_date_time", "activity_display_name", "category", "result", "initiated_by")
SHAPES_BY_NAME = {s.name: s for s in (
    Shape("signin.graph_v1", SIGNIN_SOURCE, "v1.0", "signIn", "auditLogs/signIns", "m365_signin", SIGNIN_MAP,
          _SIGNIN_COV, SIGNIN_BETA_ONLY),
    Shape("signin.graph_beta", SIGNIN_SOURCE, "beta", "signIn", "auditLogs/signIns", "m365_signin", SIGNIN_MAP,
          _SIGNIN_COV, SIGNIN_BETA_ONLY),
    Shape("diraudit.graph_v1", AUDIT_SOURCE, "v1.0", "directoryAudit", "auditLogs/directoryAudits",
          "m365_dir_audit", AUDIT_MAP, _AUDIT_COV, AUDIT_BETA_ONLY),
    Shape("diraudit.graph_beta", AUDIT_SOURCE, "beta", "directoryAudit", "auditLogs/directoryAudits",
          "m365_dir_audit", AUDIT_MAP, _AUDIT_COV, AUDIT_BETA_ONLY),
)}
SHAPES = {SIGNIN_SOURCE: ("signin.graph_v1", "signin.graph_beta"),
          AUDIT_SOURCE: ("diraudit.graph_v1", "diraudit.graph_beta")}
NO_PARSER = {SIGNIN_SOURCE: ("signin.portal_csv", "signin.portal_json", "signin.mes"),
             AUDIT_SOURCE: ("diraudit.portal_csv", "diraudit.portal_json", "diraudit.mes")}


def shape_for(source_type: str, version: str) -> Shape:
    return next(SHAPES_BY_NAME[n] for n in SHAPES[source_type] if SHAPES_BY_NAME[n].version == version)


# ----- the stored columns ---------------------------------------------------------------------------------------
_PLACE = (("line", "BIGINT"), ("page", "BIGINT"), ("page_index", "BIGINT"))
SIGNIN_COLUMNS = _PLACE + (
    ("signin_id", "VARCHAR"), ("correlation_id", "VARCHAR"), ("signin_kind", "VARCHAR"),
    *timemodel.TS_COLUMNS,
    ("user_object_id", "VARCHAR"), ("upn_raw", "VARCHAR"), ("user_display_name", "VARCHAR"), ("app_id", "VARCHAR"),
    ("resource_id", "VARCHAR"), ("ip_raw", "VARCHAR"), ("ip", "VARCHAR"), ("status_code", "BIGINT"),
    ("ca_status", "VARCHAR"), ("is_interactive", "VARCHAR"), ("session_id", "VARCHAR"),
    ("unique_token_id", "VARCHAR"), ("incoming_token_type", "VARCHAR"), ("authentication_protocol", "VARCHAR"),
    ("device_id", "VARCHAR"), ("user_agent", "VARCHAR"), ("home_tenant_id", "VARCHAR"),
    ("resource_tenant_id", "VARCHAR"), ("raw", "JSON"),
)
AUDIT_COLUMNS = _PLACE + (
    ("audit_id", "VARCHAR"),
    *timemodel.TS_COLUMNS,
    ("category", "VARCHAR"), ("activity", "VARCHAR"), ("operation_type", "VARCHAR"), ("result", "VARCHAR"),
    ("result_reason", "VARCHAR"), ("logged_by_service", "VARCHAR"), ("correlation_id", "VARCHAR"),
    ("initiated_by", "JSON"), ("target_resources", "JSON"), ("user_agent", "VARCHAR"), ("raw", "JSON"),
)
COLUMNS = {"m365_signin": SIGNIN_COLUMNS, "m365_dir_audit": AUDIT_COLUMNS}
DERIVED = {t: tuple(c for c, _ in cols if c not in ("line", "page", "page_index", "raw")) for t, cols in COLUMNS.items()}
KINDS = {"interactiveUser": "interactive", "nonInteractiveUser": "non_interactive",
         "servicePrincipal": "service_principal", "managedIdentity": "managed_identity"}
TARGET_TYPES = {"User": ("object_id", None), "Group": ("object_id", None), "Device": ("object_id", None),
                "Application": ("object_id", None), "ServicePrincipal": ("sp_object_id", None)}


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_id(evidence_sha256: str, ordinal: int) -> str:
    return hashlib.sha256(f"{evidence_sha256}:{ordinal}".encode()).hexdigest()


# ----- the knowledge files ----------------------------------------------------------------------------------------

def evolvable(version: str, resource: str) -> dict:
    """{property: (members, members_with_header)} of the evolvable enums the knowledge file lists for a resource and
    API version."""
    from valkyrie_ir.knowledge import dated
    out = {}
    for e in dated.m365("evolvable_enums").entries:
        if e["api_version"] == version and e["resource"] == resource:
            out[e["property"]] = (tuple(e["members"]), tuple(e["members_with_header"]))
    return out


def placeholders() -> tuple[str, ...]:
    from valkyrie_ir.knowledge import dated
    return tuple(e["value"] for e in dated.m365("placeholders").entries)


# ----- one record -------------------------------------------------------------------------------------------------

@dataclass
class Derived:
    columns: dict
    states: dict
    observations: list = field(default_factory=list)
    entries_not_read: int = 0
    header_members: int = 0           # values holding a member that only the Prefer header returns
    keys_not_in_schema: tuple = ()
    home_tenant: str | None = None
    resource_tenant: str | None = None


def _get(obj, path: str):
    cur = obj
    for key in path.split("."):
        if cur is None:
            return None
        if not isinstance(cur, dict) or key not in cur:
            return fields.MISSING
        cur = cur[key]
    return cur


def _text(v):
    if v is fields.MISSING or v is None:
        return None
    return v if isinstance(v, str) else canonical_json(v)


def parse_time(raw) -> dict | None:
    """The time columns of a createdDateTime or activityDateTime value, or None when it does not parse."""
    if not isinstance(raw, str):
        return None
    m = _TIME.fullmatch(raw)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    frac, off = m.group(7), m.group(8)
    try:
        t = datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None
    if frac:
        t += timedelta(microseconds=int((frac[1:] + "000000")[:6]))
    if off and off != "Z":
        sign = 1 if off[0] == "+" else -1
        t -= sign * timedelta(hours=int(off[1:3]), minutes=int(off[4:6]))
    basis = timemodel.ts_basis(offset_in_value=bool(off), utc_by_column=False, tz_assumed=False,
                               format_stated=False, utc_by_schema=True)
    precision = "s" if not frac else "ms" if len(frac) == 4 else "subsecond"
    return {"ts_raw": raw, "ts_utc": t, "ts_precision": precision, "ts_assumed_tz": timemodel.ts_assumed_tz(basis),
            "ts_role": TS_ROLE, "ts_basis": basis}


def parse_ip(raw):
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return None
    from valkyrie_ir import ipclass
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return None
    return ipclass.canonical(raw)


def _states(rec: dict, shape: Shape, prefer: str, out: Derived) -> dict:
    schema = KEYS[(shape.resource, shape.version)]
    enums = evolvable(shape.version, shape.resource)
    ph = placeholders()
    states = {}
    for f in shape.fmap.fields:
        top = f.source.split(".")[0]
        v = _get(rec, f.source)
        in_schema = top in schema
        if f.source in enums and in_schema and v is not fields.MISSING:
            members, need_header = enums[f.source]
            parts = v.split(",") if isinstance(v, str) else []
            if prefer == "yes":
                states[f.name] = fields.classify(v, source="json", placeholders=SENTINELS + ph)
            elif any(p.strip() in need_header for p in parts):
                out.header_members += 1
                states[f.name] = fields.classify(v, source="json")
            else:
                states[f.name] = fields.classify(v, source="json", enum_mask=True)
            continue
        if f.source in ENUM_PROPERTIES[(shape.resource, shape.version)]:
            states[f.name] = fields.classify(v, source="json", in_schema=in_schema, placeholders=SENTINELS + ph)
            continue
        states[f.name] = fields.classify(v, source="json", in_schema=in_schema)
    return states


def derive(rec, shape: Shape, rid: str, prefer: str = "unknown", synthetic: bool = False) -> Derived:
    """The stored columns, field states and identity observations of one record of ``shape``. A record that is not
    a JSON object is not a record (the caller rejects it)."""
    if not isinstance(rec, dict):
        raise TypeError("a record is a JSON object")
    if prefer not in PREFER:
        raise ValueError(f"prefer {prefer!r} is not one of {PREFER}")
    cols = {c: None for c in DERIVED[shape.table]}
    out = Derived(cols, {})
    out.states = _states(rec, shape, prefer, out)
    schema = KEYS[(shape.resource, shape.version)]
    out.keys_not_in_schema = tuple(sorted(k for k in rec if not k.startswith("@") and k not in schema))
    tfield = "created_date_time" if shape.table == "m365_signin" else "activity_date_time"
    tsrc = shape.fmap.field(tfield).source
    ts = parse_time(rec.get(tsrc))
    if ts is not None:
        cols.update(ts)
    else:
        cols["ts_raw"] = _text(rec.get(tsrc))
        cols["ts_role"] = TS_ROLE
        if out.states[tfield] == "populated":
            out.states[tfield] = "unparseable"
    if shape.table == "m365_signin":
        _signin(rec, shape, cols, out, rid, synthetic)
    else:
        _audit(rec, cols, out, rid, synthetic)
    return out


def _signin(rec, shape, cols, out, rid, synthetic) -> None:
    g = rec.get
    cols["signin_id"] = _text(g("id"))
    cols["correlation_id"] = _text(g("correlationId"))
    types = g("signInEventTypes")
    kind = "not_established"
    if shape.version == "beta" and isinstance(types, list) and len(types) == 1 and types[0] in KINDS:
        kind = KINDS[types[0]]
    cols["signin_kind"] = kind
    cols["user_object_id"] = _text(g("userId"))
    cols["upn_raw"] = _text(g("userPrincipalName"))
    cols["user_display_name"] = _text(g("userDisplayName"))
    cols["app_id"] = _text(g("appId"))
    cols["resource_id"] = _text(g("resourceId"))
    cols["ip_raw"] = _text(g("ipAddress"))
    cols["ip"] = parse_ip(g("ipAddress"))
    if cols["ip_raw"] and cols["ip"] is None and out.states["ip_address"] == "populated":
        out.states["ip_address"] = "unparseable"
    code = _get(rec, "status.errorCode")
    # a whole number that fits the BIGINT column; any other value is unparseable
    cols["status_code"] = (code if isinstance(code, int) and not isinstance(code, bool) and -2 ** 63 <= code < 2 ** 63
                           else None)
    if code not in (fields.MISSING, None) and cols["status_code"] is None \
            and out.states["status_error_code"] == "populated":
        out.states["status_error_code"] = "unparseable"
    cols["ca_status"] = _text(g("conditionalAccessStatus"))
    ii = g("isInteractive")
    cols["is_interactive"] = ("true" if ii else "false") if isinstance(ii, bool) else None
    cols["session_id"] = _text(g("sessionId"))
    cols["unique_token_id"] = _text(g("uniqueTokenIdentifier"))
    cols["incoming_token_type"] = _text(g("incomingTokenType"))
    cols["authentication_protocol"] = _text(g("authenticationProtocol"))
    dev = _get(rec, "deviceDetail.deviceId")
    cols["device_id"] = dev if isinstance(dev, str) and dev else None
    cols["user_agent"] = _text(g("userAgent"))
    for key, col, attr in (("homeTenantId", "home_tenant_id", "home_tenant"),
                           ("resourceTenantId", "resource_tenant_id", "resource_tenant")):
        v = g(key)
        cols[col] = _text(v)
        if isinstance(v, str) and v.strip():
            if GUID.fullmatch(v.strip()):
                setattr(out, attr, v.strip().lower())
            elif out.states.get(col) == "populated":   # not a tenant ID: kept as written, never listed as one
                out.states[col] = "unparseable"
    O = identity.Observation
    st = out.states

    def add(fname, key_type, value, role, subject):
        if st.get(fname) == "populated" and isinstance(value, str) and value.strip():
            out.observations.append(O("m365_signin", rid, fname, key_type, value, role, subject, synthetic).check())
    add("user_id", "object_id", g("userId"), "actor", "user")
    add("user_principal_name", "upn", g("userPrincipalName"), "actor", "user")
    add("user_display_name", "display_name", g("userDisplayName"), "actor", "user")
    add("app_id", "app_id", g("appId"), "client_app", "client_app")
    add("resource_id", "app_id", g("resourceId"), "resource", "resource")


def _audit(rec, cols, out, rid, synthetic) -> None:
    g = rec.get
    cols["audit_id"] = _text(g("id"))
    cols["category"] = _text(g("category"))
    cols["activity"] = _text(g("activityDisplayName"))
    cols["operation_type"] = _text(g("operationType"))
    cols["result"] = _text(g("result"))
    cols["result_reason"] = _text(g("resultReason"))
    cols["logged_by_service"] = _text(g("loggedByService"))
    cols["correlation_id"] = _text(g("correlationId"))
    ib, tr = g("initiatedBy"), g("targetResources")
    cols["initiated_by"] = canonical_json(ib) if ib is not None and "initiatedBy" in rec else None
    cols["target_resources"] = canonical_json(tr) if tr is not None and "targetResources" in rec else None
    cols["user_agent"] = _text(g("userAgent"))
    O = identity.Observation
    st = out.states

    def add(fname, key_type, role, subject):
        value = _get(rec, AUDIT_MAP.field(fname).source)
        if st.get(fname) == "populated" and isinstance(value, str) and value.strip():
            out.observations.append(O("m365_dir_audit", rid, fname, key_type, value, role, subject,
                                      synthetic).check())
    add("initiator_user_id", "object_id", "actor", "initiator_user")
    add("initiator_upn", "upn", "actor", "initiator_user")
    add("initiator_display_name", "display_name", "actor", "initiator_user")
    add("initiator_app_id", "app_id", "actor", "initiator_app")
    add("initiator_sp_id", "sp_object_id", "actor", "initiator_app")
    add("initiator_app_name", "display_name", "actor", "initiator_app")
    if isinstance(tr, list):
        spec = AUDIT_MAP.field("target_resources")
        entries = fields.list_entries(spec, tr, id_key="id", type_key="type")
        for e in entries:
            t = e.get("type_raw")
            if not isinstance(t, str):
                e["type_raw"] = None
        obs, skipped = identity.from_list_entries("m365_dir_audit", rid, entries, TARGET_TYPES, synthetic)
        out.observations.extend(obs)
        out.entries_not_read += len(skipped)
        for i, t in enumerate(tr):
            if isinstance(t, dict) and t.get("type") == "User" and isinstance(t.get("userPrincipalName"), str) \
                    and t["userPrincipalName"].strip():
                out.observations.append(O("m365_dir_audit", rid, "target_resources", "upn", t["userPrincipalName"],
                                          "target", f"target_resources[{i}]", synthetic).check())
