"""One tenant per case (design section 6.13, Q12): the case's tenant, and the check intake runs on every Microsoft
365 file before its rows are stored.

**The case's tenant** (case_tenant) is the tenant ID the analyst declared (``m365 declare --tenant-id``, the
statement in force), else the ``tenant_id`` of the earliest Microsoft 365 entry that recorded one, else the only
tenant ID of the earliest entry whose ``tenant_ids`` hold exactly one (an entry written before entries recorded
``tenant_id``). A case with none of these has no tenant yet.

**The check** (decide) reads the organization tenant IDs a file's records name (``tenant_counts``: tenant ID, lower
case, to the number of records that name it; for the UAL, ``OrganizationId``). Records that name none are not
counted:

- with a case tenant, every record that names another tenant is refused (IntakeError: the file is not stored),
  unless ``--allow-other-tenant REASON`` is given; then the records are kept, and the entry records them as
  cross-tenant (``cross_tenant``: the reason, the other tenant IDs and the number of records), each such record
  being one whose organization tenant ID is among those IDs;
- without a case tenant, a file whose records name one tenant sets the case's tenant (the entry's ``tenant_id``,
  ``tenant_basis`` ``this_entry``); a file whose records name several is refused, with or without
  ``--allow-other-tenant``, because nothing says which of them is the case's: the analyst declares it first.

The Entra ID records name no organization tenant (valkyrie_ir.m365.entra), so the check does not refuse them; the
entry records the case's tenant it was read against, and the home and resource tenant IDs of beta sign-ins are kept
apart from it.
"""

from valkyrie_ir import declarations, registry

MAX_REASON = 500


class TenantRefused(ValueError):
    """A file whose records name a tenant the case does not hold; the message says why and what to do."""


def check_reason(reason) -> str | None:
    if reason is None:
        return None
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON \
            or any(not c.isprintable() for c in reason):
        raise ValueError(f"--allow-other-tenant: a reason of 1 to {MAX_REASON} printable characters")
    return reason


def case_tenant(data: dict) -> tuple[str | None, str | None]:
    """(tenant ID, basis) of the case (module docstring), or (None, None)."""
    cur = declarations.current(data).get("tenant_id")
    if cur is not None:
        return cur["value"].lower(), f"declared with m365 declare (declaration {cur['declaration']})"
    names = set(registry.M365_SOURCE_TYPE_NAMES)
    fallback = None
    for e in data.get("evidence") or []:
        if not isinstance(e, dict) or e.get("source_type") not in names or e.get("role") != "parsed":
            continue
        t = e.get("tenant_id")
        if isinstance(t, str) and t:
            return t.lower(), f"evidence {e.get('evidence_id')}"
        ids = e.get("tenant_ids")
        if fallback is None and isinstance(ids, list) and len(ids) == 1 and isinstance(ids[0], str):
            fallback = (ids[0].lower(), f"evidence {e.get('evidence_id')}")
    return fallback if fallback is not None else (None, None)


def decide(data: dict, tenant_counts: dict, allow_reason: str | None, redact=lambda s: s) -> dict:
    """The tenant keys of a new entry (module docstring); raises TenantRefused."""
    counts: dict[str, int] = {}
    for t, n in tenant_counts.items():
        counts[t.lower()] = counts.get(t.lower(), 0) + n
    ct, basis = case_tenant(data)
    if ct is None:
        if len(counts) > 1:
            raise TenantRefused(f"the records name {len(counts):,} tenant IDs and the case has no tenant yet, so "
                                f"which of them is the case's cannot be told; state it with 'valkyrie-ir m365 declare "
                                f"CASE --tenant-id ID' and intake the file again (with --allow-other-tenant REASON "
                                f"to keep the records of the other tenants, labeled cross-tenant)")
        if counts:
            return {"tenant_id": next(iter(counts)), "tenant_basis": "this_entry"}
        return {"tenant_id": None, "tenant_basis": "none: no tenant declared, and no record names one"}
    keys = {"tenant_id": ct, "tenant_basis": basis}
    from valkyrie_ir.intake import shown_name
    ct_shown = shown_name(ct)   # an earlier entry's tenant ID, from the evidence: escaped where it is printed
    other = {t: n for t, n in counts.items() if t != ct}
    if not other:
        return keys
    n = sum(other.values())
    if allow_reason is None:
        raise TenantRefused(f"{n:,} record(s) name {len(other):,} tenant ID(s) other than the case's tenant "
                            f"({ct_shown}, {basis}); a case holds one tenant. If these records belong in this case (guest "
                            f"or cross-tenant activity, for example), intake the file again with "
                            f"--allow-other-tenant REASON: they are then kept and labeled cross-tenant")
    keys["cross_tenant"] = {"reason": redact(allow_reason), "tenant_ids": sorted(other), "records": n}
    return keys
