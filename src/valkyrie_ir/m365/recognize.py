"""Recognition of Hawk and DFIR-O365RC output (design sections 4.2, 5.1 and Q11): such a file is hashed and recorded
with role ``recognized``, its collector and the reason, and is never parsed, so that no parser reads it under the
assumptions of another collector's shape. Intake asks this module before any Microsoft 365 parser reads a file.

**What is recognized** is the evidence path as the case records it (folder and file names): the output names each
tool's public repository gives, read as facts on GitHub, never from captured runs (none is in the project yet), so
they are written here with the file and commit they come from. No code, template or text of either repository is
copied: the names below are the file and folder names the tools write, written here by the project.

- **Hawk** (https://github.com/T0pCyber/hawk, MIT license, commit a44536f, 2025-02-23, the head of the default branch
  on 2026-11-12). Hawk writes its output under a folder named ``Hawk_`` + tenant name + ``_`` + the UTC time as
  ``yyyyMMdd_HHmmss`` (``Hawk/internal/functions/Initialize-HawkGlobalObject.ps1``, line 134), its log as
  ``Hawk.log`` and its findings as ``_Investigate.txt`` (``Hawk/internal/functions/Out-LogFile.ps1``, lines 135 and
  156), and its data files as the file prefix of each collection function, optionally followed by ``_`` and a user
  name, with ``.csv``, ``.json``, ``.txt`` or ``.xml`` (``Hawk/internal/functions/Out-MultipleFileType.ps1``, lines
  111 to 187; HAWK_PREFIXES are the ``-FilePrefix`` values of its callers under ``Hawk/functions`` and
  ``Hawk/internal`` at that commit).
- **DFIR-O365RC** (https://github.com/ANSSI-FR/DFIR-O365RC, GPL-3.0 license (its LICENSE file), commit 36eb281,
  2025-09-22, the head of the default branch on 2026-11-12). Its README, section "Files generated" (lines 405 to
  464 at that commit), names its output files, all in JSON: ``UnifiedAuditLog_TENANT_YYYY-MM-DD_HH-00-00[...].json``
  (``UnifiedAuditLogPurview_`` when Purview is used), ``AADSigninLog_TENANT_YYYY-MM-DD_HH-00-00.json``,
  ``AADAuditLog_TENANT_YYYY-MM-DD.json``, ``MailboxAuditLog_TENANT_...json``, and the ``AADApps_``, ``AADDevices_``,
  ``AADUsers_``, ``AADTenant_``, ``AzRM_``, ``AzRMsubscriptions_``, ``AzDevOps_`` and ``AzdevopsOrgs_`` files, in the
  folders DFIR_FOLDERS lists (kept for reference: a folder name alone recognizes nothing, since an analyst may name
  a folder of Graph lists the same way). The README also warns that several cmdlets writing one output file can leave invalid
  JSON ("naive" concatenation).

**Names that recognize alone, and names that need Hawk's context.** Some Hawk names are Hawk's own: its log
``Hawk.log``, its findings file ``_Investigate.txt``, the ``_Investigate_`` file prefixes and ``Hawk_Help``
(HAWK_DISTINCTIVE_FILES, HAWK_DISTINCTIVE_PREFIXES). A file so named is recognized wherever it is. Every other Hawk
prefix is generic (``MailItemsAccessed``, ``Message_Trace``, ``TransportRules`` and the like name what an analyst's
own export may be named too), so a file named with one is recognized only when it sits in a Hawk output folder or
next to a file named ``Hawk.log`` (the names of the file's folder, ``siblings``); alone, it is not recognized and is
read by the parsers (or refused with their reason), and ``generic_hawk_name`` gives the note intake records. A file
named like DFIR-O365RC output is recognized wherever it is, and the reason says to intake a renamed copy if it is
not. A file name is compared without regard to letter case (both tools run on Windows, whose file names are not case
sensitive), and without one trailing ``.gz`` (intake reads a gzip file as the file it holds, so
``UnifiedAuditLog_..._.json.gz`` and ``Hawk.log.gz`` are recognized as the names they hold). Pure Python: the path and
the names of its folder are read, the file is not.
"""

import os
import re
from pathlib import PurePosixPath

HAWK = "hawk"
DFIR = "dfir-o365rc"
HAWK_SOURCE = "https://github.com/T0pCyber/hawk (commit a44536f)"
DFIR_SOURCE = "https://github.com/ANSSI-FR/DFIR-O365RC (commit 36eb281, README.md, Files generated)"
LICENSES = {HAWK: "MIT", DFIR: "GPL-3.0"}

_HAWK_FOLDER = re.compile(r"^Hawk_.+_[0-9]{8}_[0-9]{6}$")
HAWK_LOG = "hawk.log"
# The names that are Hawk's own and recognize a file wherever it is (module docstring); every other prefix of
# HAWK_PREFIXES recognizes a file only in a Hawk output folder or next to Hawk.log.
HAWK_DISTINCTIVE_FILES = (HAWK_LOG, "_investigate.txt")
HAWK_DISTINCTIVE_PREFIXES = ("_Investigate_", "Hawk_Help")
_HAWK_EXT = (".csv", ".json", ".txt", ".xml")
# The -FilePrefix values of Out-MultipleFileType's callers (module docstring). A trailing "_" marks a prefix that the
# caller completes with a user name.
HAWK_PREFIXES = (
    "AdminAuditLogConfig", "Admin_Inbox_Rules_Creation", "Admin_Inbox_Rules_Modification", "Admin_Inbox_Rules_Removal",
    "All_Events", "All_InboxRules", "All_Mailboxes", "All_SweepRules", "ApplicationCertsAndSecrets",
    "Audit_Log_Full_", "AutoReply", "CAS_Mailbox_Info", "Consent_Grants", "Converted_Authentication_Logs",
    "Domain_Changes_Audit", "EWS_Inbox_rule", "EntraIDAdministrators", "EntraIDAuditLogs", "EntraIDUsers",
    "Entra_ID_Application_Audit", "Entra_Sign_In_Log_", "ExchangeItemGroup_Logs", "ExchangeItemGroup_Simple",
    "ExchangeItem_Logs", "ExchangeItem_Simple", "ExchangeOnlineAdministrators", "ExchangeSearchQueries_",
    "Failed_Conversion_Authentication_Logs", "ForwardingReport", "Forwarding_Changes", "Forwarding_Recipients",
    "Have_I_Been_Pwned", "Hawk_Help", "InboxRules", "MailItemsAccessed", "MailItemsAccessed_",
    "Mailbox_Archive_Statistics", "Mailbox_Folder_Statistics", "Mailbox_Info", "Mailbox_Permission_Change",
    "Mailbox_Statistics", "Message_Header", "Message_Header_Findings", "Message_Header_RAW", "Message_Trace",
    "MobileDevices", "OrgConfig", "RBAC_Changes", "Raw_Authentication_Logs", "RemoteDomain", "Risk_Detections",
    "RiskyUsers", "SPNCertsAndSecrets", "SendActivity_", "SharePointSearches_", "Simple_Admin_Inbox_Rules_Creation",
    "Simple_Admin_Inbox_Rules_Modification", "Simple_Admin_Inbox_Rules_Removal", "Simple_ExchangeSearchQueries_",
    "Simple_Forwarding_Changes", "Simple_MailItemsAccessed_", "Simple_Mailbox_Permission_Change",
    "Simple_RBAC_Changes", "Simple_SendActivity_", "Simple_SharePointSearches_", "Simple_User_Changes",
    "Simple_eDiscoveryLogs", "Success_Events", "SweepRules", "TransportConfig", "TransportRules",
    "Unique_Users_Attempted", "Unique_Users_Success", "User_Changes", "User_ForwardingReport",
    "_Investigate_Admin_Inbox_Rules_Creation", "_Investigate_Admin_Inbox_Rules_Modification",
    "_Investigate_Admin_Inbox_Rules_Removal", "_Investigate_Compromised_Users",
    "_Investigate_Confirmed_Compromised_Risk_Detection", "_Investigate_Consent_Grants",
    "_Investigate_Entra_Sign_In_Log_", "_Investigate_InboxRules", "_Investigate_Mailbox_Permission_Change",
    "_Investigate_MobileDevice", "_Investigate_Risk_Detection", "_Investigate_Risky_Users",
    "_Investigate_Users_WithForwarding", "eDiscoveryLogs",
)
_DFIR_FILES = (
    re.compile(r"^unifiedauditlog(purview)?_.+_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-00-00(_.+)?\.json$"),
    re.compile(r"^aadsigninlog_.+_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-00-00\.json$"),
    re.compile(r"^aadauditlog_.+_[0-9]{4}-[0-9]{2}-[0-9]{2}\.json$"),
    re.compile(r"^mailboxauditlog_.+_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-00-00_userids_.+\.json$"),
    re.compile(r"^(aadapps|aaddevices|aadusers|aadtenant|azrm|azrmsubscriptions|azdevops|azdevopsorgs)_.+\.json$"),
)
DFIR_FOLDERS = ("O365_unified_audit_logs", "O365_unified_audit_logs_purview", "Exchange_mailbox_audit_logs",
                "azure_ad_apps", "azure_ad_audit", "azure_ad_devices", "azure_ad_signin", "azure_ad_tenant",
                "azure_ad_users", "azure_rm_activity", "azure_rm_subscriptions", "azure_DevOps_activity",
                "azure_DevOps_orgs")


def _hawk_name(name: str) -> tuple[str, bool] | None:
    """(reason, distinctive) when the file name is a Hawk output name, else None."""
    low = name.lower()
    if low in HAWK_DISTINCTIVE_FILES:
        return "the file name Hawk gives its log or its findings file", True
    stem, dot, ext = low.rpartition(".")
    if not dot or "." + ext not in _HAWK_EXT:
        return None
    for p in HAWK_PREFIXES:
        q = p.lower()
        if q.endswith("_"):
            hit = stem.startswith(q) and len(stem) > len(q)
        else:
            hit = stem == q or (stem.startswith(q + "_") and len(stem) > len(q) + 1)
        if hit:
            distinctive = any(p.startswith(d) for d in HAWK_DISTINCTIVE_PREFIXES)
            return f"a Hawk output file name ({p}{'...' if q.endswith('_') else ''})", distinctive
    return None


def _plain(name: str) -> str:
    """A file name without one trailing ``.gz``: intake reads a gzip file as the file it holds, so its name is compared
    as that file's name."""
    return name[:-3] if name.lower().endswith(".gz") and len(name) > 3 else name


def siblings_of(path) -> frozenset:
    """The names, in lower case, of the files in the folder of ``path`` on disk (empty when it cannot be listed)."""
    try:
        return frozenset(_plain(n).lower() for n in os.listdir(os.path.dirname(os.path.abspath(path))))
    except OSError:
        return frozenset()


def generic_hawk_name(path: str) -> str | None:
    """The note for a file named with a generic Hawk prefix that is not recognized (module docstring), else None."""
    name = _plain(PurePosixPath(str(path).replace("\\", "/")).name)
    found = _hawk_name(name)
    if found is None or found[1]:
        return None
    return (f"{found[0]} that is also a generic name; the file is not in a Hawk output folder and no Hawk.log is "
            f"next to it, so it is not recognized as Hawk output and is read by the parser of its shape")


def recognize(path: str, siblings=frozenset()) -> tuple[str, str] | None:
    """(collector, reason) when the evidence path names Hawk or DFIR-O365RC output (module docstring), else None.
    ``siblings`` holds the names of the files in the file's folder (siblings_of), read for a Hawk.log beside a file
    with a generic Hawk name. The reason names the rule, never the path's text."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return None
    name, folders = _plain(parts[-1]), parts[:-1]
    if any(_HAWK_FOLDER.fullmatch(f) for f in folders):
        return HAWK, (f"the file is in a Hawk output folder (Hawk_TENANT_yyyyMMdd_HHmmss; {HAWK_SOURCE}); Hawk "
                      f"output is recognized only, never parsed")
    found = _hawk_name(name)
    if found is not None:
        why, distinctive = found
        if distinctive:
            return HAWK, (f"{why}, {HAWK_SOURCE}; Hawk output is recognized only, never parsed. If the file is not "
                          f"Hawk output, intake a copy under another name and record the original name with --note")
        if HAWK_LOG in {_plain(s).lower() for s in siblings} and name.lower() != HAWK_LOG:
            return HAWK, (f"{why}, next to Hawk.log, {HAWK_SOURCE}; Hawk output is recognized only, never parsed. "
                          f"If the file is not Hawk output, intake a copy in another folder and record the original "
                          f"name with --note")
    low = name.lower()
    if any(r.fullmatch(low) for r in _DFIR_FILES):
        return DFIR, (f"a DFIR-O365RC output file name ({DFIR_SOURCE}); DFIR-O365RC output is recognized only, "
                      f"never parsed. If the file is not DFIR-O365RC output, intake a copy under another name and "
                      f"record the original name with --note")
    return None
