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

A file named like Hawk or DFIR-O365RC output that is not (an analyst's own export named ``MailItemsAccessed.csv``,
for example) is recognized all the same; the reason says to intake a renamed copy. A file name is compared without
regard to letter case (both tools run on Windows, whose file names are not case
sensitive). Pure Python: the path is read, the file is not.
"""

import re
from pathlib import PurePosixPath

HAWK = "hawk"
DFIR = "dfir-o365rc"
HAWK_SOURCE = "https://github.com/T0pCyber/hawk (commit a44536f)"
DFIR_SOURCE = "https://github.com/ANSSI-FR/DFIR-O365RC (commit 36eb281, README.md, Files generated)"
LICENSES = {HAWK: "MIT", DFIR: "GPL-3.0"}

_HAWK_FOLDER = re.compile(r"^Hawk_.+_[0-9]{8}_[0-9]{6}$")
_HAWK_FILES = ("hawk.log", "_investigate.txt")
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


def _hawk_name(name: str) -> str | None:
    low = name.lower()
    if low in _HAWK_FILES:
        return "the file name Hawk gives its log or its findings file"
    stem, dot, ext = low.rpartition(".")
    if not dot or "." + ext not in _HAWK_EXT:
        return None
    for p in HAWK_PREFIXES:
        q = p.lower()
        if q.endswith("_"):
            if stem.startswith(q) and len(stem) > len(q):
                return f"a Hawk output file name ({p}...)"
        elif stem == q or (stem.startswith(q + "_") and len(stem) > len(q) + 1):
            return f"a Hawk output file name ({p})"
    return None


def recognize(path: str) -> tuple[str, str] | None:
    """(collector, reason) when the evidence path names Hawk or DFIR-O365RC output (module docstring), else None.
    The reason names the rule, never the path's text."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return None
    name, folders = parts[-1], parts[:-1]
    if any(_HAWK_FOLDER.fullmatch(f) for f in folders):
        return HAWK, (f"the file is in a Hawk output folder (Hawk_TENANT_yyyyMMdd_HHmmss; {HAWK_SOURCE}); Hawk "
                      f"output is recognized only, never parsed")
    why = _hawk_name(name)
    if why is not None:
        return HAWK, (f"{why}, {HAWK_SOURCE}; Hawk output is recognized only, never parsed. If the file is not "
                      f"Hawk output, intake a copy under another name and record the original name with --note")
    low = name.lower()
    if any(r.fullmatch(low) for r in _DFIR_FILES):
        return DFIR, (f"a DFIR-O365RC output file name ({DFIR_SOURCE}); DFIR-O365RC output is recognized only, "
                      f"never parsed. If the file is not DFIR-O365RC output, intake a copy under another name and "
                      f"record the original name with --note")
    return None
