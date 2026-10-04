"""
VALKYRIE MCP Server — Registry Analysis Tools

Wraps RECmd (Eric Zimmerman) for registry key/value extraction.

Provides two functions:
- get_registry_key: Read a specific key and its values
- check_persistence: Scan known persistence locations

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import os
import re
from typing import Any

from parsers.common import (
    ToolExecutionError,
    build_tool_response,
    safe_subprocess,
)

# Known Windows persistence registry locations, organized by hive type.
# Used by check_persistence() to systematically scan for persistence mechanisms.
PERSISTENCE_KEYS: dict[str, list[dict[str, str]]] = {
    "ntuser": [
        {
            "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "description": "Programs that run at user logon",
            "mitre": "T1547.001",
        },
        {
            "key": "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "description": "Programs that run once at next user logon",
            "mitre": "T1547.001",
        },
        {
            "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
            "description": "User shell folder paths (startup folder hijacking)",
            "mitre": "T1547.001",
        },
        {
            "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
            "description": "User shell folder paths (startup folder hijacking)",
            "mitre": "T1547.001",
        },
        {
            "key": "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "description": "Winlogon helper DLLs and scripts",
            "mitre": "T1547.004",
        },
        {
            "key": "Environment",
            "description": "User environment variables (PATH hijacking)",
            "mitre": "T1574.007",
        },
    ],
    "software": [
        {
            "key": "Microsoft\\Windows\\CurrentVersion\\Run",
            "description": "System-wide programs that run at logon",
            "mitre": "T1547.001",
        },
        {
            "key": "Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "description": "System-wide programs that run once at next boot",
            "mitre": "T1547.001",
        },
        {
            "key": "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "description": "Policy-based run keys",
            "mitre": "T1547.001",
        },
        {
            "key": "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "description": "Winlogon Shell and Userinit values",
            "mitre": "T1547.004",
        },
        {
            "key": "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
            "description": "Image File Execution Options (debugger hijacking)",
            "mitre": "T1546.012",
        },
        {
            "key": "Classes\\*\\shellex\\ContextMenuHandlers",
            "description": "Shell extension context menu handlers",
            "mitre": "T1546",
        },
        {
            "key": "Microsoft\\Windows\\CurrentVersion\\App Paths",
            "description": "Application path overrides",
            "mitre": "T1574",
        },
    ],
    "system": [
        {
            "key": "ControlSet001\\Services",
            "description": "Windows services (service persistence)",
            "mitre": "T1543.003",
        },
        {
            "key": "ControlSet001\\Control\\Session Manager\\BootExecute",
            "description": "Boot execution programs",
            "mitre": "T1547.001",
        },
        {
            "key": "ControlSet001\\Control\\Session Manager\\KnownDLLs",
            "description": "Known DLLs list (DLL hijacking defense check)",
            "mitre": "T1574.001",
        },
        {
            "key": "ControlSet001\\Control\\SecurityProviders\\SecurityProviders",
            "description": "Security Support Providers (SSP persistence)",
            "mitre": "T1547.005",
        },
        {
            "key": "ControlSet001\\Control\\Lsa",
            "description": "LSA configuration (authentication package persistence)",
            "mitre": "T1547.002",
        },
        {
            "key": "ControlSet001\\Control\\Print\\Monitors",
            "description": "Print monitors (port monitor persistence)",
            "mitre": "T1547.010",
        },
        {
            "key": "ControlSet001\\Control\\TimeZoneInformation",
            "description": "System timezone (for timestamp analysis)",
            "mitre": "",
        },
    ],
    "sam": [
        {
            "key": "SAM\\Domains\\Account\\Users",
            "description": "Local user accounts",
            "mitre": "T1136.001",
        },
    ],
}


def get_registry_key(
    hive_path: str,
    key_path: str,
    recursive: bool = False,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Read a specific registry key and its values with RECmd.

    RegRipper is plugin-based (``rip.pl -p <plugin>`` / ``-a``) and cannot read
    an arbitrary key, so it is not used here. Errors are returned as errors:
    a missing parser must never look like an empty key.
    """
    if not os.path.isfile(hive_path):
        return build_tool_response(
            tool_name="get_registry_key",
            data=None,
            evidence_file=hive_path,
            error=f"Hive file not found: {hive_path}",
        )

    args = ["-f", hive_path, "--kn", key_path]
    if recursive:
        args.append("--recursive")

    result = safe_subprocess(
        "RECmd",
        args,
        timeout=300,
        tool_name="get_registry_key:recmd",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="get_registry_key",
            data=None,
            evidence_file=hive_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"RECmd failed (exit {result['exit_code']}): {result['stderr'][:1000] or result['stdout'][:1000]}",
        )

    entries = _parse_recmd_output(result["stdout"])

    return build_tool_response(
        tool_name="get_registry_key",
        data={
            "hive_path": hive_path,
            "key_path": key_path,
            "entries": entries,
            "entry_count": len(entries),
            "parser": "recmd",
            "raw_output_excerpt": result["stdout"][:2000] if not entries else "",
        },
        evidence_file=hive_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def _parse_recmd_output(raw: str) -> list[dict[str, Any]]:
    """Parse RECmd output into structured key/value records."""
    entries = []
    current_key = None

    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Key path lines
        if stripped.startswith("Key:") or stripped.startswith("Path:"):
            if current_key:
                entries.append(current_key)
            current_key = {
                "key": stripped.split(":", 1)[1].strip(),
                "values": [],
                "last_written": "",
            }
        elif current_key:
            if "Last Write" in stripped:
                time_match = re.search(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", stripped)
                if time_match:
                    current_key["last_written"] = time_match.group(1)
            elif stripped.startswith("Value:") or "REG_" in stripped:
                current_key["values"].append(stripped)

    if current_key:
        entries.append(current_key)

    return entries


def check_persistence(
    hive_path: str,
    hive_type: str,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Scan known persistence locations in a registry hive.

    Checks all known persistence keys for the specified hive type
    and returns entries found at each location.
    """
    if not os.path.isfile(hive_path):
        return build_tool_response(
            tool_name="check_persistence",
            data=None,
            evidence_file=hive_path,
            error=f"Hive file not found: {hive_path}",
        )

    hive_type = hive_type.lower()
    if hive_type not in PERSISTENCE_KEYS:
        return build_tool_response(
            tool_name="check_persistence",
            data=None,
            evidence_file=hive_path,
            error=f"Unknown hive type: '{hive_type}'. Valid types: {', '.join(PERSISTENCE_KEYS.keys())}",
        )

    keys_to_check = PERSISTENCE_KEYS[hive_type]
    results = []
    total_entries_found = 0
    errors = []
    execution_ids = []

    for key_info in keys_to_check:
        try:
            key_result = get_registry_key(
                hive_path=hive_path,
                key_path=key_info["key"],
                case_dir=case_dir,
            )
        except ToolExecutionError as e:
            key_result = {"status": "error", "error": str(e), "data": None}

        if key_result.get("execution_id"):
            execution_ids.append(key_result["execution_id"])
        if key_result.get("status") == "error":
            errors.append({"key_path": key_info["key"], "error": key_result.get("error")})
            results.append({
                "key_path": key_info["key"],
                "description": key_info["description"],
                "mitre_attack": key_info["mitre"],
                "found": None,  # unknown: the key could not be read
                "error": key_result.get("error"),
            })
            continue

        entries = (key_result.get("data") or {}).get("entries", [])
        results.append({
            "key_path": key_info["key"],
            "description": key_info["description"],
            "mitre_attack": key_info["mitre"],
            "found": len(entries) > 0,
            "entry_count": len(entries),
            "entries": entries,
            "execution_id": key_result.get("execution_id", ""),
        })
        total_entries_found += len(entries)

    if len(errors) == len(keys_to_check):
        return build_tool_response(
            tool_name="check_persistence",
            data={"errors": errors},
            evidence_file=hive_path,
            error=f"No persistence key could be read ({errors[0]['error']}); "
                  "absence of entries cannot be concluded.",
        )

    return build_tool_response(
        tool_name="check_persistence",
        data={
            "hive_path": hive_path,
            "hive_type": hive_type,
            "keys_checked": len(keys_to_check),
            "keys_failed": len(errors),
            "keys_with_entries": sum(1 for r in results if r["found"]),
            "total_entries_found": total_entries_found,
            "persistence_locations": results,
            "execution_ids": execution_ids,
            **({"note": "ControlSet001 is assumed; check SYSTEM\\Select\\Current in case the "
                        "system booted from a different control set."} if hive_type == "system" else {}),
        },
        evidence_file=hive_path,
        execution_id=execution_ids[0] if execution_ids else "",
    )
