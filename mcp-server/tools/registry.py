"""
VALKYRIE MCP Server — Registry Analysis Tools

Wraps RECmd (Eric Zimmerman) for registry key/value extraction from offline hives.

Provides two functions:
- get_registry_key: Read a specific key (its values and subkeys)
- check_persistence: Scan known persistence locations

How RECmd is driven. This was checked against the RECmd source
(EricZimmerman/RECmd@bcd0ac3: Program.cs, SimpleKey.cs) and the Registry library
(EricZimmerman/Registry@1b0b3c4), and against runs of RECmd 2026.5.0 built from
that source:

* ``RECmd -f <hive> --kn <key> --json <dir> --jsonf <name>`` writes the key to
  ``<dir>/<name>`` as JSON (``BuildJson``): ``KeyPath`` (which includes the
  hive's root key name), ``KeyName``, ``LastWriteTimestamp`` (UTC), ``SubKeys``
  (the complete subtree, recursively) and ``Values`` (``ValueName``,
  ``ValueType`` such as ``RegSz``, ``ValueData`` as text, ``DataRaw`` and
  ``Slack`` as base64).
* RECmd exits 0 in every case (unknown options, a missing key, a dirty hive, a
  file that is not a hive), so its exit code is never used. A key was read only
  if the JSON file exists and parses. The key is absent only if RECmd printed
  ``Key <key> not found``, and that absence is flagged as unreliable when RECmd
  also reported that it could not parse the whole hive. Anything else is an
  error. With a case directory, the JSON is kept as
  ``logs/raw/<execution_id>.recmd.json``.
* SIFT installs ``/usr/local/bin/RECmd`` as ``dotnet .../RECmd.dll ${*}``. The
  unquoted ``${*}`` splits every argument that contains a space (``Windows NT``,
  ``Image File Execution Options``, hive paths). To avoid it, RECmd.dll is run
  directly with ``dotnet``: from ``VALKYRIE_RECMD`` (a RECmd executable or
  RECmd.dll), or else from SIFT's install location.

RegRipper is not used: it runs plugins (``rip.pl -p <plugin>``) and cannot read
an arbitrary key.

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from parsers.common import (
    MAX_OUTPUT_ROWS,
    ToolExecutionError,
    build_tool_response,
    safe_subprocess,
)

logger = logging.getLogger("valkyrie.registry")

RECMD_TIMEOUT = int(os.environ.get("VALKYRIE_RECMD_TIMEOUT", "300"))

# Where SIFT's saltstack state (sift/scripts/zimmerman.sls) installs RECmd.
SIFT_RECMD_DLL = "/opt/zimmermantools/RECmd/RECmd.dll"

# Value data longer than this (in characters) is cut, and the cut is flagged.
MAX_VALUE_DATA_CHARS = 4096

_JSON_NAME = "key.json"

# Known Windows persistence registry locations, organized by hive type.
# Used by check_persistence() to systematically scan for persistence mechanisms.
# An entry with "value" names a single value of the key rather than the whole key.
# In the "system" table, ControlSet001 is replaced by the control set that
# Select\Current names.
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
            # BootExecute is a REG_MULTI_SZ value of Session Manager, not a key.
            "key": "ControlSet001\\Control\\Session Manager",
            "value": "BootExecute",
            "description": "Boot execution programs",
            "mitre": "T1547.001",
        },
        {
            "key": "ControlSet001\\Control\\Session Manager\\KnownDLLs",
            "description": "Known DLLs list (DLL hijacking defense check)",
            "mitre": "T1574.001",
        },
        {
            # SecurityProviders is a value of the SecurityProviders key.
            "key": "ControlSet001\\Control\\SecurityProviders",
            "value": "SecurityProviders",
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


# --- RECmd invocation --------------------------------------------------------

def _recmd_invocation() -> tuple[str, list[str]]:
    """Return ``(binary, leading_args)`` for running RECmd.

    Order: ``VALKYRIE_RECMD`` (a RECmd executable, or a RECmd.dll run with
    ``dotnet``), then SIFT's RECmd.dll, then ``RECmd`` on PATH.
    """
    override = os.environ.get("VALKYRIE_RECMD", "").strip()
    if override:
        if override.lower().endswith(".dll"):
            if not os.path.isfile(override):
                raise ToolExecutionError(
                    "RECmd", f"VALKYRIE_RECMD points to '{override}', which does not exist")
            return "dotnet", [override]
        return override, []
    if os.path.isfile(SIFT_RECMD_DLL):
        return "dotnet", [SIFT_RECMD_DLL]
    return "RECmd", []


_HIVE_ROOT_PREFIX = re.compile(r"^(HKLM|HKCU|HKU|HKCR|HKCC|HKEY_[A-Z_]+)(\\|/|$)", re.IGNORECASE)


def _key_path_problem(key_path: str) -> str | None:
    """Reject key paths that can never exist in an offline hive.

    Such a path would otherwise come back as "key not present", which reads as
    a confirmed absence.
    """
    path = key_path.strip()
    if not path:
        return "key_path is empty"
    if _HIVE_ROOT_PREFIX.match(path):
        return (f"key_path '{key_path}' starts with a live-registry root (HKLM, HKCU, ...). "
                "Give the path relative to the hive file's root, e.g. "
                "'Microsoft\\Windows\\CurrentVersion\\Run' in the SOFTWARE hive or "
                "'Software\\Microsoft\\Windows\\CurrentVersion\\Run' in NTUSER.DAT.")
    if path.strip("\\/").split("\\", 1)[0].lower() == "currentcontrolset":
        return (f"key_path '{key_path}' uses CurrentControlSet, which exists only on a running "
                "system. In an offline SYSTEM hive use ControlSet00N (Select\\Current names N).")
    return None


# --- RECmd output interpretation ---------------------------------------------

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Program.cs prints "\tKey path: {Path} (Deleted: {Del})" for a recovered key.
_DELETED_KEY_LINE = re.compile(r"^\s*Key path: .* \(Deleted: True\)\s*$", re.IGNORECASE)


# Messages from the Registry library (RegistryHive.ParseHive, HBinRecord, VkCellRecord)
# meaning part of the hive was not parsed. A key reported "not found" may then
# be in the unparsed part. "hbin header incorrect" ends parsing at that offset.
_INTEGRITY_MARKERS = (
    "hbin header incorrect",
    "Error processing hbin",
    "NK record at relative offset",
    "Hard error processing record",
    "Unable to find root key",
    "does not equal bytes read",
    "non-zero data found beyond hive length",
    "An expected value was not found",
    "Error getting data block",
    "Error getting ValueData",
)


def _integrity_warnings(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()
            if any(marker in line for marker in _INTEGRITY_MARKERS)][:20]


def _console_text(result: dict[str, Any]) -> str:
    return _ANSI_ESCAPE.sub("", f"{result.get('stdout', '')}\n{result.get('stderr', '')}")


def _reported_not_found(text: str, key_path: str) -> bool:
    """True if RECmd printed its "Key <kn> not found" warning for this key."""
    expected = f"Key {key_path} not found"
    return any(line.strip() == expected for line in text.splitlines())


def _failure_reason(text: str, args: list[str], exit_code: int, hive_path: str) -> str:
    """Explain why RECmd produced no JSON, from the messages Program.cs prints."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]

    def first_line_with(marker: str) -> str | None:
        return next((line for line in lines if marker in line), None)

    if first_line_with("Registry hive is dirty and no transaction logs were found"):
        base = os.path.basename(hive_path)
        reason = ("the hive is dirty (it has changes not yet written to the main file) and "
                  "no transaction logs were found next to it, so RECmd aborted. Copy the hive's "
                  f"transaction logs into the same directory as {base}.LOG1 / {base}.LOG2 (same "
                  "base name; on Linux the case must match) and retry. Reading a dirty hive "
                  "without its logs can miss the most recent changes")
    elif first_line_with("not a Registry hive"):
        reason = "the file is not a registry hive (bad 'regf' signature)"
    elif line := first_line_with("Unrecognized command or argument"):
        reason = f"RECmd rejected its command line ({line})"
        if any(" " in a for a in args):
            reason += (". An argument contains a space: if RECmd is SIFT's wrapper script "
                       "(dotnet RECmd.dll ${*}), it splits such arguments. Set VALKYRIE_RECMD "
                       "to the path of RECmd.dll")
    elif line := first_line_with("There was an error:"):
        reason = f"RECmd reported an error ({line})"
    elif line := first_line_with("Error saving key"):
        reason = f"RECmd could not write its JSON output ({line})"
    elif line := (first_line_with("does not exist") or first_line_with("Could not access")):
        reason = f"RECmd could not open the hive ({line})"
    else:
        tail = " | ".join(lines[-6:])[-800:]
        reason = ("RECmd wrote no JSON output and did not report the key as missing; it drops "
                  "some hive-loading errors without a message, e.g. unusable transaction logs "
                  f"(output tail: {tail or '<empty>'})")
    return f"{reason}. RECmd exit code {exit_code} (RECmd exits 0 even on failure, so it is not used)."


def _load_recmd_json(raw: bytes) -> dict[str, Any]:
    """Parse and schema-check RECmd's --kn JSON (SimpleKey / SimpleValue)."""
    doc = json.loads(raw.decode("utf-8-sig"))
    stack = [doc]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            raise ValueError("key node is not an object")
        if not isinstance(node.get("KeyPath"), str) or not isinstance(node.get("KeyName"), str):
            raise ValueError("key node lacks KeyPath/KeyName")
        if not isinstance(node.get("SubKeys"), list) or not isinstance(node.get("Values"), list):
            raise ValueError(f"key node {node['KeyPath']!r} lacks SubKeys/Values lists")
        for value in node["Values"]:
            if not isinstance(value, dict) or not isinstance(value.get("ValueName"), str) \
                    or not isinstance(value.get("ValueType"), str):
                raise ValueError(f"malformed value under {node['KeyPath']!r}")
        stack.extend(node["SubKeys"])
    return doc


_RECMD_TIMESTAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)$")
# RECmd releases before 2025 left DateTimeOffset to ServiceStack.Text's default
# WCF form "\/Date(<unix ms>[+-hhmm])\/".
_WCF_TIMESTAMP = re.compile(r"^/Date\((-?\d+)([+-]\d{4})?\)/$")


def _utc_timestamp(raw: Any) -> str | None:
    """Normalize RECmd's LastWriteTimestamp (UTC) to ISO 8601 with a Z suffix."""
    if not isinstance(raw, str):
        return None
    if m := _RECMD_TIMESTAMP.match(raw):
        return f"{m.group(1)}T{m.group(2)}Z"
    if m := _WCF_TIMESTAMP.match(raw):
        dt = datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return None


def _timestamp_fields(node: dict[str, Any]) -> dict[str, Any]:
    raw = node.get("LastWriteTimestamp")
    iso = _utc_timestamp(raw)
    if iso is None and raw is not None:
        return {"last_write_utc": None, "last_write_raw": raw}
    return {"last_write_utc": iso}


def _strip_root(key_path: str) -> str:
    """Drop the hive's root key name (e.g. CMI-CreateHive{...}) like RECmd's console does."""
    return key_path.split("\\", 1)[1] if "\\" in key_path else ""


def _decode_multi_sz(data_raw: Any) -> list[str] | None:
    """Split REG_MULTI_SZ data into its strings (RECmd's ValueData joins them with spaces)."""
    if not isinstance(data_raw, str):
        return None
    try:
        text = base64.b64decode(data_raw, validate=True).decode("utf-16-le", errors="replace")
    except (binascii.Error, ValueError):
        return None
    end = text.find("\x00\x00")
    if end != -1:
        text = text[:end]
    items = text.split("\x00")
    while items and items[-1] == "":
        items.pop()
    return items


def _value_record(value: dict[str, Any]) -> dict[str, Any]:
    data = value.get("ValueData")
    record: dict[str, Any] = {"name": value["ValueName"], "type": value["ValueType"], "data": data}
    if isinstance(data, str) and len(data) > MAX_VALUE_DATA_CHARS:
        record["data"] = data[:MAX_VALUE_DATA_CHARS]
        record["data_truncated"] = True
        record["data_length"] = len(data)
    if value["ValueType"] == "RegMultiSz":
        items = _decode_multi_sz(value.get("DataRaw"))
        if items is not None:
            record["data_list"] = items[:MAX_OUTPUT_ROWS]
            if len(items) > MAX_OUTPUT_ROWS:
                record["data_list_truncated"] = True
    return record


def _subkey_record(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": node["KeyName"],
        **_timestamp_fields(node),
        "value_count": len(node["Values"]),
        "subkey_count": len(node["SubKeys"]),
    }


def _capped(items: list[Any]) -> tuple[list[Any], bool]:
    return items[:MAX_OUTPUT_ROWS], len(items) > MAX_OUTPUT_ROWS


def _key_view(node: dict[str, Any], *, value_name: str | None, recursive: bool) -> dict[str, Any]:
    """Structured view of a RECmd key node. Filters are applied before capping."""
    values = node["Values"]
    if value_name is not None:
        values = [v for v in values if v["ValueName"].casefold() == value_name.casefold()]
    shown_values, values_truncated = _capped(values)
    shown_subkeys, subkeys_truncated = _capped(node["SubKeys"])
    view: dict[str, Any] = {
        "resolved_key_path": _strip_root(node["KeyPath"]),
        **_timestamp_fields(node),
        "value_count": len(values),
        "values": [_value_record(v) for v in shown_values],
        "values_truncated": values_truncated,
        "subkey_count": len(node["SubKeys"]),
        "subkeys": [_subkey_record(k) for k in shown_subkeys],
        "subkeys_truncated": subkeys_truncated,
    }
    if value_name is not None:
        view["value_name"] = value_name
        view["value_present"] = bool(values)
    if recursive:
        descendants: list[dict[str, Any]] = []
        total = 0
        stack = list(reversed(node["SubKeys"]))
        while stack:  # pre-order walk of the whole subtree
            key = stack.pop()
            total += 1
            if len(descendants) < MAX_OUTPUT_ROWS:
                key_values, key_values_truncated = _capped(key["Values"])
                descendants.append({
                    "path": _strip_root(key["KeyPath"]),
                    **_timestamp_fields(key),
                    "value_count": len(key["Values"]),
                    "values": [_value_record(v) for v in key_values],
                    "values_truncated": key_values_truncated,
                    "subkey_count": len(key["SubKeys"]),
                })
            stack.extend(reversed(key["SubKeys"]))
        view["descendant_key_count"] = total
        view["descendant_keys"] = descendants
        view["descendant_keys_truncated"] = total > len(descendants)
    return view


def _persist_json(case_dir: str | None, execution_id: str, raw: bytes) -> str | None:
    """Keep RECmd's JSON next to the raw stdout so the parsed result can be re-verified."""
    if not case_dir:
        return None
    from denylist import check_write_path
    target = Path(case_dir) / "logs" / "raw" / f"{execution_id}.recmd.json"
    block = check_write_path(str(target))
    if block:
        raise OSError(block)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    return str(target)


# --- Public tools --------------------------------------------------------------

def get_registry_key(
    hive_path: str,
    key_path: str,
    recursive: bool = False,
    *,
    value_name: str | None = None,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Read a registry key (its values and direct subkeys) from an offline hive with RECmd.

    Results:
    * key read: ``status: success``, ``data.key_present: true``, plus the values
      and direct subkeys. With ``recursive`` the whole subtree is listed under
      ``descendant_keys``, built from the SubKeys in RECmd's JSON.
    * key absent (RECmd parsed the hive and printed "Key ... not found"):
      ``status: success``, ``data.key_present: false``. If RECmd also reported
      that it could not parse the whole hive, ``absence_reliable`` is false and
      ``hive_integrity_warnings`` lists its messages.
    * anything else (no JSON output, invalid JSON, dirty hive without its
      transaction logs, not a hive, RECmd missing or rejecting its arguments):
      ``status: error``.

    ``value_name`` keeps only that value (case-insensitive) before truncation
    and sets ``data.value_present``.

    RECmd loads hives with deleted-key recovery on. The console marks a requested
    key that was recovered from unallocated space, which is reported as
    ``key_deleted``. The JSON does not mark recovered subkeys or values.
    """
    def error(message: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
        return build_tool_response(
            tool_name="get_registry_key",
            data=None,
            evidence_file=hive_path,
            output_sha256=(result or {}).get("sha256", ""),
            execution_id=(result or {}).get("execution_id", ""),
            duration_seconds=(result or {}).get("duration_seconds", 0.0),
            error=message,
        )

    if not os.path.isfile(hive_path):
        return error(f"Hive file not found: {hive_path}")
    problem = _key_path_problem(key_path)
    if problem:
        return error(problem)

    binary, leading_args = _recmd_invocation()

    from denylist import check_write_path
    out_dir = tempfile.mkdtemp(prefix="valkyrie-recmd-")
    try:
        block = check_write_path(out_dir)
        if block:
            return error(f"Refusing to write RECmd output to {out_dir}: {block}")
        args = leading_args + ["-f", hive_path, "--kn", key_path,
                               "--json", out_dir, "--jsonf", _JSON_NAME]
        result = safe_subprocess(
            binary,
            args,
            timeout=RECMD_TIMEOUT,
            tool_name="get_registry_key:recmd",
            case_dir=case_dir,
        )
        text = _console_text(result)
        integrity_warnings = _integrity_warnings(text)
        json_path = os.path.join(out_dir, _JSON_NAME)

        if not os.path.isfile(json_path):
            if _reported_not_found(text, key_path):
                absent: dict[str, Any] = {
                    "hive_path": hive_path,
                    "key_path": key_path,
                    "key_present": False,
                    "absence_reliable": not integrity_warnings,
                    "parser": "recmd",
                    "note": "RECmd parsed the hive and reported that this key does not exist.",
                }
                if integrity_warnings:
                    absent["hive_integrity_warnings"] = integrity_warnings
                    absent["note"] = ("RECmd reported that this key does not exist, but it could not "
                                      "parse all of the hive (see hive_integrity_warnings), so the "
                                      "key may be in the part it skipped.")
                return build_tool_response(
                    tool_name="get_registry_key",
                    data=absent,
                    evidence_file=hive_path,
                    output_sha256=result["sha256"],
                    execution_id=result["execution_id"],
                    duration_seconds=result["duration_seconds"],
                )
            return error(f"Could not read key '{key_path}': "
                         f"{_failure_reason(text, args, result['exit_code'], hive_path)}", result)

        with open(json_path, "rb") as f:
            raw_json = f.read()
        try:
            doc = _load_recmd_json(raw_json)
        except (ValueError, RecursionError) as e:  # JSONDecodeError/UnicodeDecodeError are ValueErrors
            return error(f"RECmd's JSON output for '{key_path}' is not valid: {e}", result)

        data: dict[str, Any] = {
            "hive_path": hive_path,
            "key_path": key_path,
            "key_present": True,
            "key_deleted": any(_DELETED_KEY_LINE.match(line) for line in text.splitlines()),
            **_key_view(doc, value_name=value_name, recursive=recursive),
            "recursive": recursive,
            "parser": "recmd",
            "recmd_json_sha256": hashlib.sha256(raw_json).hexdigest(),
        }
        if integrity_warnings:
            data["hive_integrity_warnings"] = integrity_warnings
        if result["exit_code"] != 0:
            data["warning"] = f"RECmd exited with code {result['exit_code']} after writing its JSON output."
        try:
            data["recmd_json_file"] = _persist_json(case_dir, result["execution_id"], raw_json)
        except OSError as e:
            logger.warning("Failed to keep RECmd JSON for %s: %s", result["execution_id"], e)
            data["recmd_json_file"] = None
            data["recmd_json_persist_error"] = str(e)

        return build_tool_response(
            tool_name="get_registry_key",
            data=data,
            evidence_file=hive_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
        )
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _resolve_control_set(hive_path: str, case_dir: str | None) -> tuple[str, str, str]:
    """Return ``(control_set, source, execution_id)`` from SYSTEM's Select\\Current."""
    try:
        res = get_registry_key(hive_path, "Select", value_name="Current", case_dir=case_dir)
    except ToolExecutionError as e:
        return "ControlSet001", f"assumed: Select\\Current could not be read ({e})", ""
    exec_id = res.get("execution_id", "")
    if res.get("status") != "success":
        return "ControlSet001", f"assumed: Select\\Current could not be read ({res.get('error')})", exec_id
    data = res["data"]
    if not data.get("key_present") or not data.get("value_present"):
        return "ControlSet001", "assumed: RECmd did not find Select\\Current", exec_id
    current = str(data["values"][0].get("data", ""))
    if not current.isdigit() or int(current) < 1:
        return "ControlSet001", f"assumed: Select\\Current has unexpected data {current!r}", exec_id
    return f"ControlSet{int(current):03d}", "Select\\Current", exec_id


def check_persistence(
    hive_path: str,
    hive_type: str,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Scan known persistence locations in a registry hive.

    Each location gets ``found``:
    * ``True``: the key exists and has values or subkeys (or, for a value
      location, the value exists);
    * ``False``: RECmd parsed the whole hive and the key (or value) is not
      there, which is a known absence;
    * ``None``: the key could not be read, or RECmd reported it missing from a
      hive it could not fully parse, so nothing is known.

    ``key_deleted: true`` means RECmd recovered the key from unallocated hive
    space: its entries were there once but are no longer live. For the SYSTEM
    hive, the control set is taken from Select\\Current.

    If no location could be read, the call fails rather than reporting
    "no persistence".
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

    control_set_info: dict[str, str] = {}
    if hive_type == "system":
        control_set, source, exec_id = _resolve_control_set(hive_path, case_dir)
        control_set_info = {"control_set": control_set, "control_set_source": source}
        if exec_id:
            execution_ids.append(exec_id)

    for key_info in keys_to_check:
        key_path = key_info["key"]
        if control_set_info and key_path.startswith("ControlSet001\\"):
            key_path = control_set_info["control_set"] + key_path[len("ControlSet001"):]
        value_name = key_info.get("value")
        location: dict[str, Any] = {
            "key_path": key_path,
            **({"value_name": value_name} if value_name else {}),
            "description": key_info["description"],
            "mitre_attack": key_info["mitre"],
        }
        try:
            key_result = get_registry_key(
                hive_path=hive_path,
                key_path=key_path,
                value_name=value_name,
                case_dir=case_dir,
            )
        except ToolExecutionError as e:
            key_result = {"status": "error", "error": str(e), "data": None}

        if key_result.get("execution_id"):
            execution_ids.append(key_result["execution_id"])
        location["execution_id"] = key_result.get("execution_id", "")

        if key_result.get("status") != "success":
            errors.append({"key_path": key_path, "error": key_result.get("error")})
            location.update(found=None, error=key_result.get("error"))  # unknown
            results.append(location)
            continue

        data = key_result.get("data") or {}
        if not data.get("key_present"):
            if data.get("absence_reliable") is False:
                message = ("RECmd reported the key as missing but could not parse the whole hive "
                           f"({'; '.join(data.get('hive_integrity_warnings', []))}), so absence "
                           "cannot be concluded")
                errors.append({"key_path": key_path, "error": message})
                location.update(found=None, key_present=False, error=message)  # unknown
            else:
                location.update(found=False, key_present=False, entry_count=0)
            results.append(location)
            continue

        if value_name:
            entry_count = data.get("value_count", 0)
            location.update(
                found=entry_count > 0,
                key_present=True,
                key_deleted=data.get("key_deleted", False),
                value_present=entry_count > 0,
                last_write_utc=data.get("last_write_utc"),
                values=data.get("values", []),
                entry_count=entry_count,
            )
        else:
            entry_count = data.get("value_count", 0) + data.get("subkey_count", 0)
            location.update(
                found=entry_count > 0,
                key_present=True,
                key_deleted=data.get("key_deleted", False),
                last_write_utc=data.get("last_write_utc"),
                value_count=data.get("value_count", 0),
                values=data.get("values", []),
                values_truncated=data.get("values_truncated", False),
                subkey_count=data.get("subkey_count", 0),
                subkeys=data.get("subkeys", []),
                subkeys_truncated=data.get("subkeys_truncated", False),
                entry_count=entry_count,
            )
        results.append(location)
        total_entries_found += entry_count

    if len(errors) == len(keys_to_check):
        return build_tool_response(
            tool_name="check_persistence",
            data={"errors": errors, **control_set_info},
            evidence_file=hive_path,
            error=f"No persistence key could be read ({errors[0]['error']}); "
                  "absence of entries cannot be concluded.",
        )

    return build_tool_response(
        tool_name="check_persistence",
        data={
            "hive_path": hive_path,
            "hive_type": hive_type,
            **control_set_info,
            "keys_checked": len(keys_to_check),
            "keys_failed": len(errors),
            "keys_absent": sum(1 for r in results if r["found"] is False and r.get("key_present") is False),
            "keys_with_entries": sum(1 for r in results if r["found"]),
            "total_entries_found": total_entries_found,
            "persistence_locations": results,
            "execution_ids": execution_ids,
        },
        evidence_file=hive_path,
        execution_id=execution_ids[0] if execution_ids else "",
    )
