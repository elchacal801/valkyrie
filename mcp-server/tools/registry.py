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

* Every option value is attached to its option (``--kn=<key>``). RECmd 2026.5.0
  parses its command line with System.CommandLine 2.0.7, which reads an
  argument that starts with '@' as a response file of further arguments, so a
  key path such as ``Run\\@/tmp/x`` passed as its own argument could add
  options such as ``--saveTo <file>`` (RECmd then writes a value's data to that
  file). In the attached form the value is taken literally (checked with
  ``-f=``, ``--kn=``, ``--json=`` and ``--jsonf=``). The hive path is also made
  absolute.
* ``RECmd -f=<hive> --kn=<key> --json=<dir> --jsonf=<name>`` writes the key to
  ``<dir>/<name>`` as JSON (``BuildJson``): ``KeyPath`` (which includes the
  hive's root key name), ``KeyName``, ``LastWriteTimestamp`` (UTC), ``SubKeys``
  (the complete subtree, recursively) and ``Values`` (``ValueName``,
  ``ValueType`` such as ``RegSz``, ``ValueData`` as text, ``DataRaw`` and
  ``Slack`` as base64).
* RECmd exits 0 in every case (unknown options, a missing key, a dirty hive, a
  file that is not a hive), so its exit code is never used. A key was read only
  if the JSON file exists and parses. The key is absent only if RECmd printed
  ``Key <key> not found``. Anything else is an error. With a case directory,
  the JSON is kept as ``logs/raw/<execution_id>.recmd.json``.
* An absence is flagged as unreliable when RECmd reported that it could not
  parse the whole hive, or that it parsed a dirty hive without applying all of
  its transaction logs (``Dropping <log> because ...``, ``Sequence numbers do
  not match! Hive is dirty ...``). It is also unreliable when the key's parent
  is missing too, which usually means a wrong path or the wrong hive. The
  parent is checked with ``--kn=<parent>`` (no JSON), whose listing of the
  parent's values also shows, compared case-insensitively, when the last
  segment is a value of the parent. RECmd looks the path up literally after
  trimming '\\' and '/' from its ends, so a '/' or a key name with leading or
  trailing whitespace also makes an absence unreliable: that is rarely what
  was meant.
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
    _open_case_file,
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

# A key that every hive of the type has. check_persistence fails if it is
# missing, so that the wrong hive or hive_type cannot read as "no persistence".
HIVE_TYPE_ANCHORS = {
    "ntuser": "Software",
    "software": "Microsoft",
    "system": "Select",
    "sam": "SAM\\Domains",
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


# An unquoted $*, ${*}, $@ or ${@} in a wrapper script re-splits its arguments at
# whitespace, e.g. SIFT's /usr/local/bin/RECmd: 'dotnet .../RECmd.dll ${*}'.
_RESPLITTING_WRAPPER = re.compile(r'(?<!")\$(\{[*@]\}|[*@])')


def _resplitting_wrapper(binary: str) -> str | None:
    """The path of ``binary`` if it is a script that may split its arguments at
    whitespace again, else None."""
    path = shutil.which(binary)
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    return path if _RESPLITTING_WRAPPER.search(head.decode("utf-8", "replace")) else None


def _recmd_command(hive_path: str, key_path: str, json_dir: str | None = None) -> tuple[str, list[str]]:
    """``(binary, argv)`` for one RECmd run. Each value is attached to its
    option, so no argument starts with '@' (a response file; see the module
    docstring) or '-'. The hive path is made absolute without normalising it,
    so '..' after a symlink resolves as the kernel would. A wrapper script that
    re-splits its arguments at whitespace would undo this, so a value
    containing whitespace is refused with one."""
    binary, leading_args = _recmd_invocation()
    hive_arg = hive_path if os.path.isabs(hive_path) else os.path.join(os.getcwd(), hive_path)
    args = [f"-f={hive_arg}", f"--kn={key_path}"]
    if json_dir is not None:
        args += [f"--json={json_dir}", f"--jsonf={_JSON_NAME}"]
    wrapper = _resplitting_wrapper(binary)
    if wrapper and any(ch.isspace() for arg in args for ch in arg):
        raise ToolExecutionError(
            "RECmd", f"{wrapper} is a wrapper script that splits its arguments at spaces again, so a hive "
                     "path or key path containing whitespace cannot be passed through it safely (it could "
                     "even add RECmd options). Set VALKYRIE_RECMD to the RECmd.dll path, which is run with "
                     "dotnet directly.")
    return binary, leading_args + args


# A live-registry root, optionally as regedit's address bar shows it (Computer\HKEY_...).
_HIVE_ROOT_PREFIX = re.compile(r"^(Computer\\)?(HKLM|HKCU|HKU|HKCR|HKCC|HKEY_[A-Z_]+)(\\|/|:|$)",
                               re.IGNORECASE)
_RELATIVE_PATH_HINT = ("Give the path relative to the hive file's root, e.g. "
                       "'Microsoft\\Windows\\CurrentVersion\\Run' in the SOFTWARE hive or "
                       "'Software\\Microsoft\\Windows\\CurrentVersion\\Run' in NTUSER.DAT.")


def _key_path_problem(key_path: str) -> str | None:
    """Reject key paths that can never exist in an offline hive.

    Such a path would otherwise come back as "key not present", which reads as
    a confirmed absence. Forms that are only wrong for some hives (a hive-name
    prefix such as ``SOFTWARE\\``; ``System\\CurrentControlSet`` is a real key
    in NTUSER.DAT) are caught by the parent check in get_registry_key instead.
    A '/' below the top level can be part of a key name, so it is not refused:
    the absence of such a key is marked unreliable instead.
    """
    path = key_path.strip()
    if not path:
        return "key_path is empty"
    # RECmd's GetKey trims leading and trailing '\' and '/', then matches the whole path.
    segments = path.strip("\\/").split("\\")
    if _HIVE_ROOT_PREFIX.match(path) or ":" in segments[0] or "::" in path:
        return (f"key_path '{key_path}' starts with a live-registry root or provider "
                f"(HKLM\\, HKLM:, Registry::, Computer\\HKEY_...). {_RELATIVE_PATH_HINT}")
    if "" in segments:
        return (f"key_path '{key_path}' contains an empty key name (two backslashes in a row, "
                "e.g. an escaped '\\\\'). Separate key names with a single backslash.")
    if "/" in segments[0]:
        return (f"key_path '{key_path}' uses '/' as a separator. Registry paths use '\\' "
                "('/' is an ordinary character in key names below the top level, e.g. MIME types).")
    if segments[0].lower() == "root" and len(segments) > 1:
        return (f"key_path '{key_path}' starts with ROOT, which RECmd treats as an alias for the hive's "
                f"root only on its own, not as part of a longer path. {_RELATIVE_PATH_HINT}")
    if segments[0].lower() == "currentcontrolset":
        return (f"key_path '{key_path}' uses CurrentControlSet, which exists only on a running "
                "system. In an offline SYSTEM hive use ControlSet00N (Select\\Current names N).")
    return None


# --- RECmd output interpretation ---------------------------------------------

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Program.cs prints "\tKey path: {Path} (Deleted: {Del})" for a recovered key.
_DELETED_KEY_LINE = re.compile(r"^\s*Key path: .* \(Deleted: True\)\s*$", re.IGNORECASE)


# Messages from the Registry library (RegistryHive.ParseHive, HBinRecord, VkCellRecord)
# meaning part of the hive was not parsed, or that it was parsed while still
# dirty. A key reported "not found" may then be in the unparsed part or in the
# unapplied transaction log, and data that was read may be out of date.
# "hbin header incorrect" ends parsing at that offset.
_INTEGRITY_MARKERS = (
    # ParseHive: "Sequence numbers do not match! Hive is dirty and the transaction
    # logs should be reviewed for relevant data!" (no log was replayed).
    "Sequence numbers do not match",
    # ProcessTransactionLogs: "Dropping <log> because the log's header.PrimarySequenceNumber
    # is less than the hive's header.SecondarySequenceNumber". In the Windows 8.1+
    # log format a log's entries are numbered from its header's sequence number
    # upwards (msuhanov/regf specification, "New format"), so a dropped log can
    # still hold entries newer than the hive.
    "because the log's header.PrimarySequenceNumber is less than",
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


_INTEGRITY_SUMMARY = ("could not parse all of the hive, or parsed it while it was dirty without "
                      "applying all of its transaction logs")


def _integrity_warnings(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()
            if any(marker in line for marker in _INTEGRITY_MARKERS)][:20]


def _console_text(result: dict[str, Any]) -> str:
    return _ANSI_ESCAPE.sub("", f"{result.get('stdout', '')}\n{result.get('stderr', '')}")


def _reported_not_found(text: str, key_path: str) -> bool:
    """True if RECmd printed its "Key <kn> not found" warning for this key."""
    expected = f"Key {key_path} not found"
    return any(line.strip() == expected for line in text.splitlines())


_VALUE_HEADER = re.compile(r"^\t-{12} Value #")
_VALUE_NAME = re.compile(r"^\tName: (.*) \(\w+\)$")


def _listed_value_names(lines: list[str]) -> list[str] | None:
    """The value names in RECmd's console listing of a key: "\\tValues count: N",
    then per value a "\\t------------ Value #i ------------" line and
    "\\tName: <name> (<type>)". None unless exactly N names were read (value
    data can span lines, and the output can be cut)."""
    count = next((line for line in lines if line.startswith("\tValues count: ")), None)
    headers = [i for i, line in enumerate(lines) if _VALUE_HEADER.match(line)]
    names = [m.group(1) for i in headers if i + 1 < len(lines) and (m := _VALUE_NAME.match(lines[i + 1]))]
    if count is None or not len(names) == len(headers) == int(re.sub(r"\D", "", count) or -1):
        return None
    return names


def _probe_key(hive_path: str, key_path: str,
               case_dir: str | None) -> tuple[bool | None, list[str] | None, dict[str, Any], str]:
    """Ask RECmd whether a key exists, and list its value names.

    Runs ``--kn=<key>`` without ``--json``, so nothing is written. Program.cs
    prints "Key <kn> not found", or the key ("Key path: ...") with its subkeys
    and values. Returns ``(key_present, value_names, result, text)``;
    ``key_present`` is None when the output is neither, and ``value_names`` is
    None when the listing could not be read in full.
    """
    binary, argv = _recmd_command(hive_path, key_path)
    result = safe_subprocess(binary, argv,
                             timeout=RECMD_TIMEOUT, tool_name="get_registry_key:recmd",
                             case_dir=case_dir)
    text = _console_text(result)
    lines = text.splitlines()
    stripped = {line.strip() for line in lines}
    if f"Key {key_path} not found" in stripped:
        return False, None, result, text
    if any(line.startswith("Key path: ") for line in stripped):
        return True, (None if result.get("truncated") else _listed_value_names(lines)), result, text
    return None, None, result, text


def _failure_reason(text: str, args: list[str], exit_code: int, hive_path: str) -> str:
    """Explain why RECmd neither returned the key nor reported it missing, from
    the messages Program.cs prints."""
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
        reason = ("RECmd neither returned the key nor reported it missing; it drops some "
                  "hive-loading errors without a message, e.g. unusable transaction logs "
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
        if not values and value_name != value_name.strip():
            # Like key names, value names are matched literally: stray whitespace is not an absence.
            near = [v["ValueName"] for v in node["Values"]
                    if v["ValueName"].strip().casefold() == value_name.strip().casefold()]
            view["value_absence_reliable"] = False
            view["value_name_warning"] = (
                "value_name has leading or trailing whitespace and matches no value exactly"
                + (f"; values that match without it: {near}" if near else "") + ".")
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
    target = Path(case_dir) / "logs" / "raw" / f"{execution_id}.recmd.json"
    # A new regular file only: never through a symlink or onto an existing file.
    with open(_open_case_file(target, os.O_WRONLY | os.O_EXCL), "wb") as f:
        f.write(raw)
    return str(target)


def _absence(hive_path: str, key_path: str, integrity_warnings: list[str], *,
             check_parent: bool, case_dir: str | None) -> dict[str, Any]:
    """Build the data for a key RECmd reported as not found, checking its parent."""
    warnings = list(integrity_warnings)
    notes = []
    absent: dict[str, Any] = {"hive_path": hive_path, "key_path": key_path,
                              "key_present": False, "parser": "recmd"}
    parent_ok = True
    # Exactly the path RECmd looked up: RegistryHive.GetKey trims only '\' and '/' from its ends.
    trimmed = key_path.strip("\\/")
    literal_ok = "/" not in trimmed and all(name == name.strip() for name in trimmed.split("\\"))
    if not literal_ok:
        notes.append("The path contains a '/' or a key name with leading or trailing whitespace. RECmd "
                     "takes both literally ('/' is an ordinary character in key names, e.g. MIME types), "
                     "so this may not be the key you meant: separate key names with '\\' only and "
                     "remove stray whitespace.")
    if check_parent and "\\" in trimmed:
        parent, last = trimmed.rsplit("\\", 1)
        absent["parent_key_path"] = parent
        try:
            parent_present, value_names, probe, probe_text = _probe_key(hive_path, parent, case_dir)
        except ToolExecutionError as e:
            parent_present, value_names, probe, probe_text = None, None, {}, ""
            absent["parent_check_error"] = str(e)
        absent["parent_present"] = parent_present
        absent["parent_check_execution_id"] = probe.get("execution_id", "")
        warnings += [w for w in _integrity_warnings(probe_text) if w not in warnings]
        # Registry value names are case-insensitive (RECmd's --vn match is not, so it is not used).
        has_value = None if value_names is None else last.casefold() in {n.casefold() for n in value_names}
        parent_ok = parent_present is True and has_value is not None
        if parent_present is False:
            notes.append(f"Its parent key '{parent}' does not exist either, so the path is probably "
                         "wrong for this hive: it must start below the hive file's root (no HKLM\\ or "
                         "HKCU\\, no hive name such as SOFTWARE\\ or SYSTEM\\, ControlSet00N instead "
                         "of CurrentControlSet) and belong to this type of hive.")
        elif parent_present is None:
            absent.setdefault("parent_check_error", "unexpected RECmd output: " + " | ".join(
                line.strip() for line in probe_text.splitlines() if line.strip())[-500:])
            notes.append(f"Whether the parent key '{parent}' exists could not be checked "
                         "(see parent_check_error).")
        else:
            absent["parent_has_value_named"] = has_value
            if has_value is None:
                notes.append(f"RECmd's listing of the values of the parent key '{parent}' could not be "
                             f"read in full, so whether '{last}' is one of them is unknown.")
            elif has_value:
                notes.append(f"The parent key '{parent}' has a value named '{last}': this path names "
                             f"a value, not a key. Read it with key_path='{parent}' and "
                             f"value_name='{last}'.")
    if warnings:
        absent["hive_integrity_warnings"] = warnings[:20]
        notes.append(f"RECmd {_INTEGRITY_SUMMARY} (see hive_integrity_warnings), so the key "
                     "may be in the part it did not see.")
    absent["absence_reliable"] = literal_ok and parent_ok and not warnings
    notes.insert(0, "RECmd parsed the hive and reported that this key does not exist."
                 if absent["absence_reliable"] else "RECmd reported that this key does not exist.")
    absent["note"] = " ".join(notes)
    return absent


# --- Public tools --------------------------------------------------------------

def get_registry_key(
    hive_path: str,
    key_path: str,
    recursive: bool = False,
    *,
    value_name: str | None = None,
    case_dir: str | None = None,
    check_parent: bool = True,
) -> dict[str, Any]:
    """Read a registry key (its values and direct subkeys) from an offline hive with RECmd.

    Results:
    * key read: ``status: success``, ``data.key_present: true``, plus the values
      and direct subkeys. With ``recursive`` the whole subtree is listed under
      ``descendant_keys``, built from the SubKeys in RECmd's JSON.
    * key absent (RECmd parsed the hive and printed "Key ... not found"):
      ``status: success``, ``data.key_present: false``. ``absence_reliable`` is
      true only if RECmd reported no integrity problem (otherwise
      ``hive_integrity_warnings`` lists its messages) and, for a key below the
      top level, the parent key exists (``parent_present``; one more RECmd
      run) and its values could be listed. ``parent_has_value_named: true``
      means the last path segment is a value of the parent (compared
      case-insensitively), not a key. ``check_parent=False`` skips that run;
      check_persistence does so because it checks the hive type itself. A
      path with a '/' or a key name with leading or trailing whitespace is
      looked up literally, and its absence is never reliable.
    * anything else (no JSON output, invalid JSON, dirty hive without its
      transaction logs, not a hive, RECmd missing or rejecting its arguments):
      ``status: error``.

    A key read from a hive with integrity problems also carries
    ``hive_integrity_warnings``.

    ``value_name`` keeps only that value (case-insensitive) before truncation
    and sets ``data.value_present``. An empty ``value_name`` is an error (the
    default value is named ``(default)``).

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
    if value_name is not None and not value_name.strip():
        return error("value_name is empty. RECmd names a key's default (unnamed) value '(default)'; "
                     "leave value_name out to read every value.")

    from denylist import check_write_path
    out_dir = tempfile.mkdtemp(prefix="valkyrie-recmd-")
    try:
        block = check_write_path(out_dir)
        if block:
            return error(f"Refusing to write RECmd output to {out_dir}: {block}")
        binary, args = _recmd_command(hive_path, key_path, out_dir)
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
                absent = _absence(hive_path, key_path, integrity_warnings,
                                  check_parent=check_parent, case_dir=case_dir)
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
            data["note"] = (f"RECmd {_INTEGRITY_SUMMARY} (see hive_integrity_warnings), so these "
                            "values and subkeys may be incomplete or out of date.")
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
      there, or the key has no entries, which is a known absence;
    * ``None``: the key could not be read, or RECmd reported integrity
      problems (``hive_integrity_warnings``: part of the hive not parsed, or a
      dirty hive parsed without all of its transaction logs) and found nothing
      there, so nothing is known.

    ``key_deleted: true`` means RECmd recovered the key from unallocated hive
    space: its entries were there once but are no longer live. For the SYSTEM
    hive, the control set is taken from Select\\Current.

    The call fails rather than reporting "no persistence" if no location could
    be read, if the hive lacks a key every hive of ``hive_type`` has
    (``HIVE_TYPE_ANCHORS``: the wrong hive or the wrong hive_type), or, for
    SYSTEM, if the control set it resolved is not in the hive.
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

    anchor = HIVE_TYPE_ANCHORS[hive_type]
    try:
        anchor_present, _, probe, probe_text = _probe_key(hive_path, anchor, case_dir)
        problem = _failure_reason(probe_text, [hive_path, anchor], probe["exit_code"], hive_path)
    except ToolExecutionError as e:
        anchor_present, probe, probe_text, problem = None, {}, "", str(e)
    hive_warnings = _integrity_warnings(probe_text)
    hive_type_check = {"anchor_key": anchor, "anchor_present": anchor_present,
                       "execution_id": probe.get("execution_id", "")}
    if anchor_present is None or (anchor_present is False and not hive_warnings):
        why = (f"could not check that this is a {hive_type} hive: {problem}" if anchor_present is None
               else f"the hive does not match hive_type '{hive_type}': it has no '{anchor}' key, "
                    f"which every {hive_type} hive has. Check hive_path and hive_type")
        return build_tool_response(
            tool_name="check_persistence",
            data=None,
            evidence_file=hive_path,
            execution_id=hive_type_check["execution_id"],
            error=f"No persistence location was checked: {why.rstrip('.')}. "
                  "Absence of entries cannot be concluded.",
        )

    keys_to_check = PERSISTENCE_KEYS[hive_type]
    results = []
    total_entries_found = 0
    errors = []
    execution_ids = [hive_type_check["execution_id"]]

    control_set_info: dict[str, str] = {}
    if hive_type == "system":
        control_set, source, exec_id = _resolve_control_set(hive_path, case_dir)
        control_set_info = {"control_set": control_set, "control_set_source": source}
        if exec_id:
            execution_ids.append(exec_id)
        # Every SYSTEM location is below the control set, so without it each would read as absent.
        try:
            cs_present, _, cs_probe, cs_text = _probe_key(hive_path, control_set, case_dir)
            why = _failure_reason(cs_text, [hive_path, control_set], cs_probe["exit_code"], hive_path)
        except ToolExecutionError as e:
            cs_present, cs_probe, cs_text, why = None, {}, "", str(e)
        if cs_present is False:
            why = f"RECmd did not find the control set key {control_set} ({source})"
            if _integrity_warnings(cs_text):
                why += f", and it {_INTEGRITY_SUMMARY}"
        if cs_present is not True:
            return build_tool_response(
                tool_name="check_persistence",
                data=None,
                evidence_file=hive_path,
                execution_id=cs_probe.get("execution_id", ""),
                error=f"No persistence location was checked: {why.rstrip('.')}. "
                      "Absence of entries cannot be concluded.",
            )
        execution_ids.append(cs_probe["execution_id"])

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
                check_parent=False,  # the hive type was checked above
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
        warnings = data.get("hive_integrity_warnings", [])
        hive_warnings += [w for w in warnings if w not in hive_warnings]
        unreliable = (f"RECmd {_INTEGRITY_SUMMARY} ({'; '.join(warnings)}), so absence cannot "
                      "be concluded")
        if not data.get("key_present"):
            if data.get("absence_reliable") is False:
                message = f"RECmd reported the key as missing, but {unreliable}"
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
        if entry_count == 0 and warnings:
            message = f"RECmd read the key but found no entries, and {unreliable}"
            errors.append({"key_path": key_path, "error": message})
            location.update(found=None, error=message)  # unknown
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
            "hive_type_check": hive_type_check,
            **({"hive_integrity_warnings": hive_warnings[:20]} if hive_warnings else {}),
            "execution_ids": execution_ids,
        },
        evidence_file=hive_path,
        execution_id=execution_ids[0] if execution_ids else "",
    )
