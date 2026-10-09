#!/usr/bin/env python3
"""
VALKYRIE MCP Server — Forensic Tool Integration for SIFT Workstation

An MCP server that exposes typed forensic tool functions over stdio
transport. The server runs the tools safely (denylist, shell=False, no writes
into evidence) and translates their output into structured JSON. Analysis
happens in the /investigate skill, not here.

Architecture:
    Claude Code → stdio JSON-RPC → this server → subprocess(shell=False) → SIFT tools

Safety properties of this server (it is one layer; see SECURITY.md for the rest):
    0. Every tool call is refused, with an error naming the variable, unless
       VALKYRIE_CASE_DIR names an existing directory and VALKYRIE_EVIDENCE_PATH
       names one or more existing paths (os.pathsep-separated), both absolute,
       with the case directory and its logs/ folder outside the evidence and
       the audit log <case>/logs/tool-execution.jsonl open for appending: the
       server never starts a tool without its evidence write guard or its
       audit log (see check_configuration)
    1. Only typed functions are exposed — no generic shell access
    2. All subprocess calls use shell=False with argument lists
    3. Writes into the evidence paths named by VALKYRIE_EVIDENCE_PATH, and into
       <case>/evidence, are refused (realpath containment)
    4. Every execution is logged to the case's
       logs/tool-execution.jsonl with the SHA-256 of its captured stdout, which
       is kept under logs/raw/<execution_id>.out (for analyze_cloud_logs, the
       hashed summary text). Stdout past the 50 MB capture cap is dropped and
       the entry says truncated=true. A file a tool writes instead (extract_file's
       output, timeline and MFT CSVs) is hashed as a file and its entry records
       the path; it is not necessarily copied under logs/raw. A run that timed
       out or whose binary is missing is logged with exit_code null and an
       error. Entries are hash-chained: check them with mcp-server/audit_verify.py.

Status: the host-forensics MCP server receives security and correctness fixes
only.

Usage (project-scoped .mcp.json, as written by install.sh):
    {
        "mcpServers": {
            "valkyrie": {
                "command": "/opt/valkyrie/.venv/bin/python3",
                "args": ["/opt/valkyrie/mcp-server/server.py"],
                "env": {"VALKYRIE_CASE_DIR": "${VALKYRIE_CASE_DIR:-}",
                        "VALKYRIE_EVIDENCE_PATH": "${VALKYRIE_EVIDENCE_PATH:-}"}
            }
        }
    }
"""

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

# Put the mcp-server directory on the import path for the tools and parsers packages
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tools import cloud, disk, memory, registry, scanner, timeline
from parsers.common import AUDIT_LOG_NAME, ToolExecutionError, _open_case_file
import denylist

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    stream=sys.stderr,  # MCP uses stdout for JSON-RPC; logs go to stderr
)
logger = logging.getLogger("valkyrie")

CASE_DIR_VAR = "VALKYRIE_CASE_DIR"
EVIDENCE_PATH_VAR = "VALKYRIE_EVIDENCE_PATH"

# The case directory and the evidence path(s), read once at startup. Both must
# be set in the environment Claude Code is launched from (an `export` run later
# inside a Bash tool call cannot reach this already-running process). The
# project .mcp.json passes them as "${VAR:-}", so an unset variable arrives here
# as an empty string.
CASE_DIR = os.environ.get(CASE_DIR_VAR, "")
EVIDENCE_PATH = os.environ.get(EVIDENCE_PATH_VAR, "")

_RELAUNCH_HINT = (
    f"Exit Claude Code, export both variables in the shell you start it from (for example "
    f"export {CASE_DIR_VAR}=/cases/CASE-001 {EVIDENCE_PATH_VAR}=/cases/CASE-001/evidence) and "
    f"start it again: the server reads them only at startup.")


def _inside(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def check_configuration(case_dir: str, evidence_path: str) -> tuple[list[str], str | None]:
    """Validate the case directory and evidence path(s) the server was started with.

    Returns ``(evidence_roots, problem)``. ``evidence_roots`` are the paths the
    write guard protects: each os.pathsep-separated part of ``evidence_path``
    (the same syntax as the PreToolUse hook) plus ``<case_dir>/evidence`` when
    it exists. ``problem`` is None when tools may run, else the reason every
    tool call is refused. Tools never run without both settings: without
    VALKYRIE_CASE_DIR nothing would be written to the audit log (the
    execution_ids a tool returns would cite nothing), and without
    VALKYRIE_EVIDENCE_PATH nothing would stop a tool writing into the evidence.

    When the paths are usable, the audit log is opened for appending (creating
    ``<case_dir>/logs`` and the log if needed) before any tool may run: a log
    that cannot be written (``logs`` is a file, the case directory is not
    writable, the log is a symlink or a hard link) would otherwise be found
    only after the tool had run and left its side effects (a dump, an
    extracted file) with no audit entry.
    """
    parts = [part.strip() for part in evidence_path.split(os.pathsep) if part.strip()]
    missing = [name for name, unset in ((CASE_DIR_VAR, not case_dir.strip()), (EVIDENCE_PATH_VAR, not parts))
               if unset]
    if missing:
        names = " and ".join(missing)
        return [], (
            f"{names} {'is' if len(missing) == 1 else 'are'} not set (or empty) in the environment "
            f"Claude Code was started from, so VALKYRIE's tools refuse to run: without {CASE_DIR_VAR} "
            f"no tool run would be written to the case audit log, and without {EVIDENCE_PATH_VAR} "
            f"nothing would refuse writes into the evidence. {_RELAUNCH_HINT}")

    case_dir = case_dir.strip()
    roots: list[str] = []
    problems: list[str] = []
    for part in parts:
        if not os.path.isabs(part):
            problems.append(f"{EVIDENCE_PATH_VAR} entry {part!r} is not an absolute path")
        elif not os.path.exists(part):
            problems.append(f"{EVIDENCE_PATH_VAR} entry {part!r} does not exist, so the write guard "
                            "would protect nothing (a typo, or evidence not mounted yet?)")
        else:
            roots.append(part)
    if not os.path.isabs(case_dir):
        problems.append(f"{CASE_DIR_VAR}={case_dir!r} is not an absolute path")
    elif not os.path.isdir(case_dir):
        problems.append(f"{CASE_DIR_VAR}={case_dir!r} is not an existing directory")
    else:
        case_evidence = os.path.join(case_dir, "evidence")
        if os.path.isdir(case_evidence):
            roots.append(case_evidence)
        real_case = os.path.realpath(case_dir)
        logs_dir = os.path.join(case_dir, "logs")
        real_logs = os.path.realpath(logs_dir)
        for root in roots:
            real_root = os.path.realpath(root)
            if _inside(real_case, real_root):
                problems.append(f"{CASE_DIR_VAR}={case_dir!r} is inside the evidence path {root!r}; "
                                "the audit log must be written outside the evidence")
            elif _inside(real_logs, real_root) or _inside(real_root, real_logs):
                problems.append(f"the case's log folder {logs_dir!r} and the evidence path {root!r} "
                                "overlap; the audit log must be written outside the evidence")
    if not problems:
        audit_problem = _audit_log_problem(case_dir)
        if audit_problem:
            problems.append(audit_problem)
    if problems:
        return roots, "; ".join(problems) + f". VALKYRIE's tools refuse to run until this is fixed. {_RELAUNCH_HINT}"
    return roots, None


def _audit_log_problem(case_dir: str) -> str | None:
    """None if the case's audit log can be opened for appending (it and
    ``logs/`` are created if missing), else why not. Uses the same open as the
    audit writer (no symlink, no hard link, never inside a registered evidence
    path)."""
    log_file = os.path.join(case_dir, "logs", AUDIT_LOG_NAME)
    try:
        os.close(_open_case_file(Path(log_file), os.O_RDWR | os.O_APPEND))
    except OSError as e:
        return (f"the audit log {log_file!r} cannot be opened for appending ({e}), so no tool run "
                "could be recorded")
    return None


_startup_roots, _startup_problem = check_configuration(CASE_DIR, EVIDENCE_PATH)
for _root in _startup_roots:
    denylist.register_evidence_path(_root)


def require_configuration() -> tuple[str | None, str | None]:
    """``(case_dir, None)`` when tools may run, else ``(None, problem)``.

    Re-checked on every call, so a case directory or evidence mount that has
    gone away since startup also stops the tools; the evidence roots are
    (re-)registered with the write guard before any tool runs.
    """
    roots, problem = check_configuration(CASE_DIR, EVIDENCE_PATH)
    for root in roots:
        denylist.register_evidence_path(root)
    if problem:
        return None, problem
    return CASE_DIR.strip(), None


# --- Tool Registry ---
# Each tool is a typed function with a clear name, description, and JSON schema.
# The LLM sees these definitions and can call them by name.

TOOLS: list[Tool] = [
    # --- Disk Tools (sleuthkit) ---
    Tool(
        name="get_partition_layout",
        description=(
            "Display the partition table of a disk image. Returns partition type, "
            "start sector, end sector, size, and description for each partition. "
            "Uses mmls from The Sleuth Kit."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "image_path": {
                    "type": "string",
                    "description": "Path to the disk image file (.E01, .raw, .dd, .img)",
                },
            },
            "required": ["image_path"],
        },
    ),
    Tool(
        name="list_files",
        description=(
            "List files and directories in a disk image (fls from The Sleuth Kit). "
            "'path' may be a directory or a file; '/' or '\\' separators and a "
            "drive letter ('C:\\Windows\\Temp') are accepted and matching is "
            "case-insensitive. When 'path' is given, the whole filesystem is listed "
            "recursively and the entry for the path itself (so a file path returns "
            "that file) plus the entries under it are returned (direct children "
            "only unless recursive=true); path_found=false with a warning means "
            "nothing at or under the path is in the listing. If that listing "
            "exceeds the 50 MB output cap the call fails rather than return a "
            "partial result. Returns name, type, inode and MACB timestamps; deleted "
            "entries marked realloc=true have an inode that now belongs to another "
            "(or a renamed) file, so its content and timestamps are not the deleted "
            "file's."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "image_path": {
                    "type": "string",
                    "description": "Path to the disk image file",
                },
                "path": {
                    "type": "string",
                    "description": "Directory or file path within the image (e.g., '/Windows/Temp', 'C:\\Windows\\Temp\\evil.exe')",
                    "default": "/",
                },
                "partition_offset": {
                    "type": "integer",
                    "description": "Partition offset in sectors (from get_partition_layout). Required for multi-partition images.",
                },
                "recursive": {
                    "type": "boolean",
                    "description": "List files recursively",
                    "default": False,
                },
            },
            "required": ["image_path"],
        },
    ),
    Tool(
        name="extract_file",
        description=(
            "Extract a file from a disk image by inode number (icat from The Sleuth "
            "Kit). The output is streamed to disk, so there is no size limit (a "
            "full $MFT is fine). The file is written to the case working directory "
            "(never to the evidence directory), only if icat succeeds, and never "
            "over an existing file. Returns the extracted file path and the SHA256 "
            "of the written file, which is also the audit-log hash."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "image_path": {
                    "type": "string",
                    "description": "Path to the disk image file",
                },
                "inode": {
                    "type": "integer",
                    "description": "Inode number of the file to extract (from list_files output)",
                },
                "output_dir": {
                    "type": "string",
                    "description": "Directory to write the extracted file to (must be in case working directory)",
                },
                "output_name": {
                    "type": "string",
                    "description": "Filename for the extracted file",
                },
                "partition_offset": {
                    "type": "integer",
                    "description": "Partition offset in sectors",
                },
            },
            "required": ["image_path", "inode", "output_dir", "output_name"],
        },
    ),
    # --- Timeline Tools (log2timeline/plaso + MFTECmd) ---
    Tool(
        name="generate_timeline",
        description=(
            "Generate a super timeline with log2timeline/plaso from a disk image, a "
            "directory, or a single artifact file (e.g. an .evtx), exported to CSV "
            "with psort. Runs unattended over all partitions/volumes; a full disk "
            "image can take hours. An existing timeline.plaso in output_dir is "
            "reused only when its provenance sidecar (timeline.plaso.meta.json) "
            "records a completed run over this same, unchanged source and the store "
            "is unchanged since; a store left by an interrupted run is rebuilt, and "
            "any other store (other source, missing or unreadable sidecar, source or "
            "store changed) is refused with an error and left untouched: use one "
            "output_dir per source. start_date/end_date are inclusive whole days in "
            "UTC, applied as a psort filter; filter_path is applied to every row "
            "before the returned view is truncated. execution_id and output_sha256 "
            "refer to the audit entry of the CSV the rows were read from "
            "(log2timeline_execution_id and psort_execution_id name the runs)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "image_path": {
                    "type": "string",
                    "description": "Path to the disk image, directory or artifact file",
                },
                "output_dir": {
                    "type": "string",
                    "description": "Directory to write the plaso storage and CSV output (not inside evidence)",
                },
                "start_date": {
                    "type": "string",
                    "description": "Filter: first day to include, inclusive (YYYY-MM-DD, UTC)",
                },
                "end_date": {
                    "type": "string",
                    "description": "Filter: last day to include, inclusive (YYYY-MM-DD, UTC)",
                },
                "filter_path": {
                    "type": "string",
                    "description": "Filter: only include entries matching this path substring",
                },
            },
            "required": ["image_path", "output_dir"],
        },
    ),
    Tool(
        name="extract_mft",
        description=(
            "Parse an extracted $MFT file with MFTECmd (falls back to analyzeMFT). "
            "The input must be an extracted $MFT, not a disk image: extract it first "
            "with extract_file (inode 0 on NTFS; no size limit). Input that is not "
            "an $MFT is refused or fails with an error. "
            "start_date/end_date are inclusive whole days: a row matches if any of "
            "its timestamp columns falls in the range. Filters apply to every row "
            "before the returned view is truncated. execution_id and output_sha256 "
            "refer to the audit entry of the CSV the rows were read from "
            "(parser_execution_id names the parser run)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "image_path": {
                    "type": "string",
                    "description": "Path to an extracted $MFT file",
                },
                "output_dir": {
                    "type": "string",
                    "description": "Directory to write the parsed MFT CSV output",
                },
                "start_date": {
                    "type": "string",
                    "description": "Filter: first day to include, inclusive (YYYY-MM-DD)",
                },
                "end_date": {
                    "type": "string",
                    "description": "Filter: last day to include, inclusive (YYYY-MM-DD)",
                },
                "filter_path": {
                    "type": "string",
                    "description": "Filter: entries matching this path substring (e.g., 'Windows\\Temp')",
                },
            },
            "required": ["image_path", "output_dir"],
        },
    ),
    # --- Memory Tools (Volatility 3) ---
    Tool(
        name="analyze_memory",
        description=(
            "Analyze a Windows memory dump with Volatility 3 (JSON Lines renderer). "
            "Only allowlisted plugins can run. Volatility runs with --offline: it "
            "never downloads symbol tables, so the windows.* plugins (pslist "
            "through hivelist) need the image's kernel symbol table installed "
            "locally. Without it they FAIL with error_kind=symbols_unavailable "
            "rather than return empty results; other failures carry error_kind "
            "unknown_plugin (the installed Volatility lacks the plugin), "
            "rejected_arguments, memory_layer_unavailable (not a Windows memory "
            "image Volatility can read) or volatility_failed. timeliner skips "
            "sub-plugins it cannot run: with no rows because symbols are missing it "
            "fails the same way, and an otherwise empty timeliner result is "
            "flagged with a warning. psscan also finds terminated/unlinked processes "
            "that pslist misses. Use 'banners' to identify the kernel build; it "
            "needs no symbols. If the "
            "output exceeds the 50 MB raw-output cap, the rows before the cut are "
            "returned with raw_output_truncated=true and a warning."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "dump_path": {
                    "type": "string",
                    "description": "Path to the memory dump file (.raw, .vmem, .lime, .dmp)",
                },
                "plugin": {
                    "type": "string",
                    "description": "Volatility 3 plugin to run",
                    "enum": [
                        "pslist", "psscan", "pstree", "cmdline", "envars",
                        "malfind", "ldrmodules", "ssdt", "vadinfo",
                        "handles", "dlllist", "netscan", "svcscan",
                        "filescan", "hivelist", "timeliner", "banners",
                    ],
                },
                "pid": {
                    "type": "integer",
                    "description": "Optional: filter to a specific process ID",
                },
                "extra_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Plugin options, exact names only: pslist/psscan/pstree --pid "
                        "--physical; cmdline/malfind/ldrmodules --pid; envars --pid "
                        "--silent; vadinfo --pid --address; handles --pid --offset; "
                        "dlllist --pid --offset --base --name --ignore-case; netscan "
                        "--include-corrupt; hivelist --filter; timeliner "
                        "--plugin-filter. Anything else (including options that write "
                        "files) is refused."
                    ),
                },
            },
            "required": ["dump_path", "plugin"],
        },
    ),
    Tool(
        name="dump_process_memory",
        description=(
            "Dump a process's memory regions from a memory image for FLOSS/YARA "
            "analysis. Writes dumped files to the specified output directory (must "
            "NOT be in the evidence directory). Use this to extract suspicious "
            "process memory before running extract_strings or scan_yara on it. "
            "Volatility runs with --offline, so failures carry the same error_kind "
            "values as analyze_memory (symbols_unavailable when the kernel symbol "
            "table is not installed)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "dump_path": {
                    "type": "string",
                    "description": "Path to the memory dump file",
                },
                "pid": {
                    "type": "integer",
                    "description": "Process ID to dump",
                },
                "output_dir": {
                    "type": "string",
                    "description": "Directory to write dumped files (e.g., /cases/CASE-001/analysis/dumps/)",
                },
            },
            "required": ["dump_path", "pid", "output_dir"],
        },
    ),
    # --- Registry Tools (RECmd) ---
    Tool(
        name="get_registry_key",
        description=(
            "Read one key from an offline registry hive file with RECmd: its values, "
            "direct subkeys and last-write time (UTC). key_path is relative to the "
            "hive's root, with no HKLM\\ / HKCU\\ prefix (e.g. "
            "'Microsoft\\Windows\\CurrentVersion\\Run' in SOFTWARE, "
            "'Software\\Microsoft\\Windows\\CurrentVersion\\Run' in NTUSER.DAT); "
            "CurrentControlSet exists only on a live system, so use ControlSet00N "
            "(Select\\Current names N). Paths that cannot exist offline (HKLM\\, "
            "HKLM:, Registry::, Computer\\HKEY_..., a leading CurrentControlSet, "
            "empty key names, a '/' in the first key name) are refused. A key RECmd reports "
            "missing returns success with key_present=false. absence_reliable=false "
            "means that absence is not conclusive and the response says why: RECmd "
            "could not parse the whole hive, the hive is dirty and was parsed "
            "without all its transaction logs (hive_integrity_warnings), the "
            "parent key is missing too (parent_present=false: the path is probably "
            "wrong for this hive), the parent's values could not be listed "
            "(parent_has_value_named=null), or the path has a '/' below the top "
            "level or a key name with leading or trailing whitespace (RECmd matches "
            "both literally; '/' is an ordinary character in key names). "
            "parent_has_value_named=true means the last path segment is a value of "
            "the parent key (compared case-insensitively), not a key: use "
            "value_name. A key read from a dirty hive also "
            "carries hive_integrity_warnings, because its data may be out of date. "
            "Anything else that prevents reading the key (not a usable hive, RECmd "
            "failure) is an error, never an empty result. "
            "recursive=true also lists the whole subtree in descendant_keys, capped "
            "at 500 keys (descendant_key_count is the total). value_name keeps only "
            "that value (case-insensitive) and sets value_present; an empty "
            "value_name is an error (the default value is named '(default)'), "
            "and one with leading or trailing whitespace that matches nothing sets "
            "value_absence_reliable=false. Values and "
            "subkeys are each capped at 500, with *_truncated flags."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "hive_path": {
                    "type": "string",
                    "description": "Path to the registry hive file (NTUSER.DAT, SYSTEM, SOFTWARE, SAM, SECURITY)",
                },
                "key_path": {
                    "type": "string",
                    "description": "Key path relative to the hive root (e.g., 'Microsoft\\Windows\\CurrentVersion\\Run')",
                },
                "recursive": {
                    "type": "boolean",
                    "description": "Also list the whole subtree (at most 500 keys)",
                    "default": False,
                },
                "value_name": {
                    "type": "string",
                    "description": "Optional: return only this value of the key (case-insensitive)",
                },
            },
            "required": ["hive_path", "key_path"],
        },
    ),
    Tool(
        name="check_persistence",
        description=(
            "Check common Windows persistence locations in one offline registry hive "
            "with RECmd (Run/RunOnce, Winlogon, Services, LSA/SSP, print monitors, "
            "...). hive_type must match the file: hive_type_check first looks for a "
            "key every hive of that type has (ntuser: Software; software: Microsoft; "
            "system: Select; sam: SAM\\Domains), and a missing anchor or a failed "
            "check is an error, not 'no persistence'. Some locations "
            "are a single value of a key (value_name is then set). Each location has "
            "found: true (the key exists and has values or subkeys, or the named "
            "value exists), false (nothing there: the key or value is conclusively "
            "absent, or the key is empty) or null (the key could "
            "not be read, or its absence or emptiness is not conclusive, e.g. on a "
            "dirty hive parsed without all its logs: unknown, not absent). Hive "
            "integrity problems are also listed in hive_integrity_warnings. "
            "key_deleted=true means the key was recovered from unallocated hive "
            "space. For a SYSTEM hive the control set comes from Select\\Current "
            "(control_set, control_set_source; ControlSet001 is assumed, and said "
            "so, if Select\\Current cannot be read). If that control set is not in the "
            "hive, or no location could be read, the call fails rather than "
            "reporting 'no persistence'. Scheduled tasks "
            "(TaskCache) are not covered."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "hive_path": {
                    "type": "string",
                    "description": "Path to the registry hive file (typically NTUSER.DAT or SOFTWARE)",
                },
                "hive_type": {
                    "type": "string",
                    "description": "Type of hive to scan",
                    "enum": ["ntuser", "software", "system", "sam"],
                },
            },
            "required": ["hive_path", "hive_type"],
        },
    ),
    # --- Scanner Tools (YARA + strings) ---
    Tool(
        name="scan_yara",
        description=(
            "Scan a file or directory with YARA rules. Returns matching rule names, "
            "matched strings, and file offsets. Useful for detecting known malware "
            "signatures, suspicious patterns, and IOCs."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "target_path": {
                    "type": "string",
                    "description": "Path to the file or directory to scan",
                },
                "rules_path": {
                    "type": "string",
                    "description": "Path to the YARA rules file (.yar)",
                },
                "recursive": {
                    "type": "boolean",
                    "description": "Scan directory recursively",
                    "default": False,
                },
            },
            "required": ["target_path", "rules_path"],
        },
    ),
    Tool(
        name="extract_strings",
        description=(
            "Extract printable strings from a file (FLOSS if installed, else "
            "'strings'; then floss_fallback_reason says why FLOSS gave no result, "
            "and a failed UTF-16LE pass is a warning). Returns the first 500 strings plus categories (URLs, "
            "IPs, paths, commands...) computed over all extracted strings: values "
            "are de-duplicated, each category lists at most 50, category_totals "
            "gives the distinct count per category and categories_truncated says "
            "whether any list was cut. With FLOSS, recovered strings (stack, tight, "
            "decoded) are categorized before static strings and are also returned "
            "as recovered_strings. ip_addresses leaves out dotted quads with an "
            "octet over 255, 0.x.x.x, 127.x.x.x (loopback), 255.x.x.x, x.0.0.0, and "
            "any right after a version word (version, ver, FileVersion, ...) or a "
            "'v' joined to it (v1.2.3.4), taken as a version number. There is no "
            "search parameter."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to the file to extract strings from",
                },
                "min_length": {
                    "type": "integer",
                    "description": "Minimum string length to extract",
                    "default": 6,
                },
                "encoding": {
                    "type": "string",
                    "description": "String encoding to search for",
                    "enum": ["ascii", "unicode", "both"],
                    "default": "both",
                },
            },
            "required": ["file_path"],
        },
    ),
    # --- Cloud Tools (Entra ID / Azure / M365) ---
    Tool(
        name="analyze_cloud_logs",
        description=(
            "Analyze cloud identity / control-plane logs for identity-based attacks "
            "where no host disk is touched. Parses Entra ID sign-in and audit logs, "
            "Azure activity logs, and Microsoft 365 Unified Audit Log (JSON/NDJSON/CSV). "
            "Detects impossible travel, MFA fatigue, risky/legacy sign-ins, password "
            "spray/brute force, illicit OAuth consent grants, service-principal secret "
            "additions, privileged role assignments, suspicious inbox rules (BEC), and "
            "mass downloads — each mapped to MITRE ATT&CK for Cloud. Read-only."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "log_path": {
                    "type": "string",
                    "description": "Path to the cloud log export (.json/.ndjson/.csv)",
                },
                "log_type": {
                    "type": "string",
                    "description": "Optional hint; auto-detected when omitted (all detectors run regardless)",
                    "enum": ["entra_signin", "entra_audit", "azure_activity", "m365_ual"],
                },
            },
            "required": ["log_path"],
        },
    ),
]

_TOOL_NAMES = frozenset(tool.name for tool in TOOLS)


# --- Tool Dispatch ---

async def handle_tool_call(name: str, arguments: dict) -> str:
    """Dispatch a tool call to the appropriate handler module.

    Returns JSON string with the tool response envelope. Every known tool is
    refused while the case or evidence configuration is invalid (see
    check_configuration), before anything runs.
    """
    if name not in _TOOL_NAMES:
        return json.dumps({"status": "error", "error": f"Unknown tool: {name}"}, indent=2)
    case_dir, problem = require_configuration()
    if problem:
        return json.dumps({"status": "error", "tool": name, "configuration_error": True,
                           "error": problem}, indent=2)

    try:
        if name == "get_partition_layout":
            result = disk.get_partition_layout(
                image_path=arguments["image_path"],
                case_dir=case_dir,
            )
        elif name == "list_files":
            result = disk.list_files(
                image_path=arguments["image_path"],
                path=arguments.get("path", "/"),
                partition_offset=arguments.get("partition_offset"),
                recursive=arguments.get("recursive", False),
                case_dir=case_dir,
            )
        elif name == "extract_file":
            result = disk.extract_file(
                image_path=arguments["image_path"],
                inode=arguments["inode"],
                output_dir=arguments["output_dir"],
                output_name=arguments["output_name"],
                partition_offset=arguments.get("partition_offset"),
                case_dir=case_dir,
            )
        elif name == "generate_timeline":
            result = timeline.generate_timeline(
                image_path=arguments["image_path"],
                output_dir=arguments["output_dir"],
                start_date=arguments.get("start_date"),
                end_date=arguments.get("end_date"),
                filter_path=arguments.get("filter_path"),
                case_dir=case_dir,
            )
        elif name == "extract_mft":
            result = timeline.extract_mft(
                image_path=arguments["image_path"],
                output_dir=arguments["output_dir"],
                start_date=arguments.get("start_date"),
                end_date=arguments.get("end_date"),
                filter_path=arguments.get("filter_path"),
                case_dir=case_dir,
            )
        elif name == "analyze_memory":
            result = memory.analyze_memory(
                dump_path=arguments["dump_path"],
                plugin=arguments["plugin"],
                pid=arguments.get("pid"),
                extra_args=arguments.get("extra_args", []),
                case_dir=case_dir,
            )
        elif name == "dump_process_memory":
            result = memory.dump_process_memory(
                dump_path=arguments["dump_path"],
                pid=arguments["pid"],
                output_dir=arguments["output_dir"],
                case_dir=case_dir,
            )
        elif name == "get_registry_key":
            result = registry.get_registry_key(
                hive_path=arguments["hive_path"],
                key_path=arguments["key_path"],
                recursive=arguments.get("recursive", False),
                value_name=arguments.get("value_name"),
                case_dir=case_dir,
            )
        elif name == "check_persistence":
            result = registry.check_persistence(
                hive_path=arguments["hive_path"],
                hive_type=arguments["hive_type"],
                case_dir=case_dir,
            )
        elif name == "scan_yara":
            result = scanner.scan_yara(
                target_path=arguments["target_path"],
                rules_path=arguments["rules_path"],
                recursive=arguments.get("recursive", False),
                case_dir=case_dir,
            )
        elif name == "extract_strings":
            result = scanner.extract_strings(
                file_path=arguments["file_path"],
                min_length=arguments.get("min_length", 6),
                encoding=arguments.get("encoding", "both"),
                case_dir=case_dir,
            )
        elif name == "analyze_cloud_logs":
            result = cloud.analyze_cloud_logs(
                log_path=arguments["log_path"],
                log_type=arguments.get("log_type"),
                case_dir=case_dir,
            )
        else:
            result = {"status": "error", "error": f"Unknown tool: {name}"}

    except ToolExecutionError as e:
        result = {
            "status": "error",
            "tool": name,
            "error": str(e),
            "exit_code": e.exit_code,
            "execution_id": e.execution_id,  # set when the failed run is in the audit log
        }
    except Exception as e:
        logger.exception("Unexpected error in tool %s", name)
        result = {
            "status": "error",
            "tool": name,
            "error": f"Unexpected error: {type(e).__name__}: {e}",
        }

    return json.dumps(result, indent=2, default=str)


# --- MCP Server Setup ---

app = Server("valkyrie")


@app.list_tools()
async def list_tools() -> list[Tool]:
    return TOOLS


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    result = await handle_tool_call(name, arguments)
    return [TextContent(type="text", text=result)]


async def main():
    logger.info("VALKYRIE MCP Server starting (stdio transport)")
    logger.info("Case directory: %s", CASE_DIR or "(not set)")
    logger.info("Evidence path: %s", EVIDENCE_PATH or "(not set)")
    logger.info("Registered %d tools", len(TOOLS))
    if _startup_problem:
        logger.error("Tool calls will be refused: %s", _startup_problem)

    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
