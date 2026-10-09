"""
VALKYRIE MCP Server — Memory Analysis Tools

Wraps Volatility 3 for memory dump analysis with a strict plugin allowlist.
Only approved plugins can be executed — the LLM cannot run arbitrary
Volatility commands.

Volatility's own JSON Lines renderer (-r jsonl, one top-level row per line)
provides structured output; nothing is scraped from text tables.

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import hashlib
import json
import logging
import os
import shutil
import tempfile
from typing import Any

import denylist
from parsers.common import (
    MAX_RAW_OUTPUT_BYTES,
    ToolExecutionError,
    build_tool_response,
    safe_subprocess,
    truncate_rows,
)

logger = logging.getLogger("valkyrie.memory")

# Volatility plugins on large images can run for a long time.
VOL_TIMEOUT = int(os.environ.get("VALKYRIE_VOL_TIMEOUT", "1800"))

# Strict allowlist of Volatility 3 plugins the MCP server can execute.
# This is an ARCHITECTURAL constraint — adding plugins requires a code change.
# Malware plugins use the windows.malware.* paths introduced in Volatility 3
# 2.26.2; the old windows.malfind / windows.ldrmodules names are deprecated shims
# whose removal date (2026-06-07) has passed.
ALLOWED_PLUGINS: dict[str, str] = {
    # Process enumeration
    "pslist": "windows.pslist.PsList",
    "psscan": "windows.psscan.PsScan",  # Pool scanning: finds terminated/unlinked processes
    "pstree": "windows.pstree.PsTree",
    "cmdline": "windows.cmdline.CmdLine",
    "envars": "windows.envars.Envars",
    # Injection / rootkit detection
    "malfind": "windows.malware.malfind.Malfind",
    "ldrmodules": "windows.malware.ldrmodules.LdrModules",
    "ssdt": "windows.ssdt.SSDT",
    "vadinfo": "windows.vadinfo.VadInfo",
    # Handles and DLLs
    "handles": "windows.handles.Handles",
    "dlllist": "windows.dlllist.DllList",
    # Network
    "netscan": "windows.netscan.NetScan",
    # Services
    "svcscan": "windows.svcscan.SvcScan",
    # Filesystem and registry
    "filescan": "windows.filescan.FileScan",
    "hivelist": "windows.registry.hivelist.HiveList",
    # Timeline and diagnostics
    "timeliner": "timeliner.Timeliner",
    "banners": "banners.Banners",  # OS identification; needs no symbol tables
}

# Plugin options that write files (including timeliner's --create-bodyfile and
# --record-config). Volatility's argparse accepts unambiguous abbreviations
# (e.g. "--dum" for "--dump", "--create" for "--create-bodyfile"), so matching
# is by prefix. These get a specific error; PLUGIN_OPTIONS below is the actual
# gate.
BLOCKED_PLUGIN_ARGS = {"--dump", "--dump-dir", "--write", "--output-dir", "-D", "-o",
                       "--create-bodyfile", "--record-config"}

# The only options extra_args may contain, per plugin: the read-only options of
# each plugin's `vol <plugin> --help` in Volatility 3 2.28.2 (--dump, the
# timeliner write options and vadinfo's dump-only --maxsize left out). Any other
# argument that starts with "-" is refused. A blocklist of write options is not
# enough: Volatility's CLI pre-parses the WHOLE command line for its global
# options before it knows the plugin (volatility3/cli/__init__.py,
# parse_known_args), so a global option placed after the plugin name still takes
# effect: -l/--log appends to any file (even when the run then fails),
# -p/--plugin-dirs imports Python from any directory, --cache-path writes
# elsewhere. Exact names only, no abbreviations.
PLUGIN_OPTIONS: dict[str, frozenset[str]] = {
    "pslist": frozenset({"--pid", "--physical"}),
    "psscan": frozenset({"--pid", "--physical"}),
    "pstree": frozenset({"--pid", "--physical"}),
    "cmdline": frozenset({"--pid"}),
    "envars": frozenset({"--pid", "--silent"}),
    "malfind": frozenset({"--pid"}),
    "ldrmodules": frozenset({"--pid"}),
    "ssdt": frozenset(),
    "vadinfo": frozenset({"--pid", "--address"}),
    "handles": frozenset({"--pid", "--offset"}),
    "dlllist": frozenset({"--pid", "--offset", "--base", "--name", "--ignore-case"}),
    "netscan": frozenset({"--include-corrupt"}),
    "svcscan": frozenset(),
    "filescan": frozenset(),
    "hivelist": frozenset({"--filter"}),
    "timeliner": frozenset({"--plugin-filter"}),
    "banners": frozenset(),
}

# Volatility 3 binary names, in preference order. "vol.py" is deliberately not
# tried: on FOR508-style VMs it is Volatility 2, which would misparse Vol3 args.
VOL_BINARIES = ("vol", "vol3", "volatility3")


def _vol_binary() -> str:
    for name in VOL_BINARIES:
        if shutil.which(name):
            return name
    raise ToolExecutionError(
        "vol",
        "Volatility 3 not found on PATH (looked for: " + ", ".join(VOL_BINARIES) + ")",
    )


def _vol_command() -> str:
    """_vol_binary(), or, when no Volatility 3 command is on PATH, the first
    name anyway: safe_subprocess then records the attempt in the audit log
    (exit_code null, "Binary not found") before raising, so the failure is
    never missing from the log."""
    try:
        return _vol_binary()
    except ToolExecutionError:
        return VOL_BINARIES[0]


def _blocked_arg(arg: str) -> bool:
    name = arg.split("=", 1)[0]
    for blocked in BLOCKED_PLUGIN_ARGS:
        if name == blocked:
            return True
        if blocked.startswith("--") and len(name) >= 3 and name.startswith("--") and blocked.startswith(name):
            return True
    return False


def _disallowed_arg(plugin: str, arg: str) -> bool:
    """True if ``arg`` is an option (starts with "-") that is not one of the
    plugin's allowlisted read-only options. Values (no leading "-") pass."""
    if not arg.startswith("-"):
        return False
    return arg.split("=", 1)[0] not in PLUGIN_OPTIONS.get(plugin, frozenset())


def _scratch_output_dir() -> str:
    """A fresh, empty directory for Volatility's -o, outside any evidence path.

    Every Volatility run gets one so that a plugin writing a file can never land
    in the server's working directory; it is removed afterwards if it is still
    empty.
    """
    parent = tempfile.gettempdir()
    block = denylist.check_write_path(parent)
    if block:
        raise ToolExecutionError("vol", f"Temporary directory is not usable for Volatility output: {block}")
    path = tempfile.mkdtemp(prefix="valkyrie-vol-")
    block = denylist.check_write_path(path)
    if block:
        os.rmdir(path)
        raise ToolExecutionError("vol", f"Temporary directory is not usable for Volatility output: {block}")
    return path


def _release_scratch_dir(path: str) -> list[str]:
    """Remove the scratch directory if empty; otherwise keep it and return what
    Volatility wrote there."""
    try:
        leftovers = sorted(os.listdir(path))
    except OSError:
        return []
    if not leftovers:
        try:
            os.rmdir(path)
        except OSError as e:
            logger.warning("Could not remove Volatility scratch directory %s: %s", path, e)
        return []
    logger.warning("Volatility wrote files to %s: %s (kept)", path, leftovers)
    return leftovers


def parse_vol_jsonl(text: str, *, output_truncated: bool) -> tuple[list[dict[str, Any]], bool]:
    """Parse ``vol -r jsonl`` output (one top-level row per line, children nested
    under ``__children``) into flattened rows.

    When the raw output was cut at the byte cap, parsing stops cleanly at the
    first line that does not parse, provided only blank lines follow it (the cut
    line); the rows before it are returned. Any other unparseable line raises
    json.JSONDecodeError.

    Returns ``(rows, stopped_at_cut)``.
    """
    lines = text.split("\n")
    nodes: list[Any] = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            nodes.append(json.loads(line))
        except json.JSONDecodeError:
            if output_truncated and not any(rest.strip() for rest in lines[i + 1:]):
                return flatten_vol_json(nodes), True
            raise
    return flatten_vol_json(nodes), False


def analyze_memory(
    dump_path: str,
    plugin: str,
    pid: int | None = None,
    extra_args: list[str] | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Analyze a memory dump using Volatility 3 (JSON Lines renderer).

    Args:
        dump_path: Path to the memory dump file.
        plugin: Plugin name (must be in ALLOWED_PLUGINS).
        pid: Optional PID filter.
        extra_args: The plugin's allowlisted read-only options (PLUGIN_OPTIONS)
            and their values.
        case_dir: Case directory for audit logging.
    """
    if plugin not in ALLOWED_PLUGINS:
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            error=(
                f"Plugin '{plugin}' is not in the allowlist. "
                f"Allowed plugins: {', '.join(sorted(ALLOWED_PLUGINS.keys()))}"
            ),
        )

    if not os.path.isfile(dump_path):
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            error=f"Memory dump not found: {dump_path}",
        )

    extra = [str(arg) for arg in (extra_args or [])]
    for arg in extra:
        if _blocked_arg(arg):
            return build_tool_response(
                tool_name="analyze_memory",
                data=None,
                evidence_file=dump_path,
                error=f"Blocked argument: '{arg}' writes files and is not allowed",
            )
        if _disallowed_arg(plugin, arg):
            allowed = ", ".join(sorted(PLUGIN_OPTIONS.get(plugin, ()))) or "none"
            return build_tool_response(
                tool_name="analyze_memory",
                data=None,
                evidence_file=dump_path,
                error=(f"Argument '{arg}' is not allowed for plugin '{plugin}'. "
                       f"Allowed options (exact names): {allowed}"),
            )

    vol = _vol_command()
    vol_plugin = ALLOWED_PLUGINS[plugin]
    scratch_dir = _scratch_output_dir()
    # -o: anything a plugin writes lands in the scratch directory, never in the
    # server's working directory (Volatility's default output directory).
    args = ["-q", "-r", "jsonl", "-o", scratch_dir, "-f", dump_path, vol_plugin]
    if pid is not None:
        args.extend(["--pid", str(pid)])
    args.extend(extra)

    try:
        result = safe_subprocess(
            vol,
            args,
            timeout=VOL_TIMEOUT,
            tool_name=f"analyze_memory:{plugin}",
            case_dir=case_dir,
        )
    finally:
        leftovers = _release_scratch_dir(scratch_dir)

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=(f"Volatility {plugin} failed (exit {result['exit_code']}): {result['stderr'][-1000:]}"
                   + (f" [Volatility wrote files to {scratch_dir}, which was kept: {', '.join(leftovers)}]"
                      if leftovers else "")),
        )

    output_truncated = bool(result.get("truncated"))
    try:
        rows, _ = parse_vol_jsonl(result["stdout"], output_truncated=output_truncated)
    except json.JSONDecodeError as e:
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"Could not parse Volatility JSON Lines output ({e}); stderr: {result['stderr'][-500:]}",
        )

    if plugin == "malfind":
        for row in rows:
            hexdump = str(row.get("Hexdump") or "").lower()
            row["has_mz_header"] = hexdump.startswith("4d 5a")
            row["has_rwx"] = "PAGE_EXECUTE_READWRITE" in str(row.get("Protection") or "")

    row_data = truncate_rows(rows)
    warnings = []
    if output_truncated:
        warnings.append(
            f"Volatility output exceeded the {MAX_RAW_OUTPUT_BYTES // (1024 * 1024)} MB raw-output "
            f"cap and was cut off: only the {len(rows)} rows before the cut were parsed, so "
            "total_results is a lower bound. Narrow the run (pid, or a plugin option such as "
            "--address or --name) to see the rest."
        )
    if plugin == "timeliner" and not rows:
        warnings.append(
            "timeliner returned no rows. Timeliner silently skips every sub-plugin whose "
            "requirements are not met, so an empty timeline may mean Volatility could not "
            "obtain kernel symbols, not that there was no activity. Run pslist, which fails "
            "with an error when symbols are missing, before concluding anything."
        )
    if leftovers:
        warnings.append(
            f"Volatility wrote files to {scratch_dir}, which was kept: {', '.join(leftovers)}"
        )

    data = {
        "plugin": plugin,
        "vol_plugin": vol_plugin,
        "results": row_data["rows"],
        "total_results": row_data["total_rows"],
        "truncated": row_data["truncated"] or output_truncated,
        "raw_output_truncated": output_truncated,
        "pid_filter": pid,
    }
    if warnings:
        data["warnings"] = warnings
    return build_tool_response(
        tool_name="analyze_memory",
        data=data,
        evidence_file=dump_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def flatten_vol_json(nodes: list[dict[str, Any]], depth: int = 0) -> list[dict[str, Any]]:
    """Flatten Volatility 3 JSON renderer output (rows with ``__children``).

    Tree plugins such as pstree nest child rows; each row gets a ``__depth``
    field so the hierarchy survives flattening.
    """
    rows: list[dict[str, Any]] = []
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        children = node.get("__children") or []
        row = {k: v for k, v in node.items() if k != "__children"}
        row["__depth"] = depth
        rows.append(row)
        rows.extend(flatten_vol_json(children, depth + 1))
    return rows


# --- Process Memory Dump ---

# Dumps larger than this are reported with a warning (a process's address space
# can be several GB; the size is only known after the dump completes).
DUMP_SIZE_WARNING_BYTES = 500 * 1024 * 1024


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dump_process_memory(
    dump_path: str,
    pid: int,
    output_dir: str,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Dump a process's memory regions from a memory image for FLOSS/YARA analysis.

    The output directory is checked before anything is written. The generic
    analyze_memory() tool refuses --dump, so process memory is written only here.

    Args:
        dump_path: Path to the memory dump file.
        pid: Process ID to dump.
        output_dir: Directory to write dumped files (must NOT be in evidence dir).
        case_dir: Case directory for audit logging.
    """
    import denylist

    # Safety: refuse to write to evidence directories (check FIRST, before anything else)
    write_block = denylist.check_write_path(output_dir)
    if write_block:
        return build_tool_response(
            tool_name="dump_process_memory",
            data=None,
            evidence_file=dump_path,
            error=f"Cannot dump to protected path: {write_block}",
        )

    if not os.path.isfile(dump_path):
        return build_tool_response(
            tool_name="dump_process_memory",
            data=None,
            evidence_file=dump_path,
            error=f"Memory dump not found: {dump_path}",
        )

    os.makedirs(output_dir, exist_ok=True)
    before = set(os.listdir(output_dir))
    vol = _vol_command()

    # windows.memmap --dump writes the process's mapped memory; pslist --dump
    # (fallback) writes the reconstructed executable image.
    result = None
    for plugin in ("windows.memmap.Memmap", "windows.pslist.PsList"):
        result = safe_subprocess(
            vol,
            ["-q", "-f", dump_path, "-o", output_dir, plugin, "--pid", str(pid), "--dump"],
            timeout=VOL_TIMEOUT,
            tool_name=f"dump_process_memory:pid={pid}",
            case_dir=case_dir,
        )
        if result["exit_code"] == 0:
            break

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="dump_process_memory",
            data=None,
            evidence_file=dump_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"Process dump failed (exit {result['exit_code']}): {result['stderr'][-1000:]}",
        )

    # Only files created by this run (not pre-existing ones that happen to
    # contain the PID's digits in their name).
    dumped_files = []
    total_size = 0
    for fname in sorted(set(os.listdir(output_dir)) - before):
        fpath = os.path.join(output_dir, fname)
        if os.path.isfile(fpath):
            fsize = os.path.getsize(fpath)
            total_size += fsize
            dumped_files.append({
                "path": fpath,
                "name": fname,
                "size_bytes": fsize,
                "sha256": _sha256_file(fpath),
            })

    data = {
        "pid": pid,
        "output_dir": output_dir,
        "files": dumped_files,
        "total_files": len(dumped_files),
        "total_size_bytes": total_size,
    }
    if not dumped_files:
        data["warning"] = "Volatility exited successfully but wrote no files (process may be paged out or exited)."
    elif total_size > DUMP_SIZE_WARNING_BYTES:
        data["warning"] = f"Dump is {total_size // (1024 * 1024)} MB; check free disk space before dumping more processes."

    return build_tool_response(
        tool_name="dump_process_memory",
        data=data,
        evidence_file=dump_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )
