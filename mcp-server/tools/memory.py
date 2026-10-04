"""
VALKYRIE MCP Server — Memory Analysis Tools

Wraps Volatility 3 for memory dump analysis with a strict plugin allowlist.
Only approved plugins can be executed — the LLM cannot run arbitrary
Volatility commands.

Volatility's own JSON renderer (-r json) provides structured output; nothing is
scraped from text tables.

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import hashlib
import json
import os
import shutil
from typing import Any

from parsers.common import (
    ToolExecutionError,
    build_tool_response,
    safe_subprocess,
    truncate_rows,
)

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

# Plugin options that write files. Volatility's argparse accepts unambiguous
# abbreviations (e.g. "--dum" for "--dump"), so matching is by prefix.
BLOCKED_PLUGIN_ARGS = {"--dump", "--dump-dir", "--write", "--output-dir", "-D", "-o"}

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


def _blocked_arg(arg: str) -> bool:
    name = arg.split("=", 1)[0]
    for blocked in BLOCKED_PLUGIN_ARGS:
        if name == blocked:
            return True
        if blocked.startswith("--") and len(name) >= 3 and name.startswith("--") and blocked.startswith(name):
            return True
    return False


def analyze_memory(
    dump_path: str,
    plugin: str,
    pid: int | None = None,
    extra_args: list[str] | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Analyze a memory dump using Volatility 3 (JSON renderer).

    Args:
        dump_path: Path to the memory dump file.
        plugin: Plugin name (must be in ALLOWED_PLUGINS).
        pid: Optional PID filter.
        extra_args: Additional safe arguments.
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

    for arg in extra_args or []:
        if _blocked_arg(arg):
            return build_tool_response(
                tool_name="analyze_memory",
                data=None,
                evidence_file=dump_path,
                error=f"Blocked argument: '{arg}' is not allowed",
            )

    vol_plugin = ALLOWED_PLUGINS[plugin]
    args = ["-q", "-r", "json", "-f", dump_path, vol_plugin]
    if pid is not None:
        args.extend(["--pid", str(pid)])
    args.extend(extra_args or [])

    result = safe_subprocess(
        _vol_binary(),
        args,
        timeout=VOL_TIMEOUT,
        tool_name=f"analyze_memory:{plugin}",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"Volatility {plugin} failed (exit {result['exit_code']}): {result['stderr'][-1000:]}",
        )

    try:
        rows = flatten_vol_json(json.loads(result["stdout"] or "[]"))
    except json.JSONDecodeError as e:
        return build_tool_response(
            tool_name="analyze_memory",
            data=None,
            evidence_file=dump_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"Could not parse Volatility JSON output ({e}); stderr: {result['stderr'][-500:]}",
        )

    if plugin == "malfind":
        for row in rows:
            hexdump = str(row.get("Hexdump") or "").lower()
            row["has_mz_header"] = hexdump.startswith("4d 5a")
            row["has_rwx"] = "PAGE_EXECUTE_READWRITE" in str(row.get("Protection") or "")

    row_data = truncate_rows(rows)
    return build_tool_response(
        tool_name="analyze_memory",
        data={
            "plugin": plugin,
            "vol_plugin": vol_plugin,
            "results": row_data["rows"],
            "total_results": row_data["total_rows"],
            "truncated": row_data["truncated"],
            "pid_filter": pid,
        },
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

    This is a purpose-built tool with explicit safety checks. The generic
    analyze_memory() tool blocks --dump to prevent uncontrolled writes.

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
    vol = _vol_binary()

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
