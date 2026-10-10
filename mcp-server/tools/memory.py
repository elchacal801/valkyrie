"""
VALKYRIE MCP Server — Memory Analysis Tools

Wraps Volatility 3 for memory dump analysis with a strict plugin allowlist.
Only approved plugins can be executed — the LLM cannot run arbitrary
Volatility commands.

Volatility's own JSON Lines renderer (-r jsonl, one top-level row per line)
provides structured output; nothing is scraped from text tables.

Every run passes --offline, so Volatility never reaches the network (see
VOL_OFFLINE). A run that fails is classified from Volatility's own messages
(_vol_failure): missing symbol tables, an image Volatility cannot read, a
plugin name the installed Volatility does not have, or arguments it rejects
each get an explicit error, never an empty result. Those messages were checked
against the Volatility 3 source of releases 2.26.2 and 2.28.2
(volatility3/cli/__init__.py, cli/volargparse.py, framework/exceptions.py,
framework/plugins/__init__.py).

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import hashlib
import json
import logging
import os
import re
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
# Every name was checked against the Volatility 3 2.28.2 source: each class
# exists at that path, none is a deprecated alias (a deprecation.PluginRenameClass
# with a removal_date), and none is a substring of another plugin's name
# (Volatility selects a plugin by substring match, volargparse.py). Malware
# plugins use the windows.malware.* paths, first released in Volatility 3 2.26.2
# (2.26.0 does not have them); the old windows.malfind / windows.ldrmodules names
# are deprecated aliases whose removal date (2026-06-07) has passed. An installed
# Volatility without one of these names fails with an "unknown_plugin" error.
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

# A global option, so it is placed before the plugin name. Without it, Volatility
# 3 downloads the PDB of a Windows kernel whose symbol table is not installed from
# Microsoft's symbol server (constants.SYMBOL_SERVER_URL), converts it and stores
# it in its own symbols directory, and fetches a remote ISF index
# (constants.REMOTE_ISF_URL): network access, and files outside the case and the
# audit log. With it, a missing symbol table fails the run (see _vol_failure).
VOL_OFFLINE = "--offline"

# How Volatility 3 reports why a run failed. Each pattern is anchored at the start
# of a line of the stream Volatility writes it to, so text from the evidence in
# a plugin's rows (which start with '{') cannot imitate it.
# A plugin name it does not have is an argparse error on stderr (exit 2) from
# volargparse.HelpfulSubparserAction; the message goes on to list every plugin
# name, so it is never quoted whole.
_UNKNOWN_PLUGIN = re.compile(r"^\S+: error: .*?(?:invalid choice (\S+) \(choose from"
                             r"|plugin (\S+) matches multiple plugins)", re.M)
_UNRECOGNIZED_ARGS = re.compile(r"^\S+: error: unrecognized arguments: (.*)$", re.M)
# Requirements the automagic could not satisfy: CommandLine.process_unsatisfied_exceptions
# prints them to stdout, then exits 1 with "Unable to validate the plugin
# requirements: [<config paths>]" on stderr.
_SYMBOLS_UNSATISFIED_STDOUT = re.compile(r"^(?:A symbol table requirement was not fulfilled"
                                         r"|Unsatisfied requirement \S*symbol_table_name:)", re.M)
_SYMBOLS_UNSATISFIED_STDERR = re.compile(
    r"^Unable to validate the plugin requirements: \[[^\]\n]*symbol_table_name", re.M)
_LAYER_UNSATISFIED_STDOUT = re.compile(r"^A translation layer requirement was not fulfilled", re.M)
# exceptions.OfflineException, logged on stderr as "Automagic exception occurred: ..."
# (plugins.construct_plugin) when the kernel's PDB was identified but its symbol
# table would have had to be downloaded. timeliner logs it too, but exits 0 having
# skipped every sub-plugin that needed it.
_OFFLINE_REFUSED = re.compile(r"^WARNING\s+\S+\s*: Automagic exception occurred: .*"
                              r"Volatility 3 is offline: unable to access", re.M)

# Where Volatility 3 looks for symbol tables (constants.SYMBOL_BASEPATHS): in every
# release, volatility3/symbols and volatility3/framework/symbols inside the
# installed package; from 2.28.0 also <cache>/symbols ($XDG_CACHE_HOME/volatility3,
# by default ~/.cache/volatility3). 2.26.2 and 2.27.0 do not search the cache.
SYMBOLS_HELP = (
    "Volatility 3 runs with --offline here, so it does not download symbol tables. Install the "
    "Windows symbol pack (windows.zip, listed under 'Symbol Tables' in the Volatility 3 README) "
    "in the symbols folder of the Volatility 3 installation (volatility3/symbols, inside the "
    "installed volatility3 package; writing there may need administrator rights). Volatility 3 "
    "2.28.0 and later also search the symbols folder of their cache directory "
    "($XDG_CACHE_HOME/volatility3/symbols, by default ~/.cache/volatility3/symbols); 2.26.2 and "
    "2.27.0 do not. The first run after adding the pack rebuilds Volatility's symbol cache and "
    "takes longer. Use 'banners' to identify the kernel build; it needs no symbol table.")

# Volatility's console log lines on stderr (cli/__init__.py formats them as
# "%(levelname)-8s %(name)-12s: %(message)s", at WARNING and above by default).
# A plugin that cannot do part of its work can log an ERROR and still exit 0:
# windows.netstat, for one, logs "Unable to locate symbols for the memory image's
# tcpip module" and yields nothing when the tcpip.pdb symbol table is missing,
# which --offline makes likely. Anchored at the start of a line, like the
# patterns above.
_VOL_LOG_LINE = re.compile(r"^(WARNING|ERROR|CRITICAL)\s+(\S+?)\s*: (.*)$", re.M)
# timeliner catches an exception raised by a sub-plugin while it runs, logs it
# at INFO only (timeliner.py, 2.26.2 to 2.28.2) and goes on, keeping whatever
# rows the sub-plugin produced before it failed. timeliner therefore runs with
# -v (console level INFO) so these lines reach stderr.
_TIMELINER_PLUGIN_FAILED = re.compile(
    r"^INFO\s+\S*timeliner\s*: Exception occurred running plugin: (\w+): (.*)$", re.M)
_SYMBOLS_MESSAGE = re.compile(r"Unable to locate symbols|Volatility 3 is offline|OfflineException")
# How many distinct Volatility log messages a response quotes, and how much of each.
_MAX_VOL_MESSAGES = 20
_MAX_VOL_MESSAGE_CHARS = 300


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


def _symbols_unavailable(stdout: str, stderr: str) -> bool:
    """True if Volatility reported that it had no symbol table for the image."""
    return bool(_OFFLINE_REFUSED.search(stderr) or _SYMBOLS_UNSATISFIED_STDERR.search(stderr)
                or _SYMBOLS_UNSATISFIED_STDOUT.search(stdout))


def _vol_messages(stderr: str) -> list[dict[str, Any]]:
    """Volatility's WARNING, ERROR and CRITICAL log lines from ``stderr``, each
    distinct (level, logger, message) once with a count, in order of first
    appearance; at most _MAX_VOL_MESSAGES, each message cut to
    _MAX_VOL_MESSAGE_CHARS."""
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for level, name, message in _VOL_LOG_LINE.findall(stderr):
        key = (level, name, message.strip()[:_MAX_VOL_MESSAGE_CHARS])
        if key in seen:
            seen[key]["count"] += 1
        elif len(seen) < _MAX_VOL_MESSAGES:
            seen[key] = {"level": level, "logger": name, "message": key[2], "count": 1}
    return list(seen.values())


def _plugin_of_logger(name: str) -> str:
    """'volatility3.plugins.windows.netstat' -> 'windows.netstat'."""
    for prefix in ("volatility3.plugins.", "volatility3.framework.plugins."):
        if name.startswith(prefix) and len(name) > len(prefix):
            return name[len(prefix):]
    return name


def _without_info_lines(stderr: str) -> str:
    """stderr without Volatility's INFO and DEBUG log lines (timeliner runs with -v)."""
    return "\n".join(line for line in stderr.splitlines()
                     if not re.match(r"(?:INFO|DEBUG)\s+\S+\s*: ", line))


def _vol_failure(result: dict[str, Any], what: str) -> tuple[str, str]:
    """``(error_kind, message)`` for a Volatility run that exited non-zero.

    error_kind is one of unknown_plugin, rejected_arguments, symbols_unavailable,
    memory_layer_unavailable or volatility_failed. Volatility prints the
    unsatisfied requirements to stdout and the reason for other failures to
    stderr, so both are read.
    """
    stdout = result.get("stdout") or ""
    stderr = _without_info_lines(result.get("stderr") or "")
    exit_code = result["exit_code"]
    unknown = _UNKNOWN_PLUGIN.search(stderr)
    if unknown:
        name = unknown[1] or unknown[2]
        return "unknown_plugin", (
            f"{what} failed (exit {exit_code}): the installed Volatility 3 has no plugin named "
            f"'{name}'. VALKYRIE uses the plugin names of Volatility 3 2.26.2 and later (malfind and "
            "ldrmodules are windows.malware.*); update Volatility 3. A plugin whose Python "
            "dependencies are missing is not loaded, and is reported the same way.")
    rejected = _UNRECOGNIZED_ARGS.search(stderr)
    if rejected:
        return "rejected_arguments", (
            f"{what} failed (exit {exit_code}): Volatility 3 rejected the arguments "
            f"{rejected[1].strip()[:300]}. VALKYRIE needs Volatility 3 2.26.2 or later.")
    symbols_missing = _symbols_unavailable(stdout, stderr)
    layer_failed = bool(_LAYER_UNSATISFIED_STDOUT.search(stdout))
    # A refused download means Volatility identified the kernel's PDB, so the
    # image was readable even if the layer requirement is also listed.
    if _OFFLINE_REFUSED.search(stderr) or (symbols_missing and not layer_failed):
        return "symbols_unavailable", (
            f"{what} failed (exit {exit_code}): Volatility 3 has no symbol table for this memory "
            f"image's kernel, so the plugin could not run. {SYMBOLS_HELP}")
    if layer_failed:
        return "memory_layer_unavailable", (
            f"{what} failed (exit {exit_code}): Volatility 3 could not build a memory layer from "
            "this file (a translation layer requirement was not fulfilled"
            + (", nor a symbol table requirement" if symbols_missing else "")
            + "): it is not a Windows memory image Volatility recognises, it is incomplete, or it "
            "needs a symbol table that is not installed. The allowlisted plugins are Windows "
            f"plugins. stdout: {stdout.strip()[-500:]}")
    details = [f"stderr: {stderr.strip()[-1000:]}" if stderr.strip() else "",
               f"stdout: {stdout.strip()[-500:]}" if stdout.strip() else ""]
    return "volatility_failed", (f"{what} failed (exit {exit_code})"
                                 + (": " + "; ".join(d for d in details if d) if any(details) else ""))


def _failure_response(tool_name: str, dump_path: str, result: dict[str, Any],
                      error_kind: str, error: str) -> dict[str, Any]:
    """The error envelope for a failed run, with ``error_kind`` added."""
    response = build_tool_response(
        tool_name=tool_name,
        data=None,
        evidence_file=dump_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
        error=error,
    )
    response["error_kind"] = error_kind
    return response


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
    # --offline: never download symbol tables (VOL_OFFLINE). -v for timeliner
    # only: it logs a sub-plugin that failed at INFO (_TIMELINER_PLUGIN_FAILED).
    # Global options all go before the plugin name.
    verbosity = ["-v"] if plugin == "timeliner" else []
    args = ["-q", *verbosity, "-r", "jsonl", VOL_OFFLINE, "-o", scratch_dir, "-f", dump_path, vol_plugin]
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
        kind, message = _vol_failure(result, f"Volatility {plugin} ({vol_plugin})")
        if leftovers:
            message += f" [Volatility wrote files to {scratch_dir}, which was kept: {', '.join(leftovers)}]"
        return _failure_response("analyze_memory", dump_path, result, kind, message)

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

    # timeliner exits 0 after skipping every sub-plugin that needed the kernel
    # symbol table it could not download; only its stderr says so.
    stderr = result.get("stderr") or ""
    timeliner_skipped = plugin == "timeliner" and bool(_OFFLINE_REFUSED.search(stderr))
    if timeliner_skipped and not rows:
        return _failure_response(
            "analyze_memory", dump_path, result, "symbols_unavailable",
            "Volatility timeliner (timeliner.Timeliner) returned no rows because Volatility 3 has no "
            "symbol table for this memory image's kernel: every sub-plugin that needs it was skipped. "
            f"This is not an empty timeline. {SYMBOLS_HELP}")

    row_data = truncate_rows(rows)
    warnings = []
    # A run that exits 0 can still have lost results: every WARNING, ERROR or
    # CRITICAL line Volatility logged is returned, and errors are warnings.
    messages = _vol_messages(stderr)
    # The refused kernel-symbol download is explained by the warning below.
    unexplained = [m for m in messages
                   if not (timeliner_skipped and m["level"] == "WARNING"
                           and m["message"].startswith("Automagic exception occurred: ")
                           and "Volatility 3 is offline" in m["message"])]
    if timeliner_skipped:
        warnings.append(
            "timeliner skipped the sub-plugins that needed a symbol table Volatility 3 does not have, "
            "so this timeline is incomplete. " + SYMBOLS_HELP)
    if plugin == "timeliner":
        failed = [f"{_plugin_of_logger(m['logger'])}: {m['message']}"
                  for m in unexplained if m["level"] != "WARNING"]
        failed += [f"{name}: {why.strip()[:_MAX_VOL_MESSAGE_CHARS]}"
                   for name, why in _TIMELINER_PLUGIN_FAILED.findall(stderr)]
        if failed:
            text = ("timeliner is incomplete: these sub-plugins failed, and their events are missing "
                    "from this timeline in whole or in part: " + "; ".join(failed[:_MAX_VOL_MESSAGES]) + ".")
            if any("tcpip" in f for f in failed):
                text += (" windows.netstat needs the symbol table of the image's tcpip.sys driver "
                         "(tcpip.pdb), which Volatility 3 does not download with --offline: run the "
                         "netscan plugin for network connections; it does not need that table.")
            if any(_SYMBOLS_MESSAGE.search(f) for f in failed) and not timeliner_skipped:
                text += " " + SYMBOLS_HELP
            warnings.append(text)
    elif any(m["level"] != "WARNING" for m in unexplained):
        warnings.append(
            "Volatility logged errors during this run although it exited successfully, so these "
            "results may be incomplete; see volatility_messages.")
    if any(m["level"] == "WARNING" for m in unexplained):
        warnings.append("Volatility logged warnings during this run; see volatility_messages.")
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
    if messages:
        data["volatility_messages"] = messages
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

# Tried in order by dump_process_memory (checked against Volatility 3 2.28.2 like
# ALLOWED_PLUGINS; both take --pid and --dump).
DUMP_PLUGINS = ("windows.memmap.Memmap", "windows.pslist.PsList")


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
    # (fallback) writes the reconstructed executable image. The fallback is not
    # tried after a failure it would repeat: no symbol table, an image Volatility
    # cannot read, or arguments Volatility rejects.
    result = None
    kind = ""
    failures: list[str] = []
    for plugin in DUMP_PLUGINS:
        result = safe_subprocess(
            vol,
            ["-q", VOL_OFFLINE, "-f", dump_path, "-o", output_dir, plugin, "--pid", str(pid), "--dump"],
            timeout=VOL_TIMEOUT,
            tool_name=f"dump_process_memory:pid={pid}",
            case_dir=case_dir,
        )
        if result["exit_code"] == 0:
            break
        kind, message = _vol_failure(result, f"Process dump ({plugin}, pid {pid}) [{result['execution_id']}]")
        failures.append(message)
        if kind in ("symbols_unavailable", "memory_layer_unavailable", "rejected_arguments"):
            break

    if result["exit_code"] != 0:
        return _failure_response("dump_process_memory", dump_path, result, kind, " | ".join(failures))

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
    notes = []
    if not dumped_files:
        notes.append("Volatility exited successfully but wrote no files (process may be paged out or exited).")
    elif total_size > DUMP_SIZE_WARNING_BYTES:
        notes.append(f"Dump is {total_size // (1024 * 1024)} MB; check free disk space before dumping more processes.")
    messages = _vol_messages(result.get("stderr") or "")
    if messages:
        data["volatility_messages"] = messages
        if any(m["level"] != "WARNING" for m in messages):
            notes.append("Volatility logged errors during this run although it exited successfully, so "
                         "the dump may be incomplete; see volatility_messages.")
        else:
            notes.append("Volatility logged warnings during this run; see volatility_messages.")
    if notes:
        data["warning"] = " ".join(notes)

    return build_tool_response(
        tool_name="dump_process_memory",
        data=data,
        evidence_file=dump_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )
