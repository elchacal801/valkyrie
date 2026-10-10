"""
VALKYRIE MCP Server — Common Parsing Utilities

Shared infrastructure for all tool modules:
- safe_subprocess: Execute forensic tools with shell=False, denylist checks, and audit logging
- parse_csv_output: Parse CSV/TSV tool output into structured dicts
- truncate_output: Cap large result sets with summary statistics
- compute_sha256: Hash tool output for audit trail integrity
- verify_audit_log: Check the hash chain of a case's logs/tool-execution.jsonl
"""

import fcntl
import hashlib
import itertools
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import denylist

logger = logging.getLogger("valkyrie.common")

# --- Execution identity -----------------------------------------------------
# Every subprocess execution gets a unique, human-readable, sortable ID so that
# any finding can be traced back to the exact tool-execution.jsonl line that
# produced its evidence. The per-process session token keeps IDs unique even if
# the server restarts mid-investigation and appends to the same case audit log.
_SESSION_TOKEN = uuid.uuid4().hex[:6]
_exec_counter = itertools.count(1)


def _next_execution_id() -> str:
    return f"EXEC-{_SESSION_TOKEN}-{next(_exec_counter):04d}"

# Maximum rows to return from tools that produce tabular output. Only the
# truncated view goes back to the LLM; when a case directory is set, the raw
# output whose SHA-256 is in the audit log is kept so the hash can be re-verified
# later: under logs/raw/<execution_id>.out, or, for output streamed to a file
# (safe_subprocess(stdout_path=...), e.g. extract_file), in that file, whose
# path is recorded in the audit entry.
MAX_OUTPUT_ROWS = 500

# Maximum raw output size (bytes) kept from a subprocess whose stdout is
# captured in memory. Output beyond this is discarded and the result is flagged
# as truncated. (subprocess.run buffers the full output first, so this bounds
# what is kept, not peak memory.) Output streamed with stdout_path has no cap.
MAX_RAW_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MB

# How much of a streamed run's stderr is read back (stderr goes to a temporary
# file so a chatty tool can never block on a full pipe).
MAX_STDERR_BYTES = 1024 * 1024

# Default subprocess timeout in seconds.
DEFAULT_TIMEOUT = 300  # 5 minutes


# The case audit log: one JSON object per line, hash-chained (see _append_audit_entry).
AUDIT_LOG_NAME = "tool-execution.jsonl"
GENESIS_HASH = "0" * 64
_TAIL_CHUNK = 64 * 1024  # bytes read per step while looking for the log's last line


class ToolExecutionError(Exception):
    """Raised when a forensic tool fails to execute.

    ``execution_id`` is set when the failed run was written to the audit log.
    """

    def __init__(self, tool: str, reason: str, exit_code: int | None = None,
                 execution_id: str | None = None):
        self.tool = tool
        self.reason = reason
        self.exit_code = exit_code
        self.execution_id = execution_id
        super().__init__(f"{tool}: {reason}")


# An unquoted $*, ${*}, $@ or ${@} in a wrapper script re-splits its arguments at
# whitespace (and expands glob characters in them), e.g. SIFT's EZ Tools wrappers
# such as /usr/local/bin/RECmd and /usr/local/bin/MFTECmd:
# 'dotnet /opt/zimmermantools/<Tool>.dll ${*}' (sift-saltstack sift/scripts/zimmerman.sls).
_RESPLITTING_WRAPPER = re.compile(r'(?<!")\$(\{[*@]\}|[*@])')


def resplitting_wrapper(binary: str) -> str | None:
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


def compute_sha256(data: str | bytes) -> str:
    """Compute SHA256 hex digest of data."""
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()


def safe_subprocess(
    binary: str,
    args: list[str],
    *,
    timeout: int = DEFAULT_TIMEOUT,
    case_dir: str | None = None,
    tool_name: str = "",
    env: dict[str, str] | None = None,
    capture_bytes: bool = False,
    stdout_path: str | None = None,
) -> dict[str, Any]:
    """Execute a forensic tool safely with denylist enforcement and audit logging.

    All subprocess calls in the MCP server MUST go through this function.

    Args:
        binary: The executable to run (e.g., "mmls", "vol.py").
        args: List of arguments (NOT a shell string).
        timeout: Maximum execution time in seconds.
        case_dir: Path to the active case directory for audit logging.
        tool_name: Logical tool name for audit trail (e.g., "get_partition_layout").
        env: Optional environment variable overrides (merged with os.environ).
        capture_bytes: If True, include the raw, undecoded stdout bytes in the
            result under "stdout_bytes" (still capped at MAX_RAW_OUTPUT_BYTES).
        stdout_path: Stream stdout straight to this file instead of capturing
            it: no size cap and no in-memory copy. The SHA-256 is computed over
            the written file, and the audit entry records it with the file's
            path. The file is created only if the tool exits 0: output goes to
            a temporary file in the same directory that is renamed into place,
            so a failed or timed-out run never leaves a partial file. An
            existing file is never overwritten, and paths inside a registered
            evidence directory are refused.

    Returns:
        Dict with keys: stdout, stderr, exit_code, sha256, duration_seconds,
        truncated, execution_id (and stdout_bytes when capture_bytes=True).
        With stdout_path, stdout is "" and the dict also has output_path (the
        written file, or None if the run failed) and output_size.

    Raises:
        ToolExecutionError: If the denylist blocks the call; if the binary
            is missing or not executable or the run times out (these runs are
            written to the audit log with exit_code null, and the error's
            execution_id names the entry); or if the audit entry cannot be
            written.
    """
    # --- Denylist enforcement ---
    block_reason = denylist.check_binary(binary)
    if block_reason:
        raise ToolExecutionError(binary, block_reason)

    block_reason = denylist.check_arguments(binary, args)
    if block_reason:
        raise ToolExecutionError(binary, block_reason)

    # --- Build the command ---
    cmd = [binary] + args

    # --- Build subprocess environment ---
    run_env = None
    if env:
        run_env = {**os.environ, **env}

    if stdout_path is not None:
        if capture_bytes:
            raise ValueError("capture_bytes and stdout_path are mutually exclusive")
        return _run_streamed(
            binary, cmd, stdout_path,
            timeout=timeout, run_env=run_env, case_dir=case_dir, tool_name=tool_name,
        )

    # --- Execute with shell=False ---
    start_time = time.monotonic()
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            stdin=subprocess.DEVNULL,  # never inherit the MCP stdio pipe (JSON-RPC)
            shell=False,  # CRITICAL: Never use shell=True
            timeout=timeout,
            text=False,  # Capture as bytes to handle binary output
            env=run_env,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise _failed_run(binary, cmd, e, timeout=timeout, start_time=start_time,
                          case_dir=case_dir, tool_name=tool_name)

    duration = time.monotonic() - start_time

    # --- Decode output ---
    stdout_bytes = result.stdout[:MAX_RAW_OUTPUT_BYTES]
    truncated = len(result.stdout) > MAX_RAW_OUTPUT_BYTES

    try:
        stdout = stdout_bytes.decode("utf-8", errors="replace")
    except Exception:
        stdout = stdout_bytes.decode("latin-1", errors="replace")

    try:
        stderr = result.stderr.decode("utf-8", errors="replace")
    except Exception:
        stderr = result.stderr.decode("latin-1", errors="replace")

    # --- Compute integrity hash ---
    # Always hash the raw bytes: they are what is persisted under logs/raw/, and
    # lossy text decoding would make the hash unverifiable.
    output_hash = compute_sha256(stdout_bytes)

    execution_id = _next_execution_id()

    # --- Audit logging ---
    if case_dir:
        raw_error = _persist_raw_output(case_dir, execution_id, stdout_bytes)
        _write_audit_entry(
            case_dir=case_dir,
            execution_id=execution_id,
            tool_name=tool_name or binary,
            command=cmd,
            exit_code=result.returncode,
            output_sha256=output_hash,
            output_length=len(stdout_bytes),
            duration_seconds=round(duration, 3),
            truncated=truncated,
            extra={"raw_output_error": raw_error} if raw_error else None,
        )

    response = {
        "execution_id": execution_id,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": result.returncode,
        "sha256": output_hash,
        "duration_seconds": round(duration, 3),
        "truncated": truncated,
    }
    if capture_bytes:
        response["stdout_bytes"] = stdout_bytes
    return response


def _failed_run(
    binary: str,
    cmd: list[str],
    exc: BaseException,
    *,
    timeout: int,
    start_time: float,
    case_dir: str | None,
    tool_name: str,
    extra: dict[str, Any] | None = None,
) -> ToolExecutionError:
    """Audit-log a run that produced no exit code (binary missing or not
    executable, or timed out) and return the error to raise. The entry has
    ``exit_code: null``, ``output_sha256: null`` and ``error``; any partial
    output is discarded."""
    duration = time.monotonic() - start_time
    if isinstance(exc, subprocess.TimeoutExpired):
        reason = f"Execution timed out after {timeout} seconds"
    elif isinstance(exc, FileNotFoundError):
        reason = f"Binary not found: '{binary}'. Is it installed on this SIFT Workstation?"
    else:
        reason = f"Could not execute '{binary}': {exc}"
    if not case_dir:  # nothing is logged, so there is no execution_id to cite
        return ToolExecutionError(binary, reason)
    execution_id = _next_execution_id()
    try:
        _write_audit_entry(
            case_dir=case_dir,
            execution_id=execution_id,
            tool_name=tool_name or binary,
            command=cmd,
            exit_code=None,
            output_sha256=None,
            output_length=0,
            duration_seconds=round(duration, 3),
            truncated=False,
            extra={"error": reason, **(extra or {})},
        )
    except ToolExecutionError as e:
        return ToolExecutionError(binary, f"{reason}; also, {e.reason}")
    return ToolExecutionError(binary, reason, execution_id=execution_id)


def _run_streamed(
    binary: str,
    cmd: list[str],
    stdout_path: str,
    *,
    timeout: int,
    run_env: dict[str, str] | None,
    case_dir: str | None,
    tool_name: str,
) -> dict[str, Any]:
    """safe_subprocess(stdout_path=...): stream stdout to a file (see there)."""
    final_path = os.path.abspath(stdout_path)
    out_dir = os.path.dirname(final_path)
    for path in (out_dir, final_path):
        block_reason = denylist.check_write_path(path)
        if block_reason:
            raise ToolExecutionError(binary, block_reason)
    if os.path.lexists(final_path):
        raise ToolExecutionError(
            binary, f"Output file already exists: '{final_path}'; refusing to overwrite it")

    tmp_path = os.path.join(out_dir, f".valkyrie-{uuid.uuid4().hex}.partial")
    try:
        out_file = open(tmp_path, "xb")  # "x": O_EXCL, so never through a planted symlink
    except OSError as e:
        raise ToolExecutionError(binary, f"Cannot create output file in '{out_dir}': {e}")

    kept = False
    failure: BaseException | None = None
    try:
        with out_file, tempfile.TemporaryFile() as err_file:
            start_time = time.monotonic()
            try:
                result = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,  # never inherit the MCP stdio pipe (JSON-RPC)
                    stdout=out_file,
                    stderr=err_file,
                    shell=False,  # CRITICAL: Never use shell=True
                    timeout=timeout,
                    env=run_env,
                )
            except (OSError, subprocess.TimeoutExpired) as e:
                failure = e
            else:
                duration = time.monotonic() - start_time
                err_file.seek(0)
                stderr_bytes = err_file.read(MAX_STDERR_BYTES)

        if failure is None:
            output_hash, output_size = _sha256_and_size(tmp_path)
            if result.returncode == 0:
                _publish_without_overwrite(tmp_path, final_path, binary)
                kept = True
    finally:
        if not kept:
            try:
                os.remove(tmp_path)
            except FileNotFoundError:
                pass
            except OSError as e:
                logger.warning("Could not remove partial output %s: %s", tmp_path, e)

    if failure is not None:
        raise _failed_run(binary, cmd, failure, timeout=timeout, start_time=start_time,
                          case_dir=case_dir, tool_name=tool_name,
                          extra={"output_path": None, "output_discarded": "partial output deleted"})

    stderr = stderr_bytes.decode("utf-8", errors="replace")
    execution_id = _next_execution_id()
    output_record: dict[str, Any] = {"output_path": os.path.realpath(final_path) if kept else None}
    if not kept:
        output_record["output_discarded"] = f"exit code {result.returncode}: partial output deleted"

    if case_dir:
        try:
            _write_audit_entry(
                case_dir=case_dir,
                execution_id=execution_id,
                tool_name=tool_name or binary,
                command=cmd,
                exit_code=result.returncode,
                output_sha256=output_hash,
                output_length=output_size,
                duration_seconds=round(duration, 3),
                truncated=False,
                extra=output_record,
            )
        except ToolExecutionError:
            if kept:  # never leave an artifact that the audit log does not record
                os.remove(final_path)
            raise

    return {
        "execution_id": execution_id,
        "stdout": "",
        "stderr": stderr,
        "exit_code": result.returncode,
        "sha256": output_hash,
        "duration_seconds": round(duration, 3),
        "truncated": False,
        "output_path": output_record["output_path"],
        "output_size": output_size,
    }


def _sha256_and_size(path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _publish_without_overwrite(tmp_path: str, final_path: str, binary: str) -> None:
    """Move a finished temporary file to its final name, never replacing a file
    that appeared there in the meantime (a hard link fails if the name exists)."""
    try:
        os.link(tmp_path, final_path)
    except FileExistsError:
        raise ToolExecutionError(
            binary, f"Output file already exists: '{final_path}'; refusing to overwrite it")
    except OSError:
        # Filesystem without hard links: fall back to a checked rename.
        if os.path.lexists(final_path):
            raise ToolExecutionError(
                binary, f"Output file already exists: '{final_path}'; refusing to overwrite it")
        os.rename(tmp_path, final_path)
        return
    try:
        os.remove(tmp_path)
    except OSError as e:
        logger.warning("Could not remove temporary link %s: %s", tmp_path, e)


def _open_case_file(path: Path, flags: int) -> int:
    """Open a file under the case directory for writing: never inside a
    registered evidence directory, never through a symlink, and never through
    a hard link (a second name for, e.g., an evidence file)."""
    block = denylist.check_write_path(str(path))
    if block:
        raise OSError(block)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, flags | os.O_CREAT | os.O_NOFOLLOW, 0o666)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise OSError(f"{path} is not a regular file with a single link (links: {st.st_nlink}); "
                      "refusing to write through it")
    return fd


def _persist_raw_output(case_dir: str, execution_id: str, data: bytes) -> str | None:
    """Keep the exact stdout bytes whose SHA-256 is recorded in the audit log.

    Returns None, or why the copy could not be kept (recorded in the audit entry
    as ``raw_output_error``).
    """
    try:
        fd = _open_case_file(Path(case_dir) / "logs" / "raw" / f"{execution_id}.out",
                             os.O_WRONLY | os.O_EXCL)
        with open(fd, "wb") as f:
            f.write(data)
    except OSError as e:
        logger.warning("Failed to persist raw output for %s: %s", execution_id, e)
        return f"raw output not kept: {e}"
    return None


def _canonical(value: Any) -> str:
    """The text an entry's hash covers (same scheme as .claude/hooks/post_tool_use.py)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    return compute_sha256(prev_hash + _canonical(body))


def _last_line(handle) -> bytes:
    """The last non-blank line of a binary file, stripped (b"" if none). Reads
    backwards until a newline precedes it, so a line of any length is whole."""
    pos = handle.seek(0, os.SEEK_END)
    chunks: list[bytes] = []
    while pos > 0:
        step = min(_TAIL_CHUNK, pos)
        pos -= step
        handle.seek(pos)
        data = handle.read(step)
        if not chunks:
            data = data.rstrip()  # trailing newline / blank lines
            if not data:
                continue
        cut = data.rfind(b"\n")
        if cut != -1:
            chunks.append(data[cut + 1:])
            break
        chunks.append(data)
    return b"".join(reversed(chunks)).strip()


def _last_entry_hash(handle) -> str:
    line = _last_line(handle)
    if not line:
        return GENESIS_HASH
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        entry = None
    if isinstance(entry, dict) and isinstance(entry.get("entry_hash"), str):
        return entry["entry_hash"]
    # Not a chained entry (a torn write, or edited): chain onto its raw bytes so
    # logging continues; verify_audit_log reports the line.
    return hashlib.sha256(line).hexdigest()


def _append_audit_entry(log_file: Path, entry: dict[str, Any]) -> None:
    """Append ``entry`` with ``prev_hash`` (the previous line's ``entry_hash``, or
    GENESIS_HASH) and ``entry_hash`` = sha256(prev_hash + canonical JSON of the
    other fields). The line is ASCII-only JSON, appended in binary mode under an
    exclusive flock so concurrent writers (several server processes, one case)
    cannot interleave or fork the chain."""
    with open(_open_case_file(log_file, os.O_RDWR | os.O_APPEND), "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            prev_hash = _last_entry_hash(handle)
            chained = {**entry, "prev_hash": prev_hash, "entry_hash": _entry_hash(prev_hash, entry)}
            line = json.dumps(chained, ensure_ascii=True, default=str).encode("ascii") + b"\n"
            size = handle.seek(0, os.SEEK_END)
            if size:
                handle.seek(size - 1)
                if handle.read(1) != b"\n":
                    line = b"\n" + line  # never glue an entry onto a torn last line
            handle.write(line)  # O_APPEND: always at the end
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _write_audit_entry(
    *,
    case_dir: str,
    execution_id: str,
    tool_name: str,
    command: list[str],
    exit_code: int | None,
    output_sha256: str | None,
    output_length: int,
    duration_seconds: float,
    truncated: bool,
    extra: dict[str, Any] | None = None,
) -> None:
    """Append a hash-chained entry to the case's logs/tool-execution.jsonl.

    ``extra`` adds fields, e.g. ``output_path`` for output streamed to a file.
    Raises ToolExecutionError if the entry cannot be written (e.g. the log is a
    symlink or inside the evidence directory): a result whose execution_id is
    not in the audit log must not be returned as if it were.
    """
    entry = {
        "execution_id": execution_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool_name": tool_name,
        "command": command,
        "exit_code": exit_code,
        "output_sha256": output_sha256,
        "output_length": output_length,
        "duration_seconds": duration_seconds,
        "truncated": truncated,
    }
    if extra:
        entry.update(extra)
    log_file = Path(case_dir) / "logs" / AUDIT_LOG_NAME
    try:
        _append_audit_entry(log_file, entry)
    except OSError as e:
        raise ToolExecutionError(
            tool_name, f"execution {execution_id} could not be recorded in the audit log {log_file} ({e}); "
                       "its result is withheld because it could not be cited")


def verify_audit_log(
    log_path: str, expect_head: tuple[int, str] | None = None,
) -> tuple[bool, int, str, str]:
    """Check the hash chain of a log written by _append_audit_entry.

    Returns ``(ok, entries_verified, message, head_hash)``. Detects an edited
    entry and an entry deleted or inserted before the last one, unless whoever
    changed the file also recomputed every later hash: the chain has no key.
    Entries removed from the end, or a regenerated file, are detected only
    against a head recorded elsewhere: ``expect_head=(count, hash)`` requires
    entry ``count`` to have that entry_hash. Malformed content is reported, never
    raised. The file is read as it stood once any append in progress finished.
    """
    prev, count = GENESIS_HASH, 0
    anchored = expect_head == (0, GENESIS_HASH)

    def failed(lineno: int, why: str) -> tuple[bool, int, str, str]:
        return False, count, f"line {lineno}: {why} ({count} entries verified before it)", prev

    with open(log_path, "rb") as handle:
        fcntl.flock(handle, fcntl.LOCK_SH)  # waits for an append in progress
        unread = os.fstat(handle.fileno()).st_size
        fcntl.flock(handle, fcntl.LOCK_UN)
        for lineno, raw in enumerate(handle, 1):  # binary: splits on b"\n" only
            if unread <= 0:
                break
            raw, unread = raw[:unread], unread - len(raw)
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError) as e:
                return failed(lineno, f"not valid JSON ({type(e).__name__})")
            if not isinstance(entry, dict):
                return failed(lineno, "not a JSON object")
            if "entry_hash" not in entry:
                return failed(lineno, "no entry_hash (written before the log was chained, or edited)")
            if entry.get("prev_hash") != prev:
                return failed(lineno, "prev_hash does not match the previous entry (entry deleted, "
                                      "inserted or reordered)")
            body = {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}
            if entry["entry_hash"] != _entry_hash(prev, body):
                return failed(lineno, "entry_hash mismatch (entry modified)")
            prev, count = entry["entry_hash"], count + 1
            if expect_head is not None and count == expect_head[0]:
                if prev != expect_head[1]:
                    return (False, count, f"line {lineno}: entry {count} does not have the recorded "
                                          f"head hash {expect_head[1]}: entries 1..{count} were changed", prev)
                anchored = True
    if expect_head is not None and not anchored:
        if expect_head[0] == 0:
            return False, count, f"a recorded head for 0 entries must be {GENESIS_HASH}", prev
        return (False, count, f"the log has {count} entries but the recorded head is entry "
                              f"{expect_head[0]}: entries were removed from the end", prev)
    return True, count, "chain intact", prev


def record_in_process_execution(
    *,
    case_dir: str | None,
    tool_name: str,
    command: list[str],
    output_text: str,
    duration_seconds: float = 0.0,
) -> tuple[str, str]:
    """Audit-log a tool that parsed evidence in-process (no subprocess) and mint a
    unique execution_id, so its findings are as traceable as subprocess-backed tools.

    With a case directory, the exact UTF-8 bytes that were hashed are kept under
    logs/raw/<execution_id>.out, like a subprocess's stdout, so the hash can be
    re-verified.

    Returns ``(execution_id, output_sha256)``.
    """
    execution_id = _next_execution_id()
    data = output_text.encode("utf-8", errors="replace")
    output_sha256 = compute_sha256(data)
    if case_dir:
        raw_error = _persist_raw_output(case_dir, execution_id, data)
        _write_audit_entry(
            case_dir=case_dir,
            execution_id=execution_id,
            tool_name=tool_name,
            command=command,
            exit_code=0,
            output_sha256=output_sha256,
            output_length=len(data),
            duration_seconds=duration_seconds,
            truncated=False,
            extra={"raw_output_error": raw_error} if raw_error else None,
        )
    return execution_id, output_sha256


def parse_csv_output(
    raw_output: str,
    *,
    delimiter: str = ",",
    has_header: bool = True,
    max_rows: int = MAX_OUTPUT_ROWS,
) -> dict[str, Any]:
    """Parse CSV/TSV tool output into a list of dicts.

    Returns:
        Dict with keys: rows (list of dicts), total_rows, truncated, columns.
    """
    import csv
    import io

    reader = csv.reader(io.StringIO(raw_output), delimiter=delimiter)
    rows_raw = list(reader)

    if not rows_raw:
        return {"rows": [], "total_rows": 0, "truncated": False, "columns": []}

    if has_header:
        columns = [c.strip() for c in rows_raw[0]]
        data_rows = rows_raw[1:]
    else:
        columns = [f"col_{i}" for i in range(len(rows_raw[0]))]
        data_rows = rows_raw

    total_rows = len(data_rows)
    truncated = total_rows > max_rows
    data_rows = data_rows[:max_rows]

    rows = []
    for row in data_rows:
        if len(row) >= len(columns):
            rows.append(dict(zip(columns, row[:len(columns)])))
        elif row:  # Skip truly empty rows
            padded = row + [""] * (len(columns) - len(row))
            rows.append(dict(zip(columns, padded)))

    return {
        "rows": rows,
        "total_rows": total_rows,
        "truncated": truncated,
        "columns": columns,
    }


def parse_line_output(
    raw_output: str,
    *,
    max_rows: int = MAX_OUTPUT_ROWS,
) -> dict[str, Any]:
    """Parse newline-separated tool output into a list of strings.

    Returns:
        Dict with keys: lines, total_lines, truncated.
    """
    lines = [line for line in raw_output.splitlines() if line.strip()]
    total = len(lines)
    truncated = total > max_rows

    return {
        "lines": lines[:max_rows],
        "total_lines": total,
        "truncated": truncated,
    }


def truncate_rows(
    rows: list[dict[str, Any]],
    max_rows: int = MAX_OUTPUT_ROWS,
) -> dict[str, Any]:
    """Truncate a list of parsed rows with summary statistics.

    Returns:
        Dict with keys: rows, total_rows, truncated, summary.
    """
    total = len(rows)
    truncated = total > max_rows

    result = {
        "rows": rows[:max_rows],
        "total_rows": total,
        "truncated": truncated,
    }

    if truncated:
        result["summary"] = (
            f"Showing {max_rows} of {total} rows. "
            f"Use date/path filters to narrow results."
        )

    return result


def build_tool_response(
    *,
    tool_name: str,
    data: Any,
    evidence_file: str = "",
    output_sha256: str = "",
    duration_seconds: float = 0.0,
    execution_id: str = "",
    error: str | None = None,
) -> dict[str, Any]:
    """Build a standardized MCP tool response envelope.

    Every tool response includes metadata for audit trail traceability. The
    ``execution_id`` ties the response to a specific tool-execution.jsonl line so
    that any downstream finding can cite the exact execution that produced it.
    """
    response = {
        "tool": tool_name,
        "execution_id": execution_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "evidence_file": evidence_file,
        "output_sha256": output_sha256,
        "duration_seconds": duration_seconds,
    }

    if error:
        response["status"] = "error"
        response["error"] = error
        response["data"] = None
    else:
        response["status"] = "success"
        response["data"] = data

    return response
