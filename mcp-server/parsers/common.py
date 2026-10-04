"""
VALKYRIE MCP Server — Common Parsing Utilities

Shared infrastructure for all tool modules:
- safe_subprocess: Execute forensic tools with shell=False, denylist checks, and audit logging
- parse_csv_output: Parse CSV/TSV tool output into structured dicts
- truncate_output: Cap large result sets with summary statistics
- compute_sha256: Hash tool output for audit trail integrity
"""

import hashlib
import itertools
import json
import logging
import os
import subprocess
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
# produced its evidence (a core FIND EVIL! judging requirement). The per-process
# session token keeps IDs unique even if the server restarts mid-investigation
# and appends to the same case audit log.
_SESSION_TOKEN = uuid.uuid4().hex[:6]
_exec_counter = itertools.count(1)


def _next_execution_id() -> str:
    return f"EXEC-{_SESSION_TOKEN}-{next(_exec_counter):04d}"

# Maximum rows to return from tools that produce tabular output. Only the
# truncated view goes back to the LLM; when a case directory is set, the full
# raw stdout of every execution is kept under logs/raw/<execution_id>.out so the
# audit-log SHA-256 can be re-verified later.
MAX_OUTPUT_ROWS = 500

# Maximum raw output size (bytes) kept from a subprocess. Output beyond this is
# discarded and the result is flagged as truncated. (subprocess.run buffers the
# full output first, so this bounds what is kept, not peak memory.)
MAX_RAW_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MB

# Default subprocess timeout in seconds.
DEFAULT_TIMEOUT = 300  # 5 minutes


class ToolExecutionError(Exception):
    """Raised when a forensic tool fails to execute."""

    def __init__(self, tool: str, reason: str, exit_code: int | None = None):
        self.tool = tool
        self.reason = reason
        self.exit_code = exit_code
        super().__init__(f"{tool}: {reason}")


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
            result under "stdout_bytes". Required for binary-safe operations such
            as file extraction, where lossy UTF-8 decoding would corrupt content
            and invalidate the SHA256 of the extracted artifact.

    Returns:
        Dict with keys: stdout, stderr, exit_code, sha256, duration_seconds,
        truncated, execution_id (and stdout_bytes when capture_bytes=True).

    Raises:
        ToolExecutionError: If the binary is blocked or execution fails.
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
    except FileNotFoundError:
        raise ToolExecutionError(
            binary, f"Binary not found: '{binary}'. Is it installed on this SIFT Workstation?"
        )
    except subprocess.TimeoutExpired:
        raise ToolExecutionError(
            binary, f"Execution timed out after {timeout} seconds"
        )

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
    # Always hash the raw bytes: they are what is persisted (logs/raw/ or the
    # extracted file), and lossy text decoding would make the hash unverifiable.
    output_hash = compute_sha256(stdout_bytes)

    execution_id = _next_execution_id()

    # --- Audit logging ---
    if case_dir:
        if not capture_bytes:
            _persist_raw_output(case_dir, execution_id, stdout_bytes)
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


def _persist_raw_output(case_dir: str, execution_id: str, data: bytes) -> None:
    """Keep the exact stdout bytes whose SHA-256 is recorded in the audit log."""
    raw_dir = Path(case_dir) / "logs" / "raw"
    try:
        raw_dir.mkdir(parents=True, exist_ok=True)
        (raw_dir / f"{execution_id}.out").write_bytes(data)
    except OSError as e:
        logger.warning("Failed to persist raw output for %s: %s", execution_id, e)


def _write_audit_entry(
    *,
    case_dir: str,
    execution_id: str,
    tool_name: str,
    command: list[str],
    exit_code: int,
    output_sha256: str,
    output_length: int,
    duration_seconds: float,
    truncated: bool,
) -> None:
    """Append an audit entry to the case's tool-execution.jsonl."""
    log_dir = Path(case_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "tool-execution.jsonl"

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

    try:
        with open(log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as e:
        logger.warning("Failed to write audit entry: %s", e)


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

    Returns ``(execution_id, output_sha256)``.
    """
    execution_id = _next_execution_id()
    output_sha256 = compute_sha256(output_text)
    if case_dir:
        _write_audit_entry(
            case_dir=case_dir,
            execution_id=execution_id,
            tool_name=tool_name,
            command=command,
            exit_code=0,
            output_sha256=output_sha256,
            output_length=len(output_text),
            duration_seconds=duration_seconds,
            truncated=False,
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
