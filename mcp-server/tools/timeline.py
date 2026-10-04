"""
VALKYRIE MCP Server — Timeline Tools

Wraps timeline generation utilities:
- log2timeline.py + psort.py (Plaso): super timeline from disk images
- MFTECmd: MFT (Master File Table) parsing with MACB timestamps

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import csv
import os
import re
import shutil
from typing import Any

from parsers.common import (
    build_tool_response,
    safe_subprocess,
    MAX_OUTPUT_ROWS,
)


# log2timeline on a full disk image routinely takes hours.
PLASO_TIMEOUT = int(os.environ.get("VALKYRIE_PLASO_TIMEOUT", str(6 * 3600)))
PSORT_TIMEOUT = int(os.environ.get("VALKYRIE_PSORT_TIMEOUT", str(2 * 3600)))
MFT_TIMEOUT = int(os.environ.get("VALKYRIE_MFT_TIMEOUT", "1800"))


def _plaso_binary(name: str) -> str:
    """GIFT .deb installs use the ``.py`` names; pip installs drop the suffix."""
    for candidate in (f"{name}.py", name):
        if shutil.which(candidate):
            return candidate
    return f"{name}.py"  # let safe_subprocess report it as not found


def _valid_date(value: str | None) -> str | None:
    if value is None:
        return None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"Date filters must be YYYY-MM-DD, got {value!r}")
    return value


def generate_timeline(
    image_path: str,
    output_dir: str,
    start_date: str | None = None,
    end_date: str | None = None,
    filter_path: str | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Generate a super timeline using log2timeline/plaso.

    Two-step process:
    1. log2timeline: parse the source (disk image, directory or single file such
       as an .evtx) into a plaso storage file, unattended, all partitions/volumes.
    2. psort: export to CSV, with the date range applied as a psort event filter.
    The path filter is applied while streaming the CSV, before truncation.
    """
    if not os.path.exists(image_path):
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            error=f"Source not found: {image_path}",
        )
    try:
        start_date, end_date = _valid_date(start_date), _valid_date(end_date)
    except ValueError as e:
        return build_tool_response(tool_name="generate_timeline", data=None,
                                   evidence_file=image_path, error=str(e))

    from denylist import check_write_path
    block = check_write_path(output_dir)
    if block:
        return build_tool_response(tool_name="generate_timeline", data=None,
                                   evidence_file=image_path, error=block)

    os.makedirs(output_dir, exist_ok=True)
    plaso_file = os.path.join(output_dir, "timeline.plaso")
    csv_file = os.path.join(output_dir, "timeline.csv")

    # Step 1: Parse the source with log2timeline (reuse an existing storage file)
    total_duration = 0.0
    if not os.path.exists(plaso_file):
        result_l2t = safe_subprocess(
            _plaso_binary("log2timeline"),
            ["--unattended", "--status_view", "none", "--partitions", "all",
             "--volumes", "all", "--storage-file", plaso_file, image_path],
            timeout=PLASO_TIMEOUT,
            tool_name="generate_timeline:log2timeline",
            case_dir=case_dir,
        )
        total_duration += result_l2t["duration_seconds"]
        if result_l2t["exit_code"] != 0:
            return build_tool_response(
                tool_name="generate_timeline",
                data=None,
                evidence_file=image_path,
                output_sha256=result_l2t["sha256"],
                execution_id=result_l2t["execution_id"],
                duration_seconds=total_duration,
                error=f"log2timeline failed (exit {result_l2t['exit_code']}): {result_l2t['stderr'][-1000:]}",
            )

    # Step 2: Sort and export with psort, filtering by date inside plaso
    psort_args = ["--status_view", "none", "-o", "l2tcsv", "-w", csv_file, plaso_file]
    clauses = []
    if start_date:
        clauses.append(f"date >= '{start_date} 00:00:00'")
    if end_date:
        clauses.append(f"date <= '{end_date} 23:59:59'")
    if clauses:
        psort_args.append(" and ".join(clauses))
    if os.path.exists(csv_file):
        os.remove(csv_file)  # psort refuses to overwrite; this is our own derived output

    result_psort = safe_subprocess(
        _plaso_binary("psort"),
        psort_args,
        timeout=PSORT_TIMEOUT,
        tool_name="generate_timeline:psort",
        case_dir=case_dir,
    )
    total_duration += result_psort["duration_seconds"]

    if result_psort["exit_code"] != 0:
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            output_sha256=result_psort["sha256"],
            execution_id=result_psort["execution_id"],
            duration_seconds=total_duration,
            error=f"psort failed (exit {result_psort['exit_code']}): {result_psort['stderr'][-1000:]}",
        )

    try:
        streamed = _stream_csv(csv_file, path_filter=filter_path)
    except OSError as e:
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            error=f"Failed to read timeline CSV: {e}",
        )

    return build_tool_response(
        tool_name="generate_timeline",
        data={
            "entries": streamed["rows"],
            "total_entries": streamed["total_rows"],
            "matching_entries": streamed["matching_rows"],
            "truncated": streamed["truncated"],
            "columns": streamed["columns"],
            "csv_file": csv_file,
            "plaso_file": plaso_file,
            "date_filter": {"start": start_date, "end": end_date},
            "path_filter": filter_path,
        },
        evidence_file=image_path,
        output_sha256=result_psort["sha256"],
        execution_id=result_psort["execution_id"],
        duration_seconds=total_duration,
    )


def _stream_csv(
    csv_path: str,
    *,
    path_filter: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    max_rows: int = MAX_OUTPUT_ROWS,
) -> dict[str, Any]:
    """Stream a CSV, applying filters to EVERY row and keeping the first matches.

    Returns rows (<= max_rows), total_rows (all rows read), matching_rows (rows
    passing all filters) and truncated (matching_rows > len(rows)).
    """
    needle = path_filter.lower() if path_filter else None
    rows: list[dict[str, Any]] = []
    total = matching = 0
    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        columns = [c.strip() for c in (reader.fieldnames or [])]
        for row in reader:
            total += 1
            if needle and not any(needle in str(v).lower() for v in row.values()):
                continue
            if (start_date or end_date) and not _row_in_date_range(row, start_date, end_date):
                continue
            matching += 1
            if len(rows) < max_rows:
                rows.append(row)
    return {"rows": rows, "total_rows": total, "matching_rows": matching,
            "truncated": matching > len(rows), "columns": columns}


def extract_mft(
    image_path: str,
    output_dir: str,
    start_date: str | None = None,
    end_date: str | None = None,
    filter_path: str | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Parse an extracted $MFT file using MFTECmd (fallback: analyzeMFT).

    MFTECmd parses a $MFT file, not a disk image: extract it first with
    extract_file (inode 0 on NTFS). Filters are applied to every row before
    truncation.
    """
    if not os.path.isfile(image_path):
        return build_tool_response(
            tool_name="extract_mft",
            data=None,
            evidence_file=image_path,
            error=f"$MFT file not found: {image_path}",
        )
    try:
        start_date, end_date = _valid_date(start_date), _valid_date(end_date)
    except ValueError as e:
        return build_tool_response(tool_name="extract_mft", data=None,
                                   evidence_file=image_path, error=str(e))

    from denylist import check_write_path
    block = check_write_path(output_dir)
    if block:
        return build_tool_response(tool_name="extract_mft", data=None,
                                   evidence_file=image_path, error=block)

    os.makedirs(output_dir, exist_ok=True)
    csv_output = os.path.join(output_dir, "mft_output.csv")

    result = safe_subprocess(
        "MFTECmd",
        ["-f", image_path, "--csv", output_dir, "--csvf", "mft_output.csv"],
        timeout=MFT_TIMEOUT,
        tool_name="extract_mft",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        # Fallback: try analyzeMFT (available on some SIFT installs)
        result = safe_subprocess(
            "analyzeMFT.py",
            ["-f", image_path, "-o", csv_output],
            timeout=MFT_TIMEOUT,
            tool_name="extract_mft:analyzeMFT",
            case_dir=case_dir,
        )

        if result["exit_code"] != 0:
            return build_tool_response(
                tool_name="extract_mft",
                data=None,
                evidence_file=image_path,
                output_sha256=result["sha256"],
                execution_id=result["execution_id"],
                duration_seconds=result["duration_seconds"],
                error=f"MFT parsing failed (exit {result['exit_code']}): {result['stderr'][-1000:]}",
            )

    try:
        streamed = _stream_csv(csv_output, path_filter=filter_path,
                               start_date=start_date, end_date=end_date)
    except OSError as e:
        return build_tool_response(
            tool_name="extract_mft",
            data=None,
            evidence_file=image_path,
            error=f"Failed to read MFT CSV: {e}",
        )

    return build_tool_response(
        tool_name="extract_mft",
        data={
            "entries": streamed["rows"],
            "total_entries": streamed["total_rows"],
            "matching_entries": streamed["matching_rows"],
            "displayed_entries": len(streamed["rows"]),
            "truncated": streamed["truncated"],
            "columns": streamed["columns"],
            "csv_file": csv_output,
            "filters": {
                "start_date": start_date,
                "end_date": end_date,
                "path": filter_path,
            },
        },
        evidence_file=image_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


DATE_COLUMNS = (
    "Created0x10", "LastModified0x10", "LastRecordChange0x10", "LastAccess0x10",
    "Created0x30", "LastModified0x30", "LastRecordChange0x30", "LastAccess0x30",
    "created", "modified", "accessed", "changed",
    "Date", "date", "Timestamp", "timestamp",
)


def _row_in_date_range(row: dict[str, Any], start: str | None, end: str | None) -> bool:
    """True if ANY known timestamp column falls within [start, end] (inclusive days)."""
    for col in DATE_COLUMNS:
        val = str(row.get(col) or "")[:10]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", val):
            continue
        if (start is None or val >= start) and (end is None or val <= end):
            return True
    return False


def _filter_by_date(
    rows: list[dict[str, Any]],
    date_str: str,
    after: bool = True,
) -> list[dict[str, Any]]:
    """Filter rows by date on any known timestamp column.

    A filter that matches nothing returns an empty list (never the unfiltered
    input), and rows without a parseable timestamp are excluded.
    """
    start, end = (date_str, None) if after else (None, date_str)
    return [row for row in rows if _row_in_date_range(row, start, end)]
