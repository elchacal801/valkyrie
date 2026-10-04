"""
VALKYRIE MCP Server — Disk Analysis Tools

Wraps The Sleuth Kit (TSK) utilities for disk image analysis:
- mmls: partition table parsing
- fls: file listing within a filesystem
- icat: file extraction by inode

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import os
import re
from typing import Any

from parsers.common import (
    MAX_RAW_OUTPUT_BYTES,
    build_tool_response,
    safe_subprocess,
    truncate_rows,
)

# fls prints "(realloc)" when a name is unallocated but the metadata entry it
# points to is allocated again (tsk/fs/fs_name.cpp, tsk_fs_name_print).
REALLOC_NOTE = (
    "(realloc): this deleted name points to a metadata entry that is allocated "
    "again. The inode's content and the timestamps shown belong to the entry's "
    "current owner (on NTFS usually the same file after a rename or move; on "
    "ext2/3/4 possibly a different file), not to this deleted name. Do not report "
    "extract_file output for this inode as recovered content of this name."
)


def get_partition_layout(
    image_path: str,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Display the partition table of a disk image using mmls.

    Returns structured partition information including type, offset, size.
    """
    if not os.path.isfile(image_path):
        return build_tool_response(
            tool_name="get_partition_layout",
            data=None,
            evidence_file=image_path,
            error=f"Image file not found: {image_path}",
        )

    result = safe_subprocess(
        "mmls",
        [image_path],
        tool_name="get_partition_layout",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="get_partition_layout",
            data=None,
            evidence_file=image_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"mmls failed (exit {result['exit_code']}): {result['stderr'][:500]}",
        )

    partitions = _parse_mmls_output(result["stdout"])

    return build_tool_response(
        tool_name="get_partition_layout",
        data={
            "partitions": partitions,
            "partition_count": len(partitions),
            "image_path": image_path,
        },
        evidence_file=image_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def _parse_mmls_output(raw: str) -> list[dict[str, Any]]:
    """Parse mmls text output into structured partition records."""
    partitions = []
    # mmls output format:
    #      Slot      Start        End          Length       Description
    # 000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
    # 001:  -------   0000000000   0000002047   0000002048   Unallocated
    # 002:  000:000   0000002048   0001026047   0001024000   NTFS / exFAT (0x07)

    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("Slot") or line.startswith("---"):
            continue

        match = re.match(
            r"(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)",
            line,
        )
        if match:
            partitions.append({
                "slot": match.group(1),
                "type": match.group(2),
                "start_sector": int(match.group(3)),
                "end_sector": int(match.group(4)),
                "length_sectors": int(match.group(5)),
                "description": match.group(6).strip(),
            })

    return partitions


def list_files(
    image_path: str,
    path: str = "/",
    partition_offset: int | None = None,
    recursive: bool = False,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """List files and directories in a disk image using fls.

    Args:
        image_path: Path to the disk image.
        path: Directory or file path within the image. "/" or "\\" separators
            and a leading drive letter ("C:\\Windows\\Temp") are accepted;
            matching is case-insensitive.
        partition_offset: Partition start sector (from get_partition_layout).
        recursive: List files recursively.
        case_dir: Case directory for audit logging.
    """
    if not os.path.isfile(image_path):
        return build_tool_response(
            tool_name="list_files",
            data=None,
            evidence_file=image_path,
            error=f"Image file not found: {image_path}",
        )

    # fls addresses directories by inode, not by path. To honor `path`, list
    # recursively and keep the entry for the path itself plus the entries under
    # it (filtering happens BEFORE truncation, so matches deep in the tree are
    # not lost).
    prefix = _normalize_image_path(path)
    args = []

    if partition_offset is not None:
        args.extend(["-o", str(partition_offset)])

    if recursive or prefix:
        args.append("-r")

    # Use -p for full path display, -l for long format (timestamps + size)
    args.extend(["-p", "-l", image_path])

    result = safe_subprocess(
        "fls",
        args,
        tool_name="list_files",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="list_files",
            data=None,
            evidence_file=image_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"fls failed (exit {result['exit_code']}): {result['stderr'][:500]}",
        )

    raw_truncated = bool(result.get("truncated"))
    cap_mb = MAX_RAW_OUTPUT_BYTES // (1024 * 1024)
    if raw_truncated and prefix:
        # The whole-filesystem walk was cut off: entries under `path` may be
        # missing, so neither presence nor absence can be reported.
        return build_tool_response(
            tool_name="list_files",
            data=None,
            evidence_file=image_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=(
                f"fls output for the whole filesystem exceeded the {cap_mb} MB raw-output cap, "
                f"so the listing was cut off and entries under '{path}' may be missing "
                "(this is not evidence that they are absent). Use extract_file on the "
                "$MFT (inode 0 on NTFS) and extract_mft with filter_path instead."
            ),
        )

    files = _parse_fls_output(result["stdout"])
    path_found = None
    if prefix:
        files, path_found = _filter_by_prefix(files, prefix, recursive)
    file_data = truncate_rows(files)

    data: dict[str, Any] = {
        "path": path,
        "normalized_path": prefix or "/",
        "files": file_data["rows"],
        "total_files": file_data["total_rows"],
        "truncated": file_data["truncated"] or raw_truncated,
        "image_path": image_path,
    }
    if prefix:
        data["path_found"] = path_found
        if not path_found:
            data["warning"] = (
                f"Nothing named '{prefix}' (or under it) appears in the complete fls listing "
                "of this filesystem (case-insensitive), allocated or deleted. A deleted file "
                "whose directory entry is gone shows up only under $OrphanFiles/, if at all. "
                "If the image has several partitions, check partition_offset."
            )
    elif raw_truncated:
        data["warning"] = (
            f"fls output exceeded the {cap_mb} MB raw-output cap; the listing was cut off "
            "and total_files is a lower bound."
        )

    return build_tool_response(
        tool_name="list_files",
        data=data,
        evidence_file=image_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def _normalize_image_path(path: str | None) -> str:
    r"""Turn a user path into fls -p form: forward slashes, no drive letter and no
    leading/trailing slash ('C:\Windows\Temp\' -> 'Windows/Temp'). "" is the root."""
    p = (path or "").strip().replace("\\", "/")
    p = re.sub(r"^[A-Za-z]:(?=/|$)", "", p)
    p = re.sub(r"/{2,}", "/", p)
    return p.strip("/")


def _filter_by_prefix(
    files: list[dict[str, Any]], prefix: str, recursive: bool,
) -> tuple[list[dict[str, Any]], bool]:
    """Keep the entry for ``prefix`` itself (a file or a directory, plus its NTFS
    alternate data streams, printed as 'name:stream') and the entries under it,
    compared case-insensitively. Non-recursive listings keep only the direct
    children of ``prefix``.

    Returns ``(kept, found)``; ``found`` is True if anything at or below
    ``prefix`` is in the listing, at any depth.
    """
    target = prefix.lower().strip("/")
    base = target + "/"
    kept = []
    found = False
    for entry in files:
        lowered = str(entry.get("name", "")).replace("\\", "/").lstrip("/").lower()
        if lowered == target or lowered.startswith(target + ":"):
            found = True
            kept.append(entry)
            continue
        if not lowered.startswith(base):
            continue
        found = True
        if not recursive and "/" in lowered[len(base):].rstrip("/"):
            continue
        kept.append(entry)
    return kept, found


def _parse_fls_output(raw: str) -> list[dict[str, Any]]:
    """Parse fls -p -l output into structured file records.

    fls -l output format:
    r/r 66-128-3:    Users/user/Desktop/file.txt    2024-01-15 10:30:00 (UTC)    ...
    d/d 33-144-1:    Users/user/Documents    2024-01-10 08:00:00 (UTC)    ...
    """
    files = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        # Parse the type indicator and inode
        # fls formats: "r/r 66-128-3:", "r/r * 102-128-1:" (deleted) or
        # "r/r * 37-128-1(realloc):" (deleted name, metadata entry reused)
        match = re.match(r"([a-zA-Z\-]/[a-zA-Z\-])\s*(\*)?\s*(\d+)(?:-\d+-\d+)?(\(realloc\))?:\s+(.*)", line)
        if match:
            type_indicator = match.group(1)
            deleted_marker = match.group(2)  # "*" if deleted, None otherwise
            inode = int(match.group(3))
            realloc = match.group(4) is not None
            remainder = match.group(5).strip()

            # Determine file type
            if deleted_marker == "*":
                file_type = "deleted"
            elif type_indicator.startswith("d"):
                file_type = "directory"
            elif type_indicator.startswith("r"):
                file_type = "file"
            else:
                file_type = "other"

            # The remainder contains the path and potentially timestamps
            # Split on tab characters if present
            parts = remainder.split("\t")
            name = parts[0].strip() if parts else remainder

            entry = {
                "name": name,
                "type": file_type,
                "inode": inode,
                "raw_type": type_indicator,
            }
            if realloc:
                entry["realloc"] = True
                entry["note"] = REALLOC_NOTE

            # Extract timestamps if available in long format
            if len(parts) > 1:
                for i, part in enumerate(parts[1:], 1):
                    part = part.strip()
                    if re.match(r"\d{4}-\d{2}-\d{2}", part):
                        if i == 1:
                            entry["modified"] = part
                        elif i == 2:
                            entry["accessed"] = part
                        elif i == 3:
                            entry["changed"] = part
                        elif i == 4:
                            entry["created"] = part

            files.append(entry)

    return files


def extract_file(
    image_path: str,
    inode: int,
    output_dir: str,
    output_name: str,
    partition_offset: int | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Extract a file from a disk image by inode using icat.

    The extracted file is written to the case working directory,
    NEVER to the evidence directory. icat's output is streamed straight to the
    file (no size cap); the SHA-256 is computed over the written file and is
    the audit-log hash. The file appears only if icat succeeds, and an existing
    file is never overwritten.
    """
    if not os.path.isfile(image_path):
        return build_tool_response(
            tool_name="extract_file",
            data=None,
            evidence_file=image_path,
            error=f"Image file not found: {image_path}",
        )

    # output_name must be a plain file name: no directories, no traversal.
    if (not output_name or output_name in (".", "..")
            or os.path.basename(output_name) != output_name or "\\" in output_name):
        return build_tool_response(
            tool_name="extract_file",
            data=None,
            evidence_file=image_path,
            error=f"Invalid output_name '{output_name}': must be a plain file name without path separators",
        )

    output_path = os.path.join(output_dir, output_name)

    # Validate neither the directory nor the final path is in the evidence path
    from denylist import check_write_path
    block = check_write_path(output_dir) or check_write_path(output_path)
    if block:
        return build_tool_response(
            tool_name="extract_file",
            data=None,
            evidence_file=image_path,
            error=block,
        )

    # An extracted artifact's hash may already be cited in findings: never
    # replace it silently.
    if os.path.lexists(output_path):
        return build_tool_response(
            tool_name="extract_file",
            data=None,
            evidence_file=image_path,
            error=(
                f"Output file already exists: {output_path}. Refusing to overwrite an "
                "extracted artifact; choose a different output_name."
            ),
        )

    os.makedirs(output_dir, exist_ok=True)

    args = []
    if partition_offset is not None:
        args.extend(["-o", str(partition_offset)])
    args.extend([image_path, str(inode)])

    # Streamed: icat's bytes go straight to output_path (binary-safe, no size
    # cap, no partial file on failure); the hash covers exactly what was written.
    result = safe_subprocess(
        "icat",
        args,
        tool_name="extract_file",
        case_dir=case_dir,
        stdout_path=output_path,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="extract_file",
            data=None,
            evidence_file=image_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=(f"icat failed (exit {result['exit_code']}), no file was written: "
                   f"{result['stderr'][:500]}"),
        )

    return build_tool_response(
        tool_name="extract_file",
        data={
            "output_path": result["output_path"],
            "sha256": result["sha256"],
            "size_bytes": result["output_size"],
            "source_inode": inode,
            "image_path": image_path,
        },
        evidence_file=image_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )
