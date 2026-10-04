"""
VALKYRIE MCP Server — Scanner Tools

Wraps pattern matching and string extraction utilities:
- YARA: signature-based scanning for malware and IOC detection
- strings / FLOSS: extract printable strings from binary files

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
"""

import itertools
import os
import re
from typing import Any, Iterable

from parsers.common import (
    build_tool_response,
    safe_subprocess,
    parse_line_output,
    ToolExecutionError,
    MAX_OUTPUT_ROWS,
    MAX_RAW_OUTPUT_BYTES,
)

# At most this many distinct values are returned per string category; the
# response also carries each category's distinct total and a truncated flag.
MAX_PER_CATEGORY = 50


def scan_yara(
    target_path: str,
    rules_path: str,
    recursive: bool = False,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Scan a file or directory with YARA rules.

    Returns matching rule names, matched strings, and file offsets.
    """
    if not os.path.exists(target_path):
        return build_tool_response(
            tool_name="scan_yara",
            data=None,
            error=f"Target not found: {target_path}",
        )

    if not os.path.isfile(rules_path):
        return build_tool_response(
            tool_name="scan_yara",
            data=None,
            error=f"YARA rules file not found: {rules_path}",
        )

    args = []

    if recursive:
        args.append("-r")

    # Show matching strings with their offsets
    args.append("-s")

    args.extend([rules_path, target_path])

    result = safe_subprocess(
        "yara",
        args,
        timeout=300,
        tool_name="scan_yara",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        # The yara CLI exits 0 whether or not rules matched; any non-zero exit
        # is an error (rule syntax error, unreadable target, ...). Reporting it
        # as "no matches" would be a silent false negative.
        return build_tool_response(
            tool_name="scan_yara",
            data=None,
            evidence_file=target_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"YARA scan failed (exit {result['exit_code']}): {result['stderr'][:1000]}",
        )

    matches = _parse_yara_output(result["stdout"])
    data_warnings = []
    if result["stderr"].strip():
        # e.g. "warning: rule ... is slowing down scanning" or per-file read errors
        data_warnings.append(result["stderr"][:1000])

    return build_tool_response(
        tool_name="scan_yara",
        data={
            "warnings": data_warnings,
            "matches": matches,
            "match_count": len(matches),
            "target_path": target_path,
            "rules_path": rules_path,
            "recursive": recursive,
        },
        evidence_file=target_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def _parse_yara_output(raw: str) -> list[dict[str, Any]]:
    """Parse YARA output with -s flag into structured match records.

    YARA -s output format:
    RuleName TargetFile
    0x1234:$string_identifier: matched_text
    0x5678:$another_string: other_matched_text
    AnotherRule TargetFile
    ...
    """
    matches = []
    current_match: dict[str, Any] | None = None

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        # Check if this is a rule match line (no 0x prefix = rule name + file)
        if not line.startswith("0x"):
            parts = line.split(None, 1)
            if len(parts) >= 1:
                if current_match:
                    matches.append(current_match)
                current_match = {
                    "rule": parts[0],
                    "file": parts[1] if len(parts) > 1 else "",
                    "strings": [],
                }
        elif current_match:
            # Parse string match: 0xOFFSET:$IDENTIFIER: MATCHED_TEXT
            str_match = re.match(
                r"(0x[0-9a-fA-F]+):(\$\w+):\s*(.*)", line
            )
            if str_match:
                current_match["strings"].append({
                    "offset": str_match.group(1),
                    "identifier": str_match.group(2),
                    "matched_text": str_match.group(3)[:200],  # Truncate long matches
                })

    if current_match:
        matches.append(current_match)

    return matches


def extract_strings(
    file_path: str,
    min_length: int = 6,
    encoding: str = "both",
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Extract printable strings from a file.

    Tries FLOSS first (for advanced obfuscated string extraction),
    falls back to the standard 'strings' utility; the response then says why
    in ``floss_fallback_reason`` (no stack/tight/decoded strings were sought).
    """
    if not os.path.isfile(file_path):
        return build_tool_response(
            tool_name="extract_strings",
            data=None,
            error=f"File not found: {file_path}",
        )

    # Try FLOSS first (better for malware analysis)
    result, floss_problem = _try_floss(file_path, min_length, case_dir=case_dir)
    if result is not None:
        return result

    # Fallback to standard strings
    return _run_strings(file_path, min_length, encoding, case_dir=case_dir,
                        floss_fallback_reason=floss_problem)


def _try_floss(
    file_path: str,
    min_length: int,
    *,
    case_dir: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Try to extract strings using FLOSS (FLARE Obfuscated String Solver).

    Returns ``(response, None)``, or ``(None, why FLOSS gave no result)``.
    """
    try:
        result = safe_subprocess(
            "floss",
            ["--minimum-length", str(min_length), file_path],
            timeout=120,
            tool_name="extract_strings:floss",
            case_dir=case_dir,
        )
    except ToolExecutionError as e:
        return None, e.reason

    if result["exit_code"] != 0:
        return None, (f"FLOSS exited {result['exit_code']} ({result['execution_id']}): "
                      f"{result['stderr'].strip()[-500:]}")

    parsed = parse_line_output(result["stdout"], max_rows=MAX_OUTPUT_ROWS)

    # Categorize ALL strings, recovered (stack/tight/decoded) sections first:
    # FLOSS prints them last, and they are what malware triage needs, so they
    # must not lose the per-category cap to static strings.
    static_lines, recovered_lines = _split_floss_sections(result["stdout"].splitlines())
    recovered = [ln.strip() for ln in recovered_lines if not _is_decoration(ln)]
    cat = _categorize_strings(recovered + [ln for ln in static_lines if ln.strip()])

    data = {
        "strings": parsed["lines"],
        "total_strings": parsed["total_lines"],
        "truncated": parsed["truncated"],
        "recovered_strings": recovered[:MAX_OUTPUT_ROWS],
        "total_recovered_strings": len(recovered),
        **cat,
        "parser": "floss",
        "min_length": min_length,
    }
    if result.get("truncated"):
        data["warning"] = _raw_cap_warning("FLOSS")
    return build_tool_response(
        tool_name="extract_strings",
        data=data,
        evidence_file=file_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    ), None


def _run_strings(
    file_path: str,
    min_length: int,
    encoding: str,
    *,
    case_dir: str | None = None,
    floss_fallback_reason: str | None = None,
) -> dict[str, Any]:
    """Extract strings using the standard 'strings' utility."""
    args = ["-n", str(min_length)]

    if encoding == "unicode":
        args.extend(["-e", "l"])  # Little-endian 16-bit
    elif encoding == "both":
        # Run twice: ASCII and Unicode
        pass  # Default 'strings' does ASCII; we'll add unicode in a second pass

    args.append(file_path)

    result = safe_subprocess(
        "strings",
        args,
        timeout=120,
        tool_name="extract_strings:strings",
        case_dir=case_dir,
    )

    if result["exit_code"] != 0:
        return build_tool_response(
            tool_name="extract_strings",
            data=None,
            evidence_file=file_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"strings failed: {result['stderr'][:500]}",
        )

    ascii_strings = result["stdout"].splitlines()
    raw_truncated = bool(result.get("truncated"))
    warnings = []

    # If "both" encoding, also extract Unicode strings
    unicode_strings = []
    unicode_execution_id = None
    if encoding == "both":
        try:
            unicode_result = safe_subprocess(
                "strings",
                ["-n", str(min_length), "-e", "l", file_path],
                timeout=120,
                tool_name="extract_strings:strings_unicode",
                case_dir=case_dir,
            )
        except ToolExecutionError as e:
            unicode_problem = e.reason
        else:
            unicode_execution_id = unicode_result["execution_id"]
            unicode_problem = None
            if unicode_result["exit_code"] == 0:
                unicode_strings = unicode_result["stdout"].splitlines()
                raw_truncated = raw_truncated or bool(unicode_result.get("truncated"))
            else:
                unicode_problem = f"exit {unicode_result['exit_code']}: {unicode_result['stderr'][:300]}"
        if unicode_problem:
            warnings.append(f"The UTF-16LE strings pass failed ({unicode_problem}): only ASCII "
                            "strings are included.")

    # Combine and deduplicate; categorize everything before truncating the view
    all_strings = list(dict.fromkeys(ascii_strings + unicode_strings))  # Preserve order, dedup
    cat = _categorize_strings(all_strings)
    unique_count = len(all_strings)
    truncated = unique_count > MAX_OUTPUT_ROWS
    all_strings = all_strings[:MAX_OUTPUT_ROWS]

    data = {
        "strings": all_strings,
        "total_strings": unique_count,
        "truncated": truncated,
        **cat,
        "parser": "strings",
        "min_length": min_length,
        "encoding": encoding,
    }
    if unicode_execution_id:
        data["unicode_execution_id"] = unicode_execution_id  # the UTF-16LE pass's audit entry
    if floss_fallback_reason:
        data["floss_fallback_reason"] = floss_fallback_reason
    if raw_truncated:
        warnings.insert(0, _raw_cap_warning("strings"))
    if warnings:
        data["warning"] = " ".join(warnings)
    return build_tool_response(
        tool_name="extract_strings",
        data=data,
        evidence_file=file_path,
        output_sha256=result["sha256"],
        execution_id=result["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


def _raw_cap_warning(parser: str) -> str:
    cap_mb = MAX_RAW_OUTPUT_BYTES // (1024 * 1024)
    text = (f"{parser} output exceeded the {cap_mb} MB raw-output cap and was cut off: "
            "strings after the cut are missing from the view, the totals and the categories.")
    if parser == "FLOSS":
        text += (" FLOSS prints stack, tight and decoded strings last, so they are probably "
                 "among the missing ones.")
    return text


# --- FLOSS output sections ---
# FLOSS prints static strings first and the recovered sections (stack, tight,
# decoded) last. Headings as printed by FLOSS 2.x-3.1.1 when stdout is not a
# terminal, e.g. "  FLOSS STACK STRINGS (2)  " between lines of "─", or
# "| FLOSS STATIC STRINGS: ASCII (136) |" in an ASCII box (floss/render/default.py);
# the layout view of newer releases titles recovered sections "stack strings".
# Every one of these headings sits directly between two rule lines; a heading-like
# line without them is an extracted string, not a heading.
_BOX_EDGE_CHARS = " \t|│┃‖║"
_RULE_CHARS = "─━-+="
_FLOSS_RECOVERED_HEADING = re.compile(
    r"^(?:FLOSS\s+)?(?:STACK|TIGHT|DECODED)\s+STRINGS(?:\s*\(\d+\))?$", re.IGNORECASE)
_FLOSS_STATIC_HEADING = re.compile(
    r"^FLOSS\s+[A-Z0-9_-]+\s+STRINGS(?::\s*\S+)?(?:\s*\(\d+\))?$", re.IGNORECASE)


def _is_rule(line: str) -> bool:
    """A table/heading rule ("───", "+----+"), not a blank line."""
    core = line.strip(" \t")
    return bool(core) and not core.strip(_RULE_CHARS)


def _split_floss_sections(lines: list[str]) -> tuple[list[str], list[str]]:
    """Split FLOSS stdout into (static, recovered) lines, headings removed.

    Everything before the first recovered-section heading (banner, metadata
    table, static and language strings) counts as static. A line is a heading
    only if a rule line comes directly before and after it.
    """
    static: list[str] = []
    recovered: list[str] = []
    current = static
    for i, line in enumerate(lines):
        core = line.strip(_BOX_EDGE_CHARS)
        framed = 0 < i < len(lines) - 1 and _is_rule(lines[i - 1]) and _is_rule(lines[i + 1])
        if framed and _FLOSS_RECOVERED_HEADING.match(core):
            current = recovered
            continue
        if framed and _FLOSS_STATIC_HEADING.match(core):
            current = static
            continue
        current.append(line)
    return static, recovered


def _is_decoration(line: str) -> bool:
    """Blank lines and table/heading rules ("───", "+----+")."""
    return not line.strip(_BOX_EDGE_CHARS + _RULE_CHARS)


# --- String categorization ---
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
# Four dotted octets not embedded in a longer dotted number ("1.2.3.4.5").
_IP_RE = re.compile(r"(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d|\.\d)")
# A dotted quad right after a version marker is a version number:
# version="6.0.0.0", AssemblyVersion 1.0.5.0, FileVersion: 10.0.0.1, ver. 1.2.3.4,
# v1.2.3.4. The marker must be a word ("version"/"ver" not preceded by a letter,
# or "Version" capitalised inside a CamelCase name) or a "v" glued to the digits,
# so "conversion 203.0.113.9", "nc -v 203.0.113.5" and "curl -v 198.51.100.7"
# still report their IPs.
_VERSION_CONTEXT_RE = re.compile(
    r"(?:(?:(?<![A-Za-z])(?i:version|ver\.?)|(?<=[a-z])Version)\s*[=:]?\s*[\"']?\s*"
    r"|(?<![-/\w])[vV])$")
_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_PATH_RE = re.compile(r"[A-Z]:\\[\w\\. -]+", re.IGNORECASE)
_REG_RE = re.compile(r"(HKLM|HKCU|HKCR|HKU|HKCC)\\[\w\\]+", re.IGNORECASE)
_CMD_INDICATORS = ("cmd", "powershell", "wscript", "cscript", "mshta", "rundll32",
                   "regsvr32", "certutil", "bitsadmin", "schtasks", "net ", "whoami",
                   "ipconfig", "systeminfo", "tasklist", "wmic", "invoke-")
# Base64: 20+ chars of [A-Za-z0-9+/] possibly ending with =
_B64_RE = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")

_CATEGORY_NAMES = ("urls", "ip_addresses", "file_paths", "email_addresses",
                   "commands", "registry_keys", "base64_candidates")


def _ip_candidates(s: str) -> Iterable[str]:
    """Dotted quads in ``s`` that can be host addresses: valid octets, not a
    version number, not 0.x/127.x/255.x and not a /8 network (x.0.0.0)."""
    for m in _IP_RE.finditer(s):
        ip = m.group()
        octets = [int(o) for o in ip.split(".")]
        if any(o > 255 for o in octets):
            continue
        if octets[0] in (0, 127, 255) or octets[1:] == [0, 0, 0]:
            continue
        # pos/endpos rather than a slice, so the lookbehinds see the whole word
        if _VERSION_CONTEXT_RE.search(s, max(0, m.start() - 24), m.start()):
            continue
        yield ip


def _categorize_strings(strings: Iterable[str]) -> dict[str, Any]:
    """Categorize extracted strings into forensically relevant groups.

    Identifies: URLs, IPs, file paths, email addresses, commands, registry keys
    and base64 candidates. Values are de-duplicated per category and kept in
    input order (so callers put the most important strings first); each list
    holds at most MAX_PER_CATEGORY values.

    Returns ``{"categories": {name: [values]}, "category_totals": {name:
    distinct count}, "categories_truncated": bool}``; empty categories are
    omitted.
    """
    found: dict[str, dict[str, None]] = {name: {} for name in _CATEGORY_NAMES}

    def add(category: str, value: str) -> None:
        found[category].setdefault(value, None)  # dict: de-duplicated, ordered

    for s in strings:
        s_stripped = s.strip()
        if not s_stripped:
            continue
        for m in _URL_RE.finditer(s_stripped):
            add("urls", m.group())
        for ip in _ip_candidates(s_stripped):
            add("ip_addresses", ip)
        for m in _PATH_RE.finditer(s_stripped):
            add("file_paths", m.group())
        for m in _EMAIL_RE.finditer(s_stripped):
            add("email_addresses", m.group())
        for m in _REG_RE.finditer(s_stripped):
            add("registry_keys", m.group())
        lowered = s_stripped.lower()
        if any(cmd in lowered for cmd in _CMD_INDICATORS):
            add("commands", s_stripped[:200])
        if _B64_RE.match(s_stripped):
            add("base64_candidates", s_stripped[:200])

    return {
        "categories": {name: list(itertools.islice(values, MAX_PER_CATEGORY))
                       for name, values in found.items() if values},
        "category_totals": {name: len(values) for name, values in found.items() if values},
        "categories_truncated": any(len(values) > MAX_PER_CATEGORY for values in found.values()),
    }
