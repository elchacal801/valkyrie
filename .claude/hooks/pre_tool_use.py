#!/usr/bin/env python3
"""VALKYRIE PreToolUse hook: evidence write protection (defense in depth).

This hook is a best-effort guard, NOT a security boundary. The boundaries are
read-only evidence mounts, Claude Code permission deny rules such as
``Edit(//cases/**/evidence/**)``, and the Bash sandbox (see SECURITY.md).
A shell command can always be written in a form a parser does not anticipate.

Output follows the documented PreToolUse contract:
  * deny -> hookSpecificOutput.permissionDecision = "deny"
  * ask  -> hookSpecificOutput.permissionDecision = "ask" (a human decides)
  * no output, exit 0 -> no opinion; Claude Code's normal permission flow applies.
The hook never answers "allow": that would silently bypass permission prompts.
If the hook itself fails, it answers "ask" rather than guessing.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys

# A path is treated as evidence if it lies under /cases/<case>/evidence (at any
# prefix, so /opt/valkyrie/cases/... symlink targets match too), /mnt/evidence,
# or a directory listed in VALKYRIE_EVIDENCE_PATH (os.pathsep-separated).
EVIDENCE_RE = re.compile(r"(^|/)cases/[^/]+/evidence(/|$)|^/mnt/evidence(/|$)")

FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
              "NotebookEdit": "notebook_path"}

# Commands whose every path argument is a write/delete target.
WRITE_ANY_ARG = {"rm", "rmdir", "unlink", "shred", "wipe", "srm", "truncate", "touch",
                 "chmod", "chown", "chgrp", "chattr", "setfacl", "setfattr", "mv",
                 "fallocate", "mkfs", "wipefs", "tee", "mkdir", "mknod", "mkfifo"}
# Commands whose LAST path argument (or -t/--target-directory) is the destination.
WRITE_DEST_ARG = {"cp", "install", "ln", "rsync", "scp"}
# Interpreters / wrappers: too expressive to judge; a human should decide.
INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "node", "php", "bash",
                "sh", "zsh", "dash", "fish", "pwsh", "powershell", "awk", "gawk", "mawk",
                "lua", "tclsh", "xargs", "parallel"}
ARCHIVERS = {"tar", "unzip", "7z", "7za", "unrar", "cpio", "bsdtar", "gunzip", "bunzip2",
             "xz", "unxz", "zstd", "unzstd", "split", "patch"}
PREFIX_WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "nice", "ionice", "stdbuf",
                   "timeout", "command", "builtin", "exec"}
SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&", ";;"}


def evidence_roots() -> list[str]:
    roots = []
    for part in os.environ.get("VALKYRIE_EVIDENCE_PATH", "").split(os.pathsep):
        if part.strip():
            roots.append(os.path.realpath(os.path.expanduser(part.strip())))
    return roots


def resolve(path: str, cwd: str) -> list[str]:
    """Return the lexical and symlink-resolved absolute forms of ``path``."""
    path = os.path.expanduser(path.strip().strip("'\""))
    if not os.path.isabs(path):
        path = os.path.join(cwd or os.getcwd(), path)
    lexical = os.path.normpath(path)
    return list({lexical, os.path.realpath(lexical)})


def is_evidence(path: str, cwd: str, roots: list[str]) -> bool:
    if not path or path.startswith("-") or path.startswith("&"):
        return False
    for candidate in resolve(path, cwd):
        if EVIDENCE_RE.search(candidate):
            return True
        for root in roots:
            if candidate == root or candidate.startswith(root.rstrip("/") + "/"):
                return True
    return False


def decision(kind: str, reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": f"VALKYRIE evidence protection: {reason}",
    }}))
    sys.exit(0)


def split_commands(command: str) -> list[list[str]]:
    """Split a shell command into simple commands of raw words.

    Non-POSIX mode keeps quotes on words so a quoted '>' (e.g. grep "->")
    is not mistaken for a redirection; quotes are stripped later per word.
    """
    lexer = shlex.shlex(command, posix=False, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    commands, current = [], []
    for token in lexer:
        if token in SEPARATORS or set(token) <= set(";&|()"):
            if current:
                commands.append(current)
            current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def unquote(word: str) -> str:
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "'\"":
        return word[1:-1]
    return word.replace("'", "").replace('"', "")


def unquoted_index(word: str, chars: str) -> int:
    """Index of the first char in ``chars`` that is outside quotes, or -1."""
    quote = ""
    for i, ch in enumerate(word):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch in chars:
            return i
    return -1


def strip_prefix(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv):
        word = argv[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word):  # VAR=value prefix
            i += 1
        elif os.path.basename(word) in PREFIX_WRAPPERS:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):  # wrapper options
                i += 1
            if i < len(argv) and os.path.basename(argv[i - 1]) == "timeout" and argv[i][:1].isdigit():
                i += 1
        else:
            break
    return argv[i:]


EVIDENCE_PATH_IN_TEXT_RE = re.compile(r"cases/[^/\s'\"]+/evidence|/mnt/evidence")


def extract_redirects(argv: list[str]) -> tuple[list[str], list[str]]:
    """Split raw shell words into (unquoted arguments, output-redirection targets).

    Input redirections (``< file``, here-docs) are dropped: reading evidence is allowed.
    """
    args, targets = [], []
    i = 0
    while i < len(argv):
        word = argv[i]
        lt = unquoted_index(word, "<")
        gt = unquoted_index(word, ">")
        if lt != -1 and (gt == -1 or lt < gt):
            lead = word[:lt].rstrip("0123456789")
            if lead:
                args.append(unquote(lead))
            rest = word[lt:].lstrip("<")
            i += 1 if rest else 2  # skip the operand of a bare '<' / '<<'
            continue
        if gt != -1:
            lead = word[:gt]
            rest = word[gt:].lstrip(">").lstrip("|")
            if lead.endswith("&") or re.fullmatch(r"[0-9]*", lead):
                lead = ""
            if lead:
                args.append(unquote(lead))
            if not rest and i + 1 < len(argv):
                rest = argv[i + 1]
                i += 1
            if rest and not rest.startswith("&"):
                targets.append(unquote(rest))
            i += 1
            continue
        args.append(unquote(word))
        i += 1
    return args, targets


def check_bash(command: str, cwd: str, roots: list[str]) -> None:
    mentions_path = bool(EVIDENCE_PATH_IN_TEXT_RE.search(command)) or any(r in command for r in roots)
    if not mentions_path and not re.search(r"\b(cd|pushd)\b", command):
        return

    try:
        commands = split_commands(command)
    except ValueError:
        if mentions_path:
            decision("ask", "could not parse a command that references an evidence path.")
        return

    effective_cwd = cwd
    for raw in commands:
        words, targets = extract_redirects(raw)
        for target in targets:
            if target != "/dev/null" and is_evidence(target, effective_cwd, roots):
                decision("deny", f"output redirection into evidence path '{target}'.")
        argv = strip_prefix(words)
        if not argv:
            continue
        name = os.path.basename(argv[0])
        args = argv[1:]
        if name in ("cd", "pushd"):
            if args:
                effective_cwd = resolve(args[-1], effective_cwd)[0]
            continue
        in_evidence_cwd = is_evidence(effective_cwd, "/", roots)
        paths = [a.split("=", 1)[1] if a.startswith(("of=", "--output=")) else a
                 for a in args if not a.startswith("-") or a.startswith(("of=", "--output="))]
        touches = [p for p in paths if is_evidence(p, effective_cwd, roots)]

        if name in INTERPRETERS and (touches or in_evidence_cwd or mentions_path):
            decision("ask", f"'{name}' invoked with an evidence path in scope; review before running.")
        if (name.startswith("mkfs") or name in WRITE_ANY_ARG) and touches:
            decision("deny", f"'{name}' would modify evidence ({touches[0]}).")
        if name in WRITE_DEST_ARG:
            dest = None
            for i, a in enumerate(args):
                if a in ("-t", "--target-directory") and i + 1 < len(args):
                    dest = args[i + 1]
                elif a.startswith("--target-directory="):
                    dest = a.split("=", 1)[1]
            if dest is None and paths:
                dest = paths[-1]
            if dest and is_evidence(dest, effective_cwd, roots):
                decision("deny", f"'{name}' destination '{dest}' is inside evidence.")
        if name == "dd" and any(a.startswith("of=") and is_evidence(a[3:], effective_cwd, roots) for a in args):
            decision("deny", "'dd of=' targets evidence.")
        if name in ("sed", "perl") and touches and any(
                a == "--in-place" or re.match(r"^-[a-zA-Z]*i", a) for a in args):
            decision("deny", f"'{name} -i' would edit evidence in place.")
        if name == "find" and touches:
            if "-delete" in args:
                decision("deny", "'find -delete' over evidence.")
            if any(a in ("-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for a in args):
                decision("ask", "'find' with an action over evidence; review before running.")
        if name in ARCHIVERS and (touches or in_evidence_cwd):
            decision("ask", f"'{name}' with an evidence path in scope may extract or write; review before running.")
        if name == "mount" and any(re.search(r"(^|,)(rw|remount)(,|$)", a) for a in args):
            decision("deny", "read-write (re)mount requested.")


def main() -> None:
    data = json.load(sys.stdin)
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    roots = evidence_roots()

    if tool in FILE_TOOLS:
        path = tool_input.get(FILE_TOOLS[tool], "")
        if is_evidence(path, cwd, roots):
            decision("deny", f"{tool} into evidence path '{path}' is not permitted; "
                             "write derived artifacts to the case analysis/ or exports/ directory.")
    elif tool == "Bash":
        check_bash(str(tool_input.get("command", "")), cwd, roots)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # never guess: ask a human
        print(f"pre_tool_use hook error: {exc}", file=sys.stderr)
        decision("ask", "hook could not evaluate this call; review it manually.")
