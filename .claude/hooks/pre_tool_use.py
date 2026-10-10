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
If the hook itself fails, or cannot parse a command, it answers "ask" rather
than guessing.

How Bash commands are judged:
  * Every command is parsed; there is no text pre-filter. The parser knows
    quotes (including $'...' escapes), comments, unquoted newlines,
    here-documents (their bodies are data, not commands), the redirections
    > >> >| &> &>> >&file <>, the reserved words of compound commands
    (if/for/while/case/{ }/!/function/coproc), and $(...), backtick and
    <(...) substitutions (also inside ${...} and arithmetic), which are
    judged as commands of their own.
  * Words are expanded where the value is knowable: the hook's environment
    (inherited from Claude Code, as the Bash tool's is, so
    $VALKYRIE_EVIDENCE_PATH and $VALKYRIE_CASE_DIR expand), NAME=value
    assignments and for-loop lists seen earlier in the same command, ~, {a,b},
    ${NAME:-word} (when NAME is set), ${NAME%pattern} and globs. A write
    target whose value is only known at run time answers "ask" when evidence
    is in scope, or when it may be relative to a working directory inside or
    above evidence.
  * Globs are matched on disk within a budget for the whole call (GLOB_SECONDS,
    GLOB_ENTRIES directory entries, MAX_GLOB_MATCHES); a pattern over budget
    counts as only known at run time. The command is judged once without
    matching globs first, so a slow walk cannot delay a deny of a literal path.
  * Judging a command is budgeted at ANALYSIS_SECONDS: the lexer's '((' scans,
    word expansion (including exact ${x%pattern} removal, done only for values
    up to EXACT_SUFFIX_MAX characters), the analysis and the glob walk check the
    clock. Out of time, the hook gives the strongest decision found so far, or
    "ask", rather than running into the hook timeout, after which Claude Code
    does not block the call. This is a budget, not a proof: a construct that
    is slow between two clock checks can still overrun it.
  * The working directory starts at the hook input's ``cwd`` (Claude Code keeps
    a ``cd`` across Bash calls) and follows cd/pushd/popd lexically, as the
    shell's default logical ``cd`` does.
  * A path is evidence if it lies under /cases/<case>/evidence, /mnt/evidence
    or a VALKYRIE_EVIDENCE_PATH root, compared in both lexical and
    symlink-resolved form. Tree-wide writes (rm -r, chmod -R, mv, rsync
    --delete, find -delete, archive extraction) are also judged on directories
    that contain evidence, such as the case directory or /cases. find -exec
    commands are judged with {} as a path under the start directory.
  * While the working directory is inside evidence, any command that is
    neither read-only nor modelled here answers "ask", because many tools
    write into the current directory by default (Volatility's --output-dir,
    for example).

Known gaps (the read-only mount covers them): code run from files (scripts,
Makefiles, aliases or functions defined in earlier calls), command strings
passed to programs other than sh -c / eval / trap / env -S / find -exec /
xargs (su -c, ssh, watch), word splitting of unquoted variables, and tools
whose write options are not listed below.
"""

from __future__ import annotations

import fnmatch
import glob
import itertools
import json
import os
import re
import sys
import time

# A path is treated as evidence if it lies under /cases/<case>/evidence (at any
# prefix, so /opt/valkyrie/cases/... symlink targets match too), /mnt/evidence,
# or a directory listed in VALKYRIE_EVIDENCE_PATH (os.pathsep-separated).
EVIDENCE_RE = re.compile(r"(^|/)cases/[^/]+/evidence(/|$)|^/mnt/evidence(/|$)")
EVIDENCE_PATH_IN_TEXT_RE = re.compile(r"cases/[^/\s'\"]+/evidence|/mnt/evidence")
EVIDENCE_WORD_RE = re.compile(r"(?<![\w.-])evidence(?![\w.-])")

FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
              "NotebookEdit": "notebook_path"}

DENY, ASK = "deny", "ask"
UNKNOWN = "\0"          # marks the part of an expanded word only known at run time
MAX_DEPTH = 8           # nesting of substitutions / sh -c / eval
MAX_CANDIDATES = 64     # expansions per word (for-loop values x braces)
MAX_GLOB_MATCHES = 256  # paths per glob pattern
GLOB_SECONDS = 1.0      # wall time for matching globs on disk, per hook call
GLOB_ENTRIES = 20000    # directory entries read for matching globs, per hook call
ANALYSIS_SECONDS = 5.0  # wall time for judging a Bash command (install.sh: 10 s timeout)
EXACT_SUFFIX_MAX = 4096  # ${x%pat} is computed exactly only for values up to this length

# ---------------------------------------------------------------------------
# Command tables
# ---------------------------------------------------------------------------

RESERVED = {"!", "{", "}", "do", "done", "then", "else", "elif", "fi", "if", "while",
            "until", "esac", "time", "coproc"}
COMPOUND_HEADS = {"{", "if", "while", "until", "for", "select", "case", "[["}

# Commands that never write files (other than through redirections, which are
# judged separately). Used inside an evidence working directory and for
# find -exec.
READ_ONLY = {
    "ls", "cat", "tac", "stat", "wc", "head", "tail", "less", "more", "strings", "grep",
    "egrep", "fgrep", "rg", "zgrep", "zegrep", "zfgrep", "zcat", "bzcat", "xzcat", "lzcat",
    "zstdcat", "lz4cat", "zless", "zmore", "hexdump", "od", "jq", "cut", "tr", "nl", "fold",
    "column", "comm", "diff", "cmp", "paste", "join", "rev", "md5sum", "sha1sum", "sha224sum",
    "sha256sum", "sha384sum", "sha512sum", "b2sum", "cksum", "sum", "echo", "printf", "pwd",
    "true", "false", "test", "[", ":", "basename", "dirname", "realpath", "readlink", "du",
    "df", "tree", "which", "type", "whoami", "id", "hostname", "uname", "date", "sleep",
    "printenv", "mmls", "mmstat", "mmcat", "fls", "ils", "istat", "icat", "ifind", "ffind",
    "fsstat", "blkcat", "blkls", "blkstat", "img_stat", "img_cat", "jls", "jcat",
    "srch_strings", "mactime", "sigfind", "ewfinfo", "ewfverify", "yara",
    # shell builtins without file effects
    "set", "shopt", "read", "mapfile", "readarray", "wait", "exit", "return", "break",
    "continue", "shift", "local", "declare", "typeset", "readonly", "export", "unset",
    "let", "getopts", "hash", "jobs", "times", "dirs", "cd", "pushd", "popd", "trap",
    "umask", "ulimit", "alias", "unalias",
}

# Commands whose every operand is a write/delete target:
# name -> (short options taking a value, long options taking a value,
#          short recursive flags, long recursive flags)
WRITERS = {
    "rm": ("", (), "rR", ("--recursive",)),
    "rmdir": ("", (), "", ()),
    "unlink": ("", (), "", ()),
    "shred": ("ns", ("--iterations", "--size", "--random-source"), "", ()),
    "wipe": ("", (), "r", ()),
    "srm": ("", (), "rR", ("--recursive",)),
    # touch/truncate -r/--reference name a file that is only READ.
    "truncate": ("sr", ("--size", "--reference"), "", ()),
    "touch": ("dtr", ("--date", "--reference", "--time"), "", ()),
    "setfacl": ("mxMX", ("--modify", "--remove", "--set", "--modify-file", "--remove-file",
                         "--set-file", "--restore"), "R", ("--recursive",)),
    "setfattr": ("nvx", ("--name", "--value", "--remove", "--restore"), "", ()),
    "fallocate": ("ol", ("--offset", "--length"), "", ()),
    "mkfs": ("bCEGgIiJLlMmNOorTtUd", (), "", ()),
    "tee": ("", (), "", ()),
    "mkdir": ("m", ("--mode",), "", ()),
    "mkfifo": ("m", ("--mode",), "", ()),
    "mknod": ("m", ("--mode",), "", ()),
    "sponge": ("", (), "", ()),
    "sudoedit": ("ugCDhprtUT", ("--user", "--group", "--chdir"), "", ()),
}
OWNERSHIP = {"chmod", "chown", "chgrp", "chattr"}

# In-place (de)compressors: name -> (short options taking a value, long options
# taking a value, short flags that make the run read-only, recursive short flags)
COMPRESSORS = {
    "gzip": ("S", ("--suffix",), "ctl", "r"),
    "gunzip": ("S", ("--suffix",), "ctl", "r"),
    "pigz": ("bpSIJ", ("--blocksize", "--processes", "--suffix", "--iterations",
                       "--maxsplits"), "ctl", "r"),
    "unpigz": ("bpSIJ", ("--blocksize", "--processes", "--suffix"), "ctl", "r"),
    "bzip2": ("", (), "ct", ""),
    "bunzip2": ("", (), "ct", ""),
    "xz": ("CFMT", ("--check", "--format", "--memlimit", "--memory", "--threads",
                    "--suffix", "--files", "--files0", "--block-size", "--block-list"),
           "ctl", ""),
    "unxz": ("CFMT", ("--format", "--memlimit", "--memory", "--threads", "--suffix"), "ctl", ""),
    "lzma": ("CFMT", ("--format", "--memlimit", "--memory", "--threads", "--suffix"), "ctl", ""),
    "unlzma": ("CFMT", ("--format", "--memlimit", "--memory", "--threads", "--suffix"), "ctl", ""),
    # zstd and lz4 keep their sources by default but still write the output
    # file next to them (zstd(1), lz4(1)).
    "zstd": ("oD", ("--output-dir-flat", "--output-dir-mirror", "--filelist",
                    "--patch-from"), "ctl", "r"),
    "unzstd": ("oD", ("--output-dir-flat", "--output-dir-mirror", "--filelist"), "ctl", "r"),
    "zstdmt": ("oD", ("--output-dir-flat", "--output-dir-mirror", "--filelist"), "ctl", "r"),
    # lz4 -l selects the legacy format; it is not a list mode.
    "lz4": ("", (), "ct", "r"),
    "unlz4": ("", (), "ct", "r"),
    "compress": ("b", (), "c", "r"),
    "uncompress": ("b", (), "c", "r"),
}
READ_ONLY_COMPRESS_LONG = ("--stdout", "--to-stdout", "--test", "--list")

FSCK = {"fsck", "e2fsck", "xfs_repair", "ntfsfix", "dosfsck", "fsck.vfat", "fsck.fat",
        "fsck.msdos", "fsck.exfat"}

INTERPRETERS = {"python", "pypy", "perl", "ruby", "node", "nodejs", "deno", "bun", "php",
                "bash", "sh", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh", "pwsh",
                "powershell", "awk", "gawk", "mawk", "nawk", "lua", "luajit", "tclsh",
                "wish", "rscript", "expect", "parallel", "source", "."}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh"}

# Wrappers that run the rest of the line as a command:
# name -> (short options taking a value, long options taking a value)
WRAPPERS = {
    "sudo": ("ugCDhprtUTR", ("--user", "--group", "--close-from", "--chdir", "--host",
                             "--prompt", "--role", "--type", "--other-user",
                             "--command-timeout", "--chroot")),
    "doas": ("uC", ()),
    "env": ("uCS", ("--unset", "--chdir", "--split-string")),
    "nice": ("n", ("--adjustment",)),
    "ionice": ("cnpPu", ("--class", "--classdata", "--pid", "--pgid", "--uid")),
    "timeout": ("sk", ("--signal", "--kill-after")),
    "stdbuf": ("ioe", ("--input", "--output", "--error")),
    "time": ("fo", ("--format", "--output")),
    "nohup": ("", ()), "command": ("", ()), "builtin": ("", ()), "exec": ("a", ()),
    "setsid": ("", ()), "noglob": ("", ()),
}

# Options whose value is a path the tool WRITES, per tool. Sleuth Kit's -o (a
# sector offset) and mount's -o (mount options) are deliberately absent.
OUTPUT_OPTIONS = {
    # Volatility 3 -o/--output-dir defaults to the cwd; -D/--dump-dir is Volatility 2's.
    "vol": ("-o", "--output-dir", "--log", "--save-config", "-D", "--dump-dir", "--output-file"),
    "curl": ("-o", "--output", "--output-dir", "-D", "--dump-header", "-c", "--cookie-jar"),
    "wget": ("-O", "--output-document", "-o", "--output-file", "-a", "--append-output",
             "-P", "--directory-prefix"),
    "openssl": ("-out", "-keyout"),
    "log2timeline": ("--storage-file", "--storage_file", "--logfile"),
    "psort": ("-w", "--write", "--logfile"),
    "psteal": ("-w", "--write", "--storage-file", "--storage_file", "--logfile"),
    "image_export": ("-w", "--write", "--logfile"),
    "ewfacquire": ("-t", "-l"), "ewfacquirestream": ("-t", "-l"), "ewfexport": ("-t", "-l"),
    "tcpdump": ("-w",), "tshark": ("-w",), "dumpcap": ("-w",),
    "bulk_extractor": ("-o",), "foremost": ("-o",), "scalpel": ("-o",),
    "exiftool": ("-o", "-out"),
    "strace": ("-o",), "ltrace": ("-o",),
}
EZ_TOOLS = {"mftecmd", "evtxecmd", "recmd", "pecmd", "lecmd", "jlecmd", "sbecmd",
            "amcacheparser", "appcompatcacheparser", "rbcmd", "srumecmd", "sqlecmd", "wxtcmd"}
EZ_OUTPUT_OPTIONS = ("--csv", "--json", "--body", "--html", "--xml", "--dd")
# Single-dash word options (no attached value) for these tools.
WORD_OPTION_TOOLS = {"openssl", "exiftool"}
# Long options naming a written path, recognised for any command except those
# where --output selects columns or a format.
GENERIC_OUTPUT_LONG = ("--output", "--output-file", "--output-dir", "--output-directory",
                       "--outdir", "--outfile", "--out-file", "--storage-file",
                       "--storage_file")
NO_GENERIC_OUTPUT = {"df", "lsblk", "findmnt", "ps", "blkid", "journalctl", "lsof",
                     "losetup", "systemctl", "loginctl", "coredumpctl", "busctl", "wipefs",
                     "partx", "sfdisk", "fdisk", "cfdisk", "mount", "nmcli"}

ARCHIVE_TOOLS = {"tar", "bsdtar", "unzip", "7z", "7za", "7zr", "unrar", "cpio", "split",
                 "csplit", "patch"}
MODELLED = (set(WRITERS) | OWNERSHIP | set(COMPRESSORS) | ARCHIVE_TOOLS | FSCK | {
    "mv", "cp", "install", "ln", "rsync", "scp", "dd", "dc3dd", "dcfldd", "sed", "find",
    "xxd", "uniq", "sort", "file", "mount", "losetup", "kpartx", "wipefs", "eval", "xargs"})
SAFE_IN_EVIDENCE = READ_ONLY | MODELLED

# Output redirections that create or modify their target.
WRITE_REDIRECTS = {">", ">>", ">|", "&>", "&>>", "<>"}
DEVICE_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero"}

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------


def evidence_roots() -> tuple[list[str], list[str]]:
    """Absolute forms of the VALKYRIE_EVIDENCE_PATH roots, and their text forms.

    Both the lexical form (as the operator wrote it, made absolute) and the
    symlink-resolved form are kept, so a command spelling either one matches.
    """
    roots, texts = [], []
    for part in os.environ.get("VALKYRIE_EVIDENCE_PATH", "").split(os.pathsep):
        part = part.strip()
        if not part:
            continue
        lexical = os.path.normpath(os.path.abspath(os.path.expanduser(part)))
        for form in (lexical, os.path.realpath(lexical)):
            if form not in roots:
                roots.append(form)
        texts.extend(t for t in (part, lexical, os.path.realpath(lexical)) if t not in texts)
    return roots, texts


def _forms(path: str) -> tuple[str, ...]:
    """Lexical and symlink-resolved forms of an absolute, normalised path."""
    real = os.path.realpath(path)
    return (path,) if real == path else (path, real)


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def is_evidence_abs(path: str, roots: list[str]) -> bool:
    for form in _forms(path):
        if EVIDENCE_RE.search(form) or any(_under(form, r) for r in roots):
            return True
    return False


def contains_evidence_abs(path: str, roots: list[str]) -> bool:
    """True if ``path`` is a directory above some evidence location.

    The documented layout (/, /mnt, /cases, /cases/<case>) counts by name;
    elsewhere an evidence directory must exist below ``path`` on disk, so an
    unrelated directory that merely holds a "cases" folder is not flagged.
    """
    for form in _forms(path):
        form = form.rstrip("/") or "/"
        if form in ("/", "/mnt", "/cases") or re.fullmatch(r"/cases/[^/]+", form):
            return True
        if any(r.startswith(form + "/") for r in roots):
            return True
        if EVIDENCE_RE.search(form + "/evidence") and os.path.isdir(form + "/evidence"):
            return True                                   # a case directory
        pattern = glob.escape(form) + ("/*/evidence" if form.endswith("/cases")
                                       else "/cases/*/evidence")
        if next(glob.iglob(pattern), None):               # e.g. /opt/valkyrie
            return True
    return False


def is_evidence(path: str, cwd: str, roots: list[str]) -> bool:
    """File-tool check: is ``path`` (relative to ``cwd``) inside evidence?"""
    if not path:
        return False
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(cwd or os.getcwd(), path)
    return is_evidence_abs(os.path.normpath(path), roots)


def known_part(path: str) -> str:
    """An absolute path cut back to the directory above its first run-time-only part."""
    if UNKNOWN not in path:
        return os.path.normpath(path)
    prefix = path[:path.index(UNKNOWN)]
    return os.path.normpath(prefix[:prefix.rfind("/") + 1] or "/")


POSIX_CLASSES = {"alpha": "a-zA-Z", "upper": "A-Z", "lower": "a-z", "digit": "0-9",
                 "xdigit": "0-9A-Fa-f", "alnum": "a-zA-Z0-9", "word": "a-zA-Z0-9_",
                 "space": " \t\n\r\f\v", "blank": " \t", "cntrl": "\x00-\x1f\x7f",
                 "punct": ":-@!-/[-`{-~", "graph": "\"-~!", "print": " -~"}


BRACKET_ITEM = re.compile(r"\[([:=.])(.+?)\1\]")


def bash_pattern(pattern: str) -> str:
    """A Bash pattern as fnmatch syntax: in each [...] set, a leading ^ becomes !,
    [:class:] names (ASCII) become ranges, and [=c=] / [.c.] become c."""
    out, i, n = [], 0, len(pattern)
    while i < n:
        if pattern[i] != "[":
            out.append(pattern[i])
            i += 1
            continue
        j = i + 1
        head = "["
        if j < n and pattern[j] in "!^":
            head, j = "[!", j + 1
        body = []
        if j < n and pattern[j] == "]":       # a ']' first in the set is literal
            body.append("]")
            j += 1
        while j < n and pattern[j] != "]":
            m = BRACKET_ITEM.match(pattern, j)
            if m:
                body.append(POSIX_CLASSES.get(m.group(2), "") if m.group(1) == ":" else m.group(2))
                j = m.end()
            else:
                body.append(pattern[j])
                j += 1
        if j >= n:                            # no closing ']': a literal '['
            out.append("[")
            i += 1
            continue
        out.append(head + "".join(body) + "]")
        i = j + 1
    return "".join(out)


def glob_match(name: str, pattern: str) -> bool:
    """Bash pattern matching (as in globs and ${x%pattern}), via fnmatch."""
    return fnmatch.fnmatchcase(name, bash_pattern(pattern))


class Walker:
    """Glob matching on disk under one budget for the whole hook call.

    ``glob`` returns the matches of an absolute pattern, or None when walking
    is off or the pattern ran over budget (directory entries read, wall time,
    or more than MAX_GLOB_MATCHES paths at any level): the caller then treats
    the pattern as only known at run time. Hidden names match only a pattern
    starting with a dot, as in Bash without dotglob.
    """

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.entries = GLOB_ENTRIES
        self.deadline = min(time.monotonic() + GLOB_SECONDS, DEADLINE)
        self.cache: dict = {}

    def glob(self, pattern: str):
        if self.enabled and pattern not in self.cache:
            self.cache[pattern] = self._walk(pattern)
        return self.cache.get(pattern)

    def _walk(self, pattern: str):
        found = ["/"]
        parts = [p for p in pattern.split("/") if p]
        for n, part in enumerate(parts, 1):
            matched = []
            for base in found:
                if not GLOB_CHARS.search(part):
                    path = os.path.join(base, part)
                    if os.path.lexists(path) if n == len(parts) else os.path.isdir(path):
                        matched.append(path)
                    continue
                try:
                    with os.scandir(base) as entries:
                        for entry in entries:
                            self.entries -= 1
                            if self.entries < 0 or time.monotonic() > self.deadline:
                                return None
                            if ((part[0] == "." or entry.name[0] != ".")
                                    and glob_match(entry.name, part)
                                    and (n == len(parts) or entry.is_dir())):
                                matched.append(entry.path)
                except OSError:
                    continue
            if len(matched) > MAX_GLOB_MATCHES:
                return None
            found = matched
        return found


DEADLINE = float("inf")  # set for each Bash command by check_bash
WALK = Walker(False)    # replaced for each pass of check_bash


class OutOfTime(Exception):
    """The analysis of a Bash command ran past DEADLINE."""


def check_time() -> None:
    if time.monotonic() > DEADLINE:
        raise OutOfTime


def strongest(decisions):
    """The first deny, else the first ask, else None."""
    return next((d for kind in (DENY, ASK) for d in decisions if d[0] == kind), None)


def decision(kind: str, reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": f"VALKYRIE evidence protection: {reason}",
    }}))
    sys.exit(0)

# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------


class Word:
    """A shell word as a list of (kind, text) parts.

    kind is 'u' (unquoted), 'd' (inside double quotes), 'q' (literal: single
    quotes, $'...' or a backslash escape) or 'x' (a substitution whose value
    is only known at run time). ``subs`` holds the command text of the
    $(...), backtick and process substitutions inside the word.
    """

    __slots__ = ("parts", "subs")

    def __init__(self, parts=None):
        self.parts = list(parts or [])
        self.subs: list[str] = []

    def add(self, kind: str, text: str) -> None:
        if self.parts and self.parts[-1][0] == kind and kind != "x":
            self.parts[-1] = (kind, self.parts[-1][1] + text)
        else:
            self.parts.append((kind, text))

    @property
    def plain(self):
        """The text of a word with no quoting or expansion at all, else None."""
        if len(self.parts) == 1 and self.parts[0][0] == "u" and "$" not in self.parts[0][1]:
            return self.parts[0][1]
        return None

    @property
    def quoted(self) -> bool:
        return any(kind in "qd" for kind, _ in self.parts)

    @property
    def literal(self) -> str:
        return "".join(UNKNOWN if kind == "x" else text for kind, text in self.parts)


REDIRECT_OPS = ("&>>", "&>", ">>", ">|", ">&", ">", "<<<", "<<-", "<<", "<>", "<&", "<")
OPERATORS = ("&&", "||", ";;&", ";;", ";&", "|&", ";", "&", "|", "(", ")", "\n")


HEREDOC_START_RE = re.compile(r"<<(-?)[ \t]*\\?(['\"]?)([A-Za-z0-9_.@%+:-]+)\2")


def heredoc_bodies(s: str, i: int, pending: list) -> tuple[list[str], int]:
    """Bodies of the here-documents ((delimiter, strip_tabs) pairs) that start
    at ``s[i]``, and the index just past them."""
    bodies, n = [], len(s)
    for delim, strip_tabs in pending:
        lines = []
        while i < n:
            j = s.find("\n", i)
            line = s[i:] if j < 0 else s[i:j]
            i = n if j < 0 else j + 1
            if (line.lstrip("\t") if strip_tabs else line) == delim:
                break
            lines.append(line)
        bodies.append("\n".join(lines))
    return bodies, i


def skip_nested(s: str, j: int, dquoted: bool = False):
    """Index just past the escape, quoted string or nested expansion starting
    at ``s[j]``, or None. Inside double quotes, ' and $' are plain text."""
    c = s[j]
    if c == "\\":
        return j + 2
    if c == "`":
        return backtick_end(s, j) + 1
    if s.startswith("${", j):
        return brace_end(s, j + 1) + 1
    if s.startswith("$(", j):
        return match_paren(s, j + 1) + 1
    if dquoted:
        return None
    if c == '"':
        return skip_dquote(s, j)
    if c == "'":
        k = s.find("'", j + 1)
        if k < 0:
            raise ValueError("unterminated single quote")
        return k + 1
    if s.startswith("$'", j):
        return ansi_c_end(s, j) + 1
    return None


def match_paren(s: str, i: int) -> int:
    """Index of the ')' matching the '(' at ``s[i]`` (quote- and here-doc-aware)."""
    depth, j, n = 0, i, len(s)
    heredocs: list = []
    while j < n:
        c = s[j]
        if c == "<" and s.startswith("<<", j) and not s.startswith("<<<", j):
            m = HEREDOC_START_RE.match(s, j)
            if m:
                heredocs.append((m.group(3), m.group(1) == "-"))
                j = m.end()
                continue
        if c == "\n" and heredocs:
            j = heredoc_bodies(s, j + 1, heredocs)[1]
            heredocs = []
            continue
        k = skip_nested(s, j)
        if k is not None:
            j = k
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        elif c == "#" and (j == 0 or s[j - 1] in " \t\n;|&("):
            k = s.find("\n", j)
            j = n if k < 0 else k
            continue
        j += 1
    raise ValueError("unbalanced parenthesis")


def skip_dquote(s: str, i: int) -> int:
    """Index just past the double-quoted string starting at ``s[i]``."""
    j = i + 1
    while j < len(s):
        if s[j] == '"':
            return j + 1
        k = skip_nested(s, j, dquoted=True)
        j = j + 1 if k is None else k
    raise ValueError("unterminated double quote")


def backtick_end(s: str, i: int) -> int:
    j = i + 1
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == "`":
            return j
        j += 1
    raise ValueError("unterminated backtick")


def unescape_backtick(text: str) -> str:
    return re.sub(r"\\([\\`$])", r"\1", text)


def brace_end(s: str, i: int) -> int:
    """Index of the '}' closing the '{' at ``s[i]`` (for ${...}). As in Bash,
    quotes and nested expansions inside count, in or out of double quotes,
    and a bare '{' does not."""
    j = i + 1
    while j < len(s):
        if s[j] == "}":
            return j
        k = skip_nested(s, j)
        j = j + 1 if k is None else k
    raise ValueError("unterminated ${")


def ansi_c_end(s: str, i: int) -> int:
    """Index of the quote closing the $'...' at ``s[i]``."""
    j = i + 2
    while j < len(s) and s[j] != "'":
        j += 2 if s[j] == "\\" else 1
    if j >= len(s):
        raise ValueError("unterminated $'")
    return j


ANSI_C_RE = re.compile(r"\\(x\{[0-9A-Fa-f]*\}?|x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}"
                       r"|[0-7]{1,3}|c(?:\\\\|.)|.)", re.S)
ANSI_C_SIMPLE = dict(zip("abeEfnrtv\\'\"?", "\a\b\x1b\x1b\f\n\r\t\v\\'\"?"))


def ansi_c(body: str) -> str:
    r"""Value of a $'...' body, decoded as Bash does: \xHH, \x{H...} (low byte)
    and \NNN are bytes, \uHHHH and \UHHHHHHHH are UTF-8, \cX is a control
    character (\c\\ is one escape), unknown escapes keep their backslash, and
    a NUL byte ends the string."""
    out, pos = bytearray(), 0
    for m in ANSI_C_RE.finditer(body):
        out += body[pos:m.start()].encode("utf-8", "surrogateescape")
        esc, pos = m.group(1), m.end()
        kind, rest = esc[0], esc[1:]
        if kind == "x" and rest:
            out.append(int(rest.strip("{}") or "0", 16) & 0xFF)
        elif kind in "uU" and rest:
            code = int(rest, 16)
            out += (chr(code) if code <= 0x10FFFF else "\ufffd").encode("utf-8", "surrogatepass")
        elif kind == "c" and rest:
            out.append(0x7F if rest == "?" else ord(rest[0].upper()) & 0x1F)
        elif kind in "01234567":
            out.append(int(esc, 8) & 0xFF)
        else:
            out += (ANSI_C_SIMPLE.get(esc) or "\\" + esc).encode("utf-8", "surrogateescape")
    out += body[pos:].encode("utf-8", "surrogateescape")
    return bytes(out).split(b"\0", 1)[0].decode("utf-8", "surrogateescape")


def arithmetic(s: str, i: int, j: int) -> bool:
    """True if the parentheses from s[i] to s[j] are ((...)), not a subshell
    in parentheses: Bash runs $((echo a); echo b) as a command."""
    return s.startswith("((", i) and match_paren(s, i + 1) == j - 1


def substitutions_in(text: str, quotes: bool = False) -> list[str]:
    """Command texts of the $(...) and backtick substitutions in here-document
    data or arithmetic, or with ``quotes`` in an unquoted ${...} word, where
    '...' and $'...' outside double quotes are literal."""
    subs, i, dquoted = [], 0, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
        elif quotes and dquoted and text.startswith("${", i):
            j = brace_end(text, i + 1)        # its own quoting context: scan it whole
            subs += substitutions_in(text[i + 2:j])
            i = j + 1
        elif quotes and c == '"':
            dquoted, i = not dquoted, i + 1
        elif quotes and not dquoted and (c == "'" or text.startswith("$'", i)):
            i = skip_nested(text, i)
        elif text.startswith("$(", i):
            j = match_paren(text, i + 1)
            if arithmetic(text, i + 1, j):
                subs += substitutions_in(text[i + 3:j - 1])
            else:
                subs.append(text[i + 2:j])
            i = j + 1
        elif c == "`":
            j = backtick_end(text, i)
            subs.append(unescape_backtick(text[i + 1:j]))
            i = j + 1
        else:
            i += 1
    return subs


class Lexer:
    """Split a Bash command string into word, redirection and operator tokens.

    Tokens: ["word", Word], ["op", str],
    ["redir", op, fd, target Word or None, here-doc body or None, body subs],
    and ["subs", command texts] for the substitutions in a (( )) header.
    Raises ValueError on unbalanced quotes or parentheses.
    """

    def __init__(self, text: str):
        self.s = text
        self.tokens: list[list] = []
        self.word: Word | None = None
        self.redir: list | None = None       # redirection waiting for its target
        self.heredocs: list = []             # (token, delimiter, quoted, strip_tabs)
        self.in_dbracket = False

    def run(self) -> list[list]:
        s, n, i = self.s, len(self.s), 0
        while i < n:
            c = s[i]
            if c == "\\":
                if s.startswith("\\\n", i):           # line continuation
                    i += 2
                    continue
                self.part("q", s[i + 1:i + 2] or "\\")
                i += 2
            elif c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ValueError("unterminated single quote")
                self.part("q", s[i + 1:j])
                i = j + 1
            elif c == '"':
                i = self.dquote(i)
            elif c == "`":
                j = backtick_end(s, i)
                self.sub(unescape_backtick(s[i + 1:j]))
                i = j + 1
            elif c == "$":
                i = self.dollar(i, "u")
            elif c in " \t\r" or (c == "\n" and self.in_dbracket):
                self.end_word()
                i += 1
            elif c == "#" and self.word is None:
                j = s.find("\n", i)
                i = n if j < 0 else j
            elif self.in_dbracket and c in "<>&|()":
                self.part("u", c)
                i += 1
            elif c in "<>" and s.startswith("(", i + 1):  # process substitution
                j = match_paren(s, i + 1)
                self.sub(s[i + 2:j])
                i = j + 1
            elif c in "<>" or s.startswith("&>", i):
                i = self.redirect(i)
            elif c in ";&|()\n":
                i = self.operator(i)
            else:
                self.part("u", c)
                i += 1
        self.end_word()
        return self.tokens

    # -- word building -----------------------------------------------------
    def part(self, kind: str, text: str) -> None:
        if self.word is None:
            self.word = Word()
        self.word.add(kind, text)

    def sub(self, inner: str) -> None:
        self.part("x", "")
        self.word.subs.append(inner)

    def end_word(self) -> None:
        word, self.word = self.word, None
        if word is None:
            return
        if self.redir is not None:
            tok, self.redir = self.redir, None
            tok[3] = word
            if tok[1] in ("<<", "<<-"):
                self.heredocs.append((tok, word.literal, word.quoted or "\\" in word.literal,
                                      tok[1] == "<<-"))
            return
        plain = word.plain
        last = self.tokens[-1] if self.tokens else None
        at_start = last is None or last[0] == "op" or (last[0] == "word"
                                                        and last[1].plain in RESERVED)
        if plain == "[[" and at_start:
            self.in_dbracket = True
        elif plain == "]]":
            self.in_dbracket = False
        self.tokens.append(["word", word])

    def dquote(self, i: int) -> int:
        s, n = self.s, len(self.s)
        i += 1
        buf: list[str] = []

        def flush():
            if buf:
                self.part("d", "".join(buf))
                buf.clear()
            elif self.word is None:
                self.part("d", "")
        while True:
            if i >= n:
                raise ValueError("unterminated double quote")
            c = s[i]
            if c == '"':
                flush()
                return i + 1
            if c == "\\" and i + 1 < n and s[i + 1] in '$`"\\\n':
                flush()
                if s[i + 1] != "\n":
                    self.part("q", s[i + 1])
                i += 2
            elif s.startswith("$(", i) or s.startswith("${", i):
                flush()
                i = self.dollar(i, "d")
            elif c == "`":
                flush()
                j = backtick_end(s, i)
                self.sub(unescape_backtick(s[i + 1:j]))
                i = j + 1
            else:
                buf.append(c)
                i += 1

    def dollar(self, i: int, kind: str) -> int:
        s = self.s
        if kind == "u" and s.startswith("$'", i):       # ANSI-C quoting
            j = ansi_c_end(s, i)
            self.part("q", ansi_c(s[i + 2:j]))
            return j + 1
        if kind == "u" and s.startswith('$"', i):        # locale string
            return i + 1
        if s.startswith("$(", i):
            j = match_paren(s, i + 1)
            if arithmetic(s, i + 1, j):
                self.part("x", "")
                self.word.subs.extend(substitutions_in(s[i + 3:j - 1]))
            else:
                self.sub(s[i + 2:j])
            return j + 1
        if s.startswith("${", i):
            j = brace_end(s, i + 1)
            body = s[i + 2:j]
            if re.search(r"[\"'\\`]|\$[({]", body):    # nested quoting or expansion
                # ${NAME:-word} (or -, =, ?) is NAME's value when NAME is set.
                m = re.match(r"[A-Za-z_][A-Za-z0-9_]*:?[-=?]", body)
                if m:
                    self.part(kind, "${" + m.group(0) + "}")
                else:
                    self.part("x", "")
                self.word.subs.extend(substitutions_in(body, quotes=kind == "u"))
            else:
                self.part(kind, s[i:j + 1])
            return j + 1
        self.part(kind, "$")
        return i + 1

    # -- redirections and operators ----------------------------------------
    def redirect(self, i: int) -> int:
        fd = None
        if self.word is not None:
            parts = self.word.parts
            if (len(parts) == 1 and parts[0][0] == "u"
                    and re.fullmatch(r"[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}", parts[0][1])):
                fd, self.word = parts[0][1], None
            else:
                self.end_word()
        op = next(o for o in REDIRECT_OPS if self.s.startswith(o, i))
        tok = ["redir", op, fd, None, None, []]
        self.tokens.append(tok)
        self.redir = tok
        return i + len(op)

    def operator(self, i: int) -> int:
        s = self.s
        self.end_word()
        self.redir = None
        last = self.tokens[-1] if self.tokens else None
        at_start = last is None or last[0] == "op"
        after_for = last is not None and last[0] == "word" and last[1].plain == "for"
        if s.startswith("((", i) and (at_start or after_for):   # arithmetic command?
            check_time()                     # each scan is O(n); nested '((' repeat it
            j = match_paren(s, i)
            if arithmetic(s, i, j):
                self.tokens.append(["subs", substitutions_in(s[i + 2:j - 1])])
                self.tokens.append(["op", ";"])
                return j + 1
        op = next(o for o in OPERATORS if s.startswith(o, i))
        self.tokens.append(["op", op])
        if op == "\n" and self.heredocs:
            return self.read_heredocs(i + 1)
        return i + len(op)

    def read_heredocs(self, i: int) -> int:
        bodies, i = heredoc_bodies(self.s, i, [(d, strip) for _, d, _, strip in self.heredocs])
        for (tok, _, quoted, _), body in zip(self.heredocs, bodies):
            tok[4] = body
            if not quoted:          # unquoted delimiter: $(...) in the body runs
                tok[5] = substitutions_in(body)
        self.heredocs = []
        return i


def lex(text: str) -> list[list]:
    return Lexer(text).run()

# ---------------------------------------------------------------------------
# Expansion
# ---------------------------------------------------------------------------


class Arg:
    """An expanded word: candidate values (value, is_glob).

    A value containing UNKNOWN has a part only known at run time.
    """

    __slots__ = ("cands",)

    def __init__(self, cands):
        self.cands = cands or [("", False)]

    @classmethod
    def lit(cls, text: str) -> "Arg":
        return cls([(text, False)])

    @property
    def text(self) -> str:
        return self.cands[0][0]

    def tail(self, k: int) -> "Arg":
        return Arg([(v[k:], g) for v, g in self.cands])

    def show(self) -> str:
        return self.text.replace(UNKNOWN, "$…")


VAR_RE = re.compile(r"\$(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([0-9@*#?$!-]))")
ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?)=")
GLOB_CHARS = re.compile(r"[*?\[]")


def brace_expand(text: str) -> list[str]:
    """Expand the first {a,b} or {1..3} group (recursively for the rest)."""
    m = re.search(r"\{([^{}]*)\}", text)
    if not m:
        return [text]
    body = m.group(1)
    rng = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", body)
    if rng:
        a, b = int(rng.group(1)), int(rng.group(2))
        step = 1 if b >= a else -1
        items = [str(x) for x in itertools.islice(range(a, b + step, step), MAX_CANDIDATES)]
    elif "," in body:
        items = body.split(",")
    else:
        head, rest = text[:m.end()], text[m.end():]
        return [head + r for r in brace_expand(rest)]
    out = []
    for item in items:
        out.extend(brace_expand(text[:m.start()] + item + text[m.end():]))
        if len(out) > MAX_CANDIDATES:
            break
    return out


def lookup(ref: str, env: dict):
    """Values of a parameter reference (list of (value, is_glob)) or None."""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ref):
        return env.get(ref)
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(:?[-=?])(.*)", ref, re.S)
    if m:                                  # ${NAME:-default}: known only if NAME is set
        values = env.get(m.group(1))
        return values if values and all(v for v, _ in values) else None
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(%%?)(.*)", ref, re.S)
    if m and env.get(m.group(1)):          # ${NAME%suffix}, ${NAME%%suffix}
        out, pattern = [], m.group(3)
        for value, is_glob in env[m.group(1)]:
            if not is_glob and "$" not in pattern and len(value) <= EXACT_SUFFIX_MAX:
                cuts = range(len(value) + 1) if m.group(2) == "%%" else range(len(value), -1, -1)
                result = value                         # remove the shortest/longest match
                for k in cuts:
                    if k % 256 == 0:
                        check_time()
                    if glob_match(value[k:], pattern):
                        result = value[:k]
                        break
                out.append((result, False))
            elif "/" not in pattern:                   # the directory is kept
                directory = value[:value.rfind("/") + 1] if "/" in value else "./"
                out.append((directory + UNKNOWN, is_glob))
            else:
                return None
        return out
    return None


def expand(word: Word, env: dict) -> Arg:
    check_time()
    cands = [("", False)]
    for index, (kind, text) in enumerate(word.parts):
        if kind == "x":
            pieces = [[(UNKNOWN, False)]]
        elif kind == "q":
            pieces = [[(text, False)]]
        else:
            if kind == "u" and index == 0 and text.startswith("~"):
                head, sep, rest = text.partition("/")
                home = env.get("HOME") if head == "~" else None
                if head == "~" and home:
                    text = home[0][0] + sep + rest
                else:
                    text = os.path.expanduser(head) + sep + rest
            pieces = []
            pos = 0
            for m in VAR_RE.finditer(text):
                pieces.append(_literal_piece(text[pos:m.start()], kind))
                ref = m.group(1) if m.group(1) is not None else (m.group(2) or m.group(3))
                values = lookup(ref, env) if not m.group(3) else None
                pieces.append(values if values else [(UNKNOWN, False)])
                pos = m.end()
            pieces.append(_literal_piece(text[pos:], kind))
        for alternatives in pieces:
            cands = [(v + a, g or ag) for v, g in cands for a, ag in alternatives]
            if len(cands) > MAX_CANDIDATES:
                cands = [(v + UNKNOWN, g) for v, g in cands[:MAX_CANDIDATES]]
    return Arg(cands)


def _literal_piece(text: str, kind: str) -> list:
    if kind != "u":
        return [(text, False)]
    return [(t, bool(GLOB_CHARS.search(t))) for t in brace_expand(text)]


def environment(cwd) -> dict:
    env = {k: [(v, False)] for k, v in os.environ.items()}
    env["PWD"] = [(cwd, False)] if cwd else None
    env["OLDPWD"] = None
    return env

# ---------------------------------------------------------------------------
# Option parsing
# ---------------------------------------------------------------------------


def canon_long(name: str, longs) -> str:
    """Resolve a (possibly abbreviated) long option against known names.

    getopt_long accepts any unique prefix. Matching against a subset of a
    tool's real options is safe: if the prefix is unique in the subset but
    ambiguous in the tool, the tool itself rejects the command.
    """
    if name in longs or len(name) < 3:
        return name
    matches = [x for x in longs if x.startswith(name)]
    return matches[0] if len(matches) == 1 else name


def parse_opts(args, short_val="", long_val=(), long_flags=(), short_opt="",
               stop_at_operand=False):
    """getopt-style split into (operands, options).

    ``options`` is a list of (name, value Arg or None). A short option in
    ``short_val`` takes the rest of its cluster or the next word; one in
    ``short_opt`` takes only an attached value (sed -i.bak).
    """
    operands, options = [], []
    longs = tuple(long_val) + tuple(long_flags)
    i = 0
    while i < len(args):
        arg = args[i]
        t = arg.text
        if t == "--":
            operands.extend(args[i + 1:])
            break
        if t.startswith("--") and len(t) > 2:
            name, eq, _ = t.partition("=")
            canon = canon_long(name, longs)
            value = arg.tail(len(name) + 1) if eq else None
            if canon in long_val and not eq and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            options.append((canon, value))
            i += 1
            continue
        if t.startswith("-") and len(t) > 1 and t[1] != UNKNOWN:
            k = 1
            while k < len(t):
                ch = t[k]
                if ch in short_val:
                    if k + 1 < len(t):
                        value = arg.tail(k + 1)
                    elif i + 1 < len(args):
                        value = args[i + 1]
                        i += 1
                    else:
                        value = None
                    options.append(("-" + ch, value))
                    break
                if ch in short_opt:
                    options.append(("-" + ch, arg.tail(k + 1) if k + 1 < len(t) else None))
                    break
                options.append(("-" + ch, None))
                k += 1
            i += 1
            continue
        operands.append(arg)
        if stop_at_operand:
            operands.extend(args[i + 1:])
            break
        i += 1
    return operands, options


def has(options, *names) -> bool:
    return any(name in names for name, _ in options)


def values(options, *names) -> list:
    return [value for name, value in options if name in names and value is not None]


def is_remote(arg: Arg) -> bool:
    return bool(re.match(r"^[^/]*:", arg.text)) or arg.text.startswith("rsync://")


DOT = Arg.lit(".")

# ---------------------------------------------------------------------------
# Per-command effects
# ---------------------------------------------------------------------------
# An effect is (Arg, decision if it is inside evidence, decision if it contains
# evidence, description[, cwd override]).


def writer_effects(name, args):
    short_val, long_val, rec_short, rec_long = WRITERS[name]
    operands, opts = parse_opts(args, short_val, long_val, rec_long)
    if name == "mknod":
        operands = operands[:1]
    recursive = any(n in rec_long or (len(n) == 2 and n[1] in rec_short) for n, _ in opts)
    what = "would delete or modify" if recursive else "would modify"
    return [(o, DENY, DENY if recursive else None, what) for o in operands if o.text != "-"]


def ownership_effects(name, args):
    """chmod/chown/chgrp: the first operand is a MODE/OWNER/GROUP unless
    --reference is given (a chmod mode may look like an option: -w).
    chattr: attribute modes start with + - or =."""
    flags = "RVf" if name == "chattr" else "RcfvhHLP"
    longs = ("--reference", "--recursive", "--from", "--changes", "--silent", "--quiet",
             "--verbose", "--dereference", "--no-dereference", "--preserve-root",
             "--no-preserve-root")
    targets, recursive, reference, mode_seen, end = [], False, False, False, False
    i = 0
    while i < len(args):
        arg, t = args[i], args[i].text
        i += 1
        if not end and t == "--":
            end = True
            continue
        if not end and t.startswith("--"):
            canon = canon_long(t.partition("=")[0], longs)
            recursive = recursive or canon == "--recursive"
            if canon in ("--reference", "--from"):
                reference = reference or canon == "--reference"
                i += 0 if "=" in t else 1
            continue
        if not end and name == "chattr" and t[:1] in "+-=" and len(t) > 1:
            if t in ("-v", "-p"):
                i += 1
            recursive = recursive or bool(re.fullmatch(r"-[RVf]*R[RVf]*", t))
            continue
        if not end and t.startswith("-") and len(t) > 1 and t[1] != UNKNOWN:
            if re.fullmatch(f"-[{flags}]+", t):
                recursive = recursive or "R" in t
            else:
                mode_seen = True            # a chmod mode such as -w
            continue
        if name != "chattr" and not reference and not mode_seen:
            mode_seen = True                # MODE / OWNER / GROUP operand
            continue
        targets.append(arg)
    return [(t, DENY, DENY if recursive else None, "would modify") for t in targets]


def wipefs_effects(args):
    operands, opts = parse_opts(args, "otO", ("--offset", "--types", "--output"),
                                ("--all", "--no-act"))
    if has(opts, "-n", "--no-act") or not has(opts, "-a", "--all", "-o", "--offset"):
        return []
    return [(o, DENY, None, "would erase signatures on") for o in operands]


def mv_effects(args):
    operands, opts = parse_opts(args, "tS", ("--target-directory", "--suffix"),
                                ("--no-target-directory",))
    dests = values(opts, "-t", "--target-directory")
    if not dests and len(operands) >= 2:
        dests, operands = [operands[-1]], operands[:-1]
    return ([(s, DENY, DENY, "would move") for s in operands]
            + [(d, DENY, None, "destination") for d in dests])


COPY_SPECS = {
    "cp": ("St", ("--suffix", "--target-directory", "--sparse", "--no-preserve"), "rRa",
           ("--recursive", "--archive")),
    "install": ("gmoSt", ("--group", "--mode", "--owner", "--suffix", "--target-directory",
                          "--strip-program"), "", ()),
    "ln": ("St", ("--suffix", "--target-directory"), "", ()),
    "scp": ("cDFiJloPSX", (), "r", ()),
    "rsync": ("eTfBM", ("--rsh", "--filter", "--exclude", "--include", "--exclude-from",
                        "--include-from", "--files-from", "--log-file", "--backup-dir",
                        "--partial-dir", "--temp-dir", "--compare-dest", "--copy-dest",
                        "--link-dest", "--chmod", "--chown", "--block-size", "--max-size",
                        "--min-size", "--timeout", "--port", "--bwlimit", "--out-format",
                        "--suffix", "--rsync-path", "--remote-option", "--password-file",
                        "--iconv", "--info", "--debug", "--usermap", "--groupmap",
                        "--write-batch", "--only-write-batch", "--read-batch"), "ra",
              ("--recursive", "--archive")),
}
RSYNC_WRITE_OPTIONS = ("--log-file", "--backup-dir", "--partial-dir", "--temp-dir", "-T",
                       "--write-batch", "--only-write-batch")


def copy_effects(name, args):
    short_val, long_val, rec_short, rec_long = COPY_SPECS[name]
    flags = rec_long + ("--no-target-directory", "--directory", "--remove-source-files",
                        "--remove-sent-files")
    operands, opts = parse_opts(args, short_val, long_val, flags)
    if name == "install" and has(opts, "-d", "--directory"):
        return [(o, DENY, None, "would create") for o in operands]
    recursive = any(n in rec_long or (len(n) == 2 and n[1] in rec_short) for n, _ in opts)
    dests = values(opts, "-t", "--target-directory")
    sources = operands
    if not dests and len(operands) >= 2:
        dests, sources = [operands[-1]], operands[:-1]
    elif not dests and len(operands) == 1 and name == "ln":
        dests = [DOT]                   # ln TARGET: the link is created in the cwd
    effects = [(d, DENY, ASK if recursive else None, "destination")
               for d in dests if not is_remote(d)]
    if name == "rsync":
        if any(n.startswith("--del") for n, _ in opts):
            effects += [(d, DENY, DENY, "--delete destination") for d in dests if not is_remote(d)]
        if has(opts, "--remove-source-files", "--remove-sent-files"):
            effects += [(s, DENY, DENY, "would remove source") for s in sources
                        if not is_remote(s)]
        effects += [(v, DENY, None, f"{n} target") for n, v in opts
                    if n in RSYNC_WRITE_OPTIONS and v is not None]
    return effects


DD_KEYS = ("of", "hof", "ofs", "log", "hlog", "mlog", "errlog", "hashlog", "md5log",
           "sha1log", "sha256log", "sha384log", "sha512log")


def dd_effects(args):
    out = []
    for a in args:
        key, eq, _ = a.text.partition("=")
        if eq and key in DD_KEYS:
            out.append((a.tail(len(key) + 1), DENY, None, f"{key}= target"))
    return out


SED_LONGS = ("--expression", "--file", "--line-length", "--in-place", "--quiet", "--silent",
             "--debug", "--follow-symlinks", "--null-data", "--zero-terminated", "--posix",
             "--regexp-extended", "--separate", "--sandbox", "--unbuffered", "--binary",
             "--help", "--version")


def sed_effects(args):
    operands, opts = parse_opts(args, "efl", ("--expression", "--file", "--line-length"),
                                SED_LONGS, short_opt="i")
    if not has(opts, "-i", "--in-place"):
        return []
    files = operands if has(opts, "-e", "--expression", "-f", "--file") else operands[1:]
    return [(f, DENY, None, "-i would edit in place") for f in files]


def perl_effects(args):
    operands, opts = parse_opts(args, "eEIMm", short_opt="il0CdDx", stop_at_operand=True)
    if not has(opts, "-i"):
        return []
    files = operands if has(opts, "-e", "-E") else operands[1:]
    return [(f, DENY, None, "-i would edit in place") for f in files]


def compressor_effects(name, args):
    short_val, long_val, ro_short, rec_short = COMPRESSORS[name]
    flags = READ_ONLY_COMPRESS_LONG + ("--recursive", "--rm", "--keep", "--multiple",
                                        "--decompress", "--force")
    operands, opts = parse_opts(args, short_val, long_val, flags)
    operands = [o for o in operands if o.text != "-"]
    if any(n in READ_ONLY_COMPRESS_LONG or (len(n) == 2 and n[1] in ro_short) for n, _ in opts):
        return []
    recursive = any(n == "--recursive" or (len(n) == 2 and n[1] in rec_short) for n, _ in opts)
    outputs = values(opts, "-o", "--output-dir-flat", "--output-dir-mirror")
    if name in ("lz4", "unlz4") and not has(opts, "-m", "--multiple") and not recursive \
            and len(operands) == 2:
        outputs, operands = [operands[1]], operands[:1]
    if outputs:
        effects = [(o, DENY, None, "output") for o in outputs]
        if has(opts, "--rm"):
            effects += [(o, DENY, DENY if recursive else None, "--rm would delete")
                        for o in operands]
        return effects
    return [(o, DENY, DENY if recursive else None,
             "would write its output next to (or replace)") for o in operands]


TAR_SHORT_VAL = "bCfFgHIKLNTVX"
TAR_LONG_VAL = ("--file", "--directory", "--files-from", "--exclude-from",
                "--listed-incremental", "--to-command", "--blocking-factor", "--format",
                "--transform", "--xform", "--owner", "--group", "--mode", "--mtime", "--newer",
                "--after-date", "--label", "--volno-file", "--info-script",
                "--new-volume-script", "--use-compress-program", "--rsh-command",
                "--exclude", "--strip-components", "--index-file", "--starting-file",
                "--tape-length")
TAR_LONG_FLAGS = ("--extract", "--get", "--list", "--create", "--append", "--update",
                  "--catenate", "--concatenate", "--delete", "--diff", "--compare",
                  "--to-stdout", "--remove-files", "--test-label")


def tar_effects(args, cwd):
    if args and not args[0].text.startswith("-") and UNKNOWN not in args[0].text:
        # Old-style bundled options ("xzf archive"): option values follow in order.
        letters, rest, k, expanded = args[0].text, args[1:], 0, []
        for ch in letters:
            if ch in TAR_SHORT_VAL and k < len(rest):
                expanded.append(Arg.lit("-" + ch))
                expanded.append(rest[k])
                k += 1
            else:
                expanded.append(Arg.lit("-" + ch))
        args = expanded + rest[k:]
    operands, opts = parse_opts(args, TAR_SHORT_VAL, TAR_LONG_VAL, TAR_LONG_FLAGS)
    names = {n for n, _ in opts}
    archive = (values(opts, "-f", "--file") or [None])[-1]
    dirs = values(opts, "-C", "--directory")
    effects = [(v, DENY, None, "--index-file target") for v in values(opts, "--index-file")]
    if names & {"-x", "--extract", "--get"}:
        if not names & {"-O", "--to-stdout"}:
            effects.append((dirs[-1] if dirs else DOT, DENY, ASK, "extraction destination"))
    elif names & {"-c", "--create", "-r", "--append", "-u", "--update", "-A", "--catenate",
                  "--concatenate", "--delete"}:
        if archive is not None and archive.text != "-":
            effects.append((archive, DENY, None, "archive written"))
        if "--remove-files" in names:
            base = resolve_dir(dirs[-1], cwd) if dirs else cwd
            effects += [(o, DENY, DENY, "--remove-files would delete", base) for o in operands]
    return effects


def unzip_effects(args):
    dest, operands, read_only, timestamp = None, [], False, False
    i = 0
    while i < len(args):
        arg, t = args[i], args[i].text
        i += 1
        if t == "-x":                       # exclusion list runs to the next option
            while i < len(args) and not args[i].text.startswith("-"):
                i += 1
            continue
        if t.startswith("-") and len(t) > 1 and t[1] != UNKNOWN:
            for k, ch in enumerate(t[1:], start=1):
                if ch in "ltvpczZ":
                    read_only = True
                elif ch == "T":
                    timestamp = True
                elif ch in "dPOI":
                    value = arg.tail(k + 1) if k + 1 < len(t) else (args[i] if i < len(args) else None)
                    if k + 1 >= len(t):
                        i += 1
                    if ch == "d":
                        dest = value
                    break
            continue
        operands.append(arg)
    if not operands:
        return []
    effects = [(operands[0], DENY, None, "-T would retimestamp")] if timestamp else []
    if not read_only:
        effects.append((dest or DOT, DENY, ASK, "extraction destination"))
    return effects


def sevenzip_effects(args):
    positionals = [a for a in args if not a.text.startswith("-")]
    switches = [a for a in args if a.text.startswith("-")]
    if not positionals:
        return []
    command, rest = positionals[0].text.lower(), positionals[1:]
    effects = [(s.tail(2), DENY, None, "-w work directory") for s in switches
               if s.text.startswith("-w") and len(s.text) > 2]
    if command in ("x", "e"):
        if not any(s.text == "-so" for s in switches):
            outs = [s.tail(2) for s in switches if s.text.startswith("-o") and len(s.text) > 2]
            effects.append((outs[-1] if outs else DOT, DENY, ASK, "extraction destination"))
    elif command in ("a", "u", "d", "rn") and rest:
        effects.append((rest[0], DENY, None, "archive written"))
        if any(s.text == "-sdel" for s in switches):
            effects += [(f, DENY, DENY, "-sdel would delete") for f in rest[1:]]
    return effects


def unrar_effects(args):
    positionals = [a for a in args if not a.text.startswith("-")]
    switches = [a for a in args if a.text.startswith("-")]
    if not positionals:
        return []
    command, rest = positionals[0].text.lower(), positionals[1:]
    if command not in ("e", "x"):
        return []
    outs = [s.tail(3) for s in switches if s.text.startswith("-op") and len(s.text) > 3]
    if not outs and len(rest) >= 2 and rest[-1].text.endswith("/"):
        outs = [rest[-1]]
    return [(outs[-1] if outs else DOT, DENY, ASK, "extraction destination")]


def cpio_effects(args):
    operands, opts = parse_opts(args, "FOIDHMRCE", ("--file", "--directory", "--format",
                                                    "--message", "--owner", "--io-size",
                                                    "--pattern-file"),
                                ("--extract", "--create", "--pass-through", "--list"))
    names = {n for n, _ in opts}
    if names & {"-t", "--list"}:
        return []
    if names & {"-i", "--extract"}:
        dirs = values(opts, "-D", "--directory")
        return [(dirs[-1] if dirs else DOT, DENY, ASK, "extraction destination")]
    if names & {"-o", "--create"}:
        return [(v, DENY, None, "archive written") for v in values(opts, "-F", "-O", "--file")]
    if names & {"-p", "--pass-through"} and operands:
        return [(operands[-1], DENY, ASK, "pass-through destination")]
    return []


def split_effects(name, args):
    if name == "split":
        operands, opts = parse_opts(args, "abClnt", ("--suffix-length", "--bytes",
                                                     "--line-bytes", "--lines", "--number",
                                                     "--additional-suffix", "--filter",
                                                     "--separator"))
        prefix = operands[1] if len(operands) >= 2 else Arg.lit("x")
    else:
        operands, opts = parse_opts(args, "fbn", ("--prefix", "--suffix-format", "--digits"))
        prefix = (values(opts, "-f", "--prefix") or [Arg.lit("xx")])[-1]
    return [(prefix, DENY, None, "output prefix")]


def patch_effects(args, cwd):
    operands, opts = parse_opts(args, "BDdFgiopruVYz", (
        "--prefix", "--ifdef", "--directory", "--fuzz", "--get", "--input", "--output",
        "--strip", "--reject-file", "--version-control", "--basename-prefix", "--suffix"),
        ("--dry-run",))
    if has(opts, "--dry-run"):
        return []
    effects = [(v, DENY, None, "output") for v in values(opts, "-o", "--output", "-r",
                                                          "--reject-file")]
    if values(opts, "-o", "--output"):
        return effects
    if operands:
        return effects + [(operands[0], DENY, None, "would patch")]
    dirs = values(opts, "-d", "--directory")
    return effects + [(dirs[-1] if dirs else DOT, DENY, ASK, "files named in the patch under")]


def sort_effects(args):
    _, opts = parse_opts(args, "kSTto", ("--key", "--buffer-size", "--temporary-directory",
                                         "--field-separator", "--output", "--files0-from",
                                         "--batch-size", "--compress-program", "--parallel",
                                         "--random-source", "--sort"))
    return [(v, DENY, None, f"{n} target") for n, v in opts
            if n in ("-o", "--output", "-T", "--temporary-directory") and v is not None]


def uniq_effects(args):
    operands, _ = parse_opts(args, "fsw", ("--skip-fields", "--skip-chars", "--check-chars"))
    return [(operands[1], DENY, None, "output file")] if len(operands) >= 2 else []


def xxd_effects(args):
    """xxd [options] [infile [outfile]]; -r patches outfile without truncating."""
    operands, i = [], 0
    while i < len(args):
        t = args[i].text
        i += 1
        if t in ("-c", "-cols", "-g", "-groupsize", "-l", "-len", "-n", "-name", "-o", "-s",
                 "-seek", "-R"):
            i += 1
        elif t.startswith("-") and len(t) > 1:
            continue
        else:
            operands.append(args[i - 1])
    return [(operands[1], DENY, None, "output file")] if len(operands) >= 2 else []


def file_effects(args):
    """file -C compiles a magic file into the current directory."""
    _, opts = parse_opts(args, "efFmP", ("--exclude", "--separator", "--magic-file",
                                         "--parameter"), ("--compile",))
    return [(DOT, DENY, None, "-C writes magic.mgc into")] if has(opts, "-C", "--compile") else []


MOUNT_SHORT_VAL = "otOTNLU"
MOUNT_LONG_VAL = ("--options", "--types", "--test-opts", "--fstab", "--namespace", "--label",
                  "--uuid", "--target", "--source")


def mount_effects(args):
    operands, opts = parse_opts(args, MOUNT_SHORT_VAL, MOUNT_LONG_VAL,
                                ("--read-only", "--rw", "--read-write", "--bind", "--rbind"))
    read_only = remount = False
    for n, v in opts:                       # the last ro/rw setting wins
        if n in ("-r", "--read-only"):
            read_only = True
        elif n in ("-w", "--rw", "--read-write"):
            read_only = False
        elif n in ("-o", "--options") and v is not None:
            for opt in v.text.split(","):
                if opt in ("ro", "rw"):
                    read_only = opt == "ro"
                remount = remount or opt == "remount"
    operands += values(opts, "--source", "--target")
    if read_only:
        return []
    return [(o, DENY, ASK if remount else None, "mount without 'ro' (read-write by default) on")
            for o in operands]


def losetup_effects(args):
    operands, opts = parse_opts(args, "objO", ("--offset", "--sizelimit", "--sector-size",
                                               "--associated", "--output"),
                                ("--read-only", "--detach", "--detach-all", "--list", "--all"))
    if has(opts, "-r", "--read-only", "-d", "--detach", "-D", "--detach-all", "-l", "--list",
           "-a", "--all", "-j", "--associated"):
        return []
    return [(o, DENY, None, "loop device without -r is writable for") for o in operands]


def fsck_effects(name, args):
    if name == "ntfsfix":
        operands, opts = parse_opts(args, "", (), ("--no-action",))
        safe = has(opts, "-n", "--no-action")
    elif name == "xfs_repair":
        operands, opts = parse_opts(args, "lrmcot")
        safe = has(opts, "-n")
    else:
        operands, opts = parse_opts(args, "bBClLjEzt")
        safe = has(opts, "-n", "-N")
    return [] if safe else [(o, DENY, None, "would check and repair (use -n)")
                            for o in operands]


def kpartx_effects(args):
    operands, opts = parse_opts(args, "p")
    if has(opts, "-r") or not has(opts, "-a", "-u"):
        return []
    return [(o, DENY, None, "read-write partition mappings (use -r) for") for o in operands]


NUMBER_RE = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")


def output_option_effects(norm, args):
    """Values of options that name a written path."""
    spec = OUTPUT_OPTIONS.get(norm, ())
    if norm in EZ_TOOLS:
        spec = EZ_OUTPUT_OPTIONS
    generic = () if norm in NO_GENERIC_OUTPUT else GENERIC_OUTPUT_LONG
    longs = tuple(o for o in spec if o.startswith("--")) + generic
    shorts = [o for o in spec if not o.startswith("--")]
    effects, i = [], 0
    while i < len(args):
        arg, t = args[i], args[i].text
        i += 1
        if t == "--":
            break
        nxt = args[i] if i < len(args) and not args[i].text.startswith("-") else None
        if nxt is not None and (NUMBER_RE.fullmatch(nxt.text) or nxt.text == "-"):
            nxt = None          # an offset (Volatility 2 "-o 0x8123") or stdout
        if t.startswith("--"):
            name, eq, _ = t.partition("=")
            canon = canon_long(name, longs) if longs else name
            if canon in longs:
                value = arg.tail(len(name) + 1) if eq else nxt
                if value is not None:
                    effects.append((value, DENY, None, f"{canon} target"))
                    i += 0 if eq else 1
            continue
        if not t.startswith("-") or len(t) < 2:
            continue
        if t in shorts:
            if nxt is not None:
                effects.append((nxt, DENY, None, f"{t} target"))
                i += 1
        elif norm not in WORD_OPTION_TOOLS:
            for opt in shorts:
                if len(opt) == 2 and opt[1] in t[1:]:
                    k = t.index(opt[1], 1)
                    if k + 1 < len(t):
                        if t[k + 1:] != "-":
                            effects.append((arg.tail(k + 1), DENY, None, f"{opt} target"))
                    elif nxt is not None:
                        effects.append((nxt, DENY, None, f"{opt} target"))
                        i += 1
                    break
    return effects


def normalize(name: str) -> str:
    """Canonical tool name: vol.py -> vol, mkfs.ext4 -> mkfs, python3.11 -> python."""
    for suffix in (".py", ".exe", ".dll"):
        if name.lower().endswith(suffix) and len(name) > len(suffix):
            name = name[:-len(suffix)]
    low = name.lower()
    if low in ("vol", "vol3", "volatility", "volatility3"):
        return "vol"
    if low.startswith("mkfs"):
        return "mkfs"
    if low.startswith("fsck.") and low not in FSCK:
        return "fsck"
    if low in EZ_TOOLS:
        return low
    base = re.sub(r"[0-9.]+$", "", low)
    if base and base in INTERPRETERS:
        return base
    return name


def resolve_dir(arg: Arg, cwd):
    """Lexical absolute directory for ``arg`` or None if not knowable."""
    if len(arg.cands) != 1:
        return None
    value, is_glob = arg.cands[0]
    if UNKNOWN in value or not value:
        return None
    if not os.path.isabs(value):
        if cwd is None:
            return None
        value = os.path.join(cwd, value)
    value = os.path.normpath(value)
    if is_glob and GLOB_CHARS.search(value):
        matches = None if UNKNOWN in value else WALK.glob(value)
        return matches[0] if matches and len(matches) == 1 else None
    return value

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


class State:
    def __init__(self, cwd, env):
        self.cwd = cwd
        self.old_cwd = None
        self.env = env
        self.dirstack: list = []
        self.subshells: list = []
        self.expect_pattern = False


class Analyzer:
    def __init__(self, roots, root_texts):
        self.roots = roots
        self.root_texts = root_texts
        self.decisions: list[tuple[str, str]] = []
        self.pending: list[str] = []        # run-time-only targets; ask if evidence is in scope
        self.seen: list[tuple[Arg, str]] = []
        self.text = ""
        self.cache: dict = {}

    # -- results -------------------------------------------------------------
    def flag(self, kind: str, reason: str) -> None:
        self.decisions.append((kind, reason))

    def result(self):
        if self.pending and self.evidence_in_scope():
            self.flag(ASK, self.pending[0])
        return strongest(self.decisions)

    def strong_mention(self, text: str) -> bool:
        return bool(EVIDENCE_PATH_IN_TEXT_RE.search(text)) or any(r in text for r in self.root_texts)

    def evidence_in_scope(self) -> bool:
        if self.strong_mention(self.text) or EVIDENCE_WORD_RE.search(self.text):
            return True
        return any(self.classify(arg, cwd)[0] for arg, cwd in self.seen)

    # -- paths ---------------------------------------------------------------
    def inside(self, path) -> bool:
        return path is not None and self.memo(is_evidence_abs, path)

    def contains(self, path) -> bool:
        return path is not None and self.memo(contains_evidence_abs, path)

    def memo(self, test, path) -> bool:
        if (test, path) not in self.cache:
            self.cache[test, path] = test(known_part(path), self.roots)
        return self.cache[test, path]

    def classify(self, arg: Arg, cwd):
        """(inside, contains, maybe, unknown) for an expanded word.

        maybe: only known at run time, under a directory that contains evidence
        (or, for a value that may be relative, with such a working directory).
        unknown: only known at run time, location not knowable.
        """
        inside = contains = maybe = unknown = False
        for value, is_glob in dict.fromkeys(arg.cands):
            if not value.startswith("/"):
                if cwd is None or value.startswith(UNKNOWN):    # anywhere, or under the cwd
                    unknown = True
                    maybe = maybe or (cwd is not None and (self.inside(cwd) or self.contains(cwd)))
                    continue
                value = os.path.join(cwd, value)
            partial = UNKNOWN in value
            path = known_part(value)
            paths = [path]
            if is_glob and GLOB_CHARS.search(path):
                parts = path.split("/")
                paths = ["/".join("evidence" if GLOB_CHARS.search(p)
                                  and glob_match("evidence", p)
                                  else ("x" if GLOB_CHARS.search(p) else p) for p in parts),
                         "/".join("x" if GLOB_CHARS.search(p) else p for p in parts)]
                matches = WALK.glob(path)
                if matches is None:         # over budget: only the literal directory is known
                    literal = known_part(GLOB_CHARS.sub(UNKNOWN, path, 1))
                    if self.contains(literal):
                        maybe = True
                    else:
                        unknown = True
                paths += matches or []
            for p in dict.fromkeys(paths):
                check_time()
                if self.inside(p):
                    inside = True
                elif self.contains(p):
                    if partial:
                        maybe = True
                    else:
                        contains = True
        return inside, contains, maybe, unknown

    def judge(self, arg: Arg, cwd, if_inside, if_contains, what: str) -> None:
        inside, contains, maybe, unknown = self.classify(arg, cwd)
        shown = arg.show()
        if inside and if_inside:
            self.flag(if_inside, f"{what} '{shown}' (inside evidence).")
        elif contains and if_contains:
            self.flag(if_contains, f"{what} '{shown}' (a directory containing evidence).")
        elif (maybe or unknown) and (if_inside or if_contains):
            reason = (f"{what} '{shown}' (only known at run time; it may resolve to evidence). "
                      "Review before running.")
            if maybe or (cwd is not None and self.inside(cwd)):
                self.flag(ASK, reason)
            else:
                self.pending.append(reason)

    # -- scripts -------------------------------------------------------------
    def script(self, text: str, cwd, env, depth: int = 0) -> None:
        check_time()
        if depth == 0:
            self.text = text
        if depth > MAX_DEPTH:
            self.flag(ASK, "command nesting is too deep to evaluate; review before running.")
            return
        try:
            tokens = lex(text)
        except ValueError as exc:
            self.flag(ASK, f"could not parse the command ({exc}); review it manually.")
            return
        st = State(cwd, env)
        words, redirs = [], []
        for index, tok in enumerate(tokens + [["op", None]]):
            if tok[0] == "word":
                words.append(tok[1])
                continue
            if tok[0] == "redir":
                redirs.append(tok)
                continue
            if tok[0] == "subs":
                for sub in tok[1]:
                    self.script(sub, st.cwd, dict(st.env), depth + 1)
                continue
            op = tok[1]
            pattern = st.expect_pattern and op in (")", "|")     # case pattern "a|b)"
            if words or redirs:
                function_def = (op == "(" and index + 1 < len(tokens)
                                and tokens[index + 1] == ["op", ")"] and len(words) == 1)
                if pattern:
                    st.expect_pattern = op == "|"
                elif not function_def:
                    self.command(words, redirs, st, depth, op)
                words, redirs = [], []
            if op in (";;", ";&", ";;&"):
                st.expect_pattern = True
            elif op == "(" and not st.expect_pattern:
                st.subshells.append((st.cwd, dict(st.env), list(st.dirstack)))
            elif op == ")" and not pattern and st.subshells:
                st.cwd, st.env, st.dirstack = st.subshells.pop()

    def command(self, words, redirs, st: State, depth: int, terminator) -> None:
        cwd = st.cwd
        # Substitutions run before the command itself.
        for w in words:
            for sub in w.subs:
                self.script(sub, cwd, dict(st.env), depth + 1)
        stdin_texts = []
        for tok in redirs:
            op, target, body = tok[1], tok[3], tok[4]
            for sub in (target.subs if target is not None else []) + tok[5]:
                self.script(sub, cwd, dict(st.env), depth + 1)
            if body is not None:
                stdin_texts.append(body)
            if target is None:
                continue
            arg = expand(target, st.env)
            if op == "<<<":
                stdin_texts.append(arg.text)
            elif op in WRITE_REDIRECTS or (op == ">&" and not re.fullmatch(r"[0-9]*-?", arg.text)):
                if arg.text not in DEVICE_TARGETS and not arg.text.startswith("/dev/fd/"):
                    self.seen.append((arg, cwd))
                    self.judge(arg, cwd, DENY, None, "output redirection into")

        # Reserved words and compound-command headers. "function NAME" and
        # "coproc NAME" before a compound command are followed by its body.
        i = 0
        while i < len(words):
            plain = words[i].plain
            if plain == "function" or (plain == "coproc" and i + 2 < len(words)
                                       and words[i + 2].plain in COMPOUND_HEADS):
                i += 2
                continue
            if plain not in RESERVED:
                break
            if plain == "esac":
                st.expect_pattern = False
            if plain == "time" and i + 1 < len(words) and words[i + 1].plain == "-p":
                i += 1
            i += 1
        words = words[i:]
        if not words:
            return
        head = words[0].plain
        if head in ("for", "select"):
            self.loop_header(words, st)
            return
        if head == "case":
            in_at = next((k for k, w in enumerate(words) if w.plain == "in"), len(words))
            st.expect_pattern = not (terminator == ")" and in_at < len(words) - 1)
            return
        if head == "[[":
            return

        # NAME=value words: alone they persist; before a command they do not
        # affect the expansion of its arguments.
        assigns = []
        while words and words[0].parts and words[0].parts[0][0] == "u" \
                and ASSIGN_RE.match(words[0].parts[0][1]):
            assigns.append(words.pop(0))
        if not words:
            for w in assigns:
                self.assign(w, st)
            return

        argv = [expand(w, st.env) for w in words]
        self.seen.extend((a, cwd) for a in argv)
        self.run(argv, cwd, st, depth, stdin_texts)

    def assign(self, word: Word, st: State) -> None:
        first_kind, first_text = word.parts[0]
        m = ASSIGN_RE.match(first_text)
        name = m.group(1)
        if m.group(2):                      # NAME+=value
            st.env[name] = None
            return
        value = Word([(first_kind, first_text[m.end():])] + word.parts[1:])
        arg = expand(value, st.env)
        st.env[name] = None if any(UNKNOWN in v for v, _ in arg.cands) else arg.cands

    def loop_header(self, words, st: State) -> None:
        if len(words) < 2 or words[1].plain is None:
            return
        name = words[1].plain
        if len(words) >= 3 and words[2].plain == "in":
            cands = []
            for w in words[3:]:
                cands.extend(expand(w, st.env).cands)
            known = cands and not any(UNKNOWN in v for v, _ in cands)
            st.env[name] = cands[:MAX_CANDIDATES] if known else None
            self.seen.extend((expand(w, st.env), st.cwd) for w in words[3:])
        else:
            st.env[name] = None

    def chdir(self, name, args, st: State) -> None:
        operands = [a for a in args if not (a.text.startswith("-") and a.text != "-"
                                            and a.text[1:2] != UNKNOWN)
                    and not re.fullmatch(r"[+-][0-9]+", a.text)]
        rotate = any(re.fullmatch(r"[+-][0-9]+", a.text) for a in args)
        if name == "popd":
            if rotate:
                st.cwd = None
            elif st.dirstack:
                st.old_cwd, st.cwd = st.cwd, st.dirstack.pop()
            return
        if name == "pushd":
            if rotate:
                st.cwd = None
                return
            if not operands:
                if st.dirstack:
                    st.cwd, st.dirstack[-1] = st.dirstack[-1], st.cwd
                return
            st.dirstack.append(st.cwd)
        if not operands:
            home = st.env.get("HOME")
            new = home[0][0] if home and len(home) == 1 else None
        elif operands[0].text == "-":
            new = st.old_cwd
        else:
            new = resolve_dir(operands[0], st.cwd)
        st.old_cwd, st.cwd = st.cwd, new
        st.env["PWD"] = [(new, False)] if new else None
        st.env["OLDPWD"] = [(st.old_cwd, False)] if st.old_cwd else None

    def strip_wrappers(self, argv, cwd, st, depth):
        """Remove sudo/env/nice/timeout/... and return (argv, cwd) for the real command."""
        while argv:
            name = os.path.basename(argv[0].text)
            if name not in WRAPPERS:
                break
            short_val, long_val = WRAPPERS[name]
            rest, opts = parse_opts(argv[1:], short_val, long_val, stop_at_operand=True)
            if name == "command" and has(opts, "-v", "-V"):
                return [], cwd
            if name == "sudo":
                if has(opts, "-e", "--edit"):
                    for a in rest:
                        self.judge(a, cwd, DENY, None, "'sudo -e' would edit")
                    return [], cwd
                if has(opts, "-l", "--list", "-v", "--validate", "-k", "-K"):
                    return [], cwd
            if name == "env":
                for value in values(opts, "-S", "--split-string"):
                    self.script(" ".join([value.text] + [a.text for a in rest]), cwd,
                                dict(st.env), depth + 1)
                    return [], cwd
            if name == "time":
                for value in values(opts, "-o", "--output"):
                    self.judge(value, cwd, DENY, None, "'time -o' target")
            for value in values(opts, "-D", "--chdir") if name == "sudo" else \
                    values(opts, "-C", "--chdir") if name == "env" else []:
                cwd = resolve_dir(value, cwd)
            if name in ("env", "sudo"):
                while rest and ASSIGN_RE.match(rest[0].text):
                    rest = rest[1:]
            if name == "timeout" and rest and re.fullmatch(r"[0-9.]+[smhd]?", rest[0].text):
                rest = rest[1:]
            argv = rest
        return argv, cwd

    def run(self, argv, cwd, st: State, depth: int, stdin_texts=()) -> None:
        check_time()
        argv, cwd = self.strip_wrappers(argv, cwd, st, depth)
        if not argv:
            return
        first = argv[0].text
        if UNKNOWN in first:
            reason = "the command name is only known at run time; review before running."
            if cwd is not None and self.inside(cwd):
                self.flag(ASK, reason)
            else:
                self.pending.append(reason)
            return
        name = os.path.basename(first)
        args = argv[1:]
        norm = normalize(name)

        if name in ("cd", "pushd", "popd"):
            self.chdir(name, args, st)
            return
        if name in ("export", "declare", "typeset", "local", "readonly"):
            for a in args:
                if ASSIGN_RE.match(a.text):
                    key, _, value = a.text.partition("=")
                    st.env[key] = None if UNKNOWN in value else [(value, bool(GLOB_CHARS.search(value)))]
            return
        if name in ("unset", "read", "mapfile", "readarray"):
            for a in args:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a.text):
                    st.env[a.text] = None
            return
        if name == "eval":
            self.script(" ".join(a.text for a in args), cwd, dict(st.env), depth + 1)
            return
        if name == "trap" and args and not args[0].text.startswith("-"):
            self.script(args[0].text, cwd, dict(st.env), depth + 1)   # runs later
            return
        if norm in SHELLS and self.shell(name, args, cwd, st, depth, stdin_texts):
            return
        if norm == "xargs":
            self.xargs(args, cwd, st, depth)
            return

        for effect in self.effects(norm, args, cwd, st, depth):
            arg, if_inside, if_contains, what = effect[:4]
            base = effect[4] if len(effect) > 4 else cwd
            self.judge(arg, base, if_inside, if_contains, f"'{name}' {what}")

        if norm in INTERPRETERS:
            self.interpreter(name, args, cwd, stdin_texts)
        elif norm not in SAFE_IN_EVIDENCE:
            if cwd is not None and self.inside(cwd):
                self.flag(ASK, f"'{name}' runs with the working directory inside evidence "
                               f"({Arg.lit(cwd).show()}) and may write there; review before running.")
            elif cwd is None:
                self.pending.append(f"'{name}' runs in a working directory only known at run "
                                    "time; review before running.")

    def shell(self, name, args, cwd, st, depth, stdin_texts) -> bool:
        """sh -c STRING and sh <<EOF are analysed as scripts; True if handled."""
        command_mode, i = False, 0
        while i < len(args):
            t = args[i].text
            if t in ("-o", "+o", "-O", "+O"):
                i += 2
                continue
            if t.startswith(("-", "+")) and len(t) > 1 and not t.startswith("--"):
                command_mode = command_mode or "c" in t[1:]
                i += 1
                continue
            if t.startswith("--"):
                i += 1
                continue
            break
        rest = args[i:]
        if command_mode:
            if rest:
                self.script(rest[0].text, cwd, dict(st.env), depth + 1)
            return True
        if not rest and stdin_texts:
            for text in stdin_texts:
                self.script(text, cwd, dict(st.env), depth + 1)
            return True
        return False

    def xargs(self, args, cwd, st, depth) -> None:
        """xargs CMD: CMD runs with extra operands read from stdin (unknown here)."""
        rest, opts = parse_opts(args, "adEILnPs", (
            "--arg-file", "--delimiter", "--eof", "--replace", "--max-lines", "--max-args",
            "--max-procs", "--max-chars", "--process-slot-var"), short_opt="eil",
            stop_at_operand=True)
        if not rest or normalize(os.path.basename(rest[0].text)) in READ_ONLY:
            return
        replace = [v.text for v in values(opts, "-I", "--replace")]
        if has(opts, "-i") and not replace:
            replace = [(values(opts, "-i") or [Arg.lit("{}")])[0].text or "{}"]
        if replace:                     # -I STR: STR in the command is replaced
            argv = [Arg([(v.replace(replace[-1], UNKNOWN), g) for v, g in a.cands])
                    for a in rest]
        else:                           # otherwise the operands are appended
            argv = rest + [Arg.lit(UNKNOWN)]
        self.run(argv, cwd, State(cwd, dict(st.env)), depth + 1)

    def interpreter(self, name, args, cwd, stdin_texts) -> None:
        own = " ".join([a.text for a in args] + list(stdin_texts))
        touches = any(self.classify(a, cwd)[0] for a in args)
        in_cwd = cwd is not None and self.inside(cwd)
        near_cwd = cwd is not None and self.contains(cwd) and EVIDENCE_WORD_RE.search(own)
        if touches or in_cwd or near_cwd or self.strong_mention(self.text) \
                or self.strong_mention(own):
            self.flag(ASK, f"'{name}' runs code with an evidence path in scope; review before running.")
        elif cwd is None:
            self.pending.append(f"'{name}' runs code in a working directory only known at run "
                                "time; review before running.")

    def effects(self, norm, args, cwd, st, depth):
        if norm in WRITERS:
            effects = writer_effects(norm, args)
        elif norm in OWNERSHIP:
            effects = ownership_effects(norm, args)
        elif norm == "wipefs":
            effects = wipefs_effects(args)
        elif norm == "mv":
            effects = mv_effects(args)
        elif norm in COPY_SPECS:
            effects = copy_effects(norm, args)
        elif norm in ("dd", "dc3dd", "dcfldd"):
            effects = dd_effects(args)
        elif norm == "sed":
            effects = sed_effects(args)
        elif norm == "perl":
            effects = perl_effects(args)
        elif norm == "find":
            effects = self.find_effects(args, cwd, st, depth)
        elif norm in COMPRESSORS:
            effects = compressor_effects(norm, args)
        elif norm in ("tar", "bsdtar"):
            effects = tar_effects(args, cwd)
        elif norm == "unzip":
            effects = unzip_effects(args)
        elif norm in ("7z", "7za", "7zr"):
            effects = sevenzip_effects(args)
        elif norm == "unrar":
            effects = unrar_effects(args)
        elif norm == "cpio":
            effects = cpio_effects(args)
        elif norm in ("split", "csplit"):
            effects = split_effects(norm, args)
        elif norm == "patch":
            effects = patch_effects(args, cwd)
        elif norm == "sort":
            effects = sort_effects(args)
        elif norm == "uniq":
            effects = uniq_effects(args)
        elif norm == "xxd":
            effects = xxd_effects(args)
        elif norm == "file":
            effects = file_effects(args)
        elif norm == "mount":
            effects = mount_effects(args)
        elif norm == "losetup":
            effects = losetup_effects(args)
        elif norm in FSCK or norm == "fsck":
            effects = fsck_effects(norm, args)
        elif norm == "kpartx":
            effects = kpartx_effects(args)
        else:
            effects = []
        return effects + (output_option_effects(norm, args) if norm != "mount" else [])

    def find_effects(self, args, cwd, st, depth):
        i = 0
        while i < len(args) and (args[i].text in ("-H", "-L", "-P", "-D")
                                 or args[i].text.startswith("-O")):
            i += 2 if args[i].text == "-D" else 1
        starts = []
        while i < len(args) and not args[i].text.startswith(("-", "(", ")", "!", ",")):
            starts.append(args[i])
            i += 1
        starts = starts or [DOT]
        expr, effects, j = args[i:], [], 0
        while j < len(expr):
            t = expr[j].text
            if t == "-delete":
                effects += [(s, DENY, ASK, "-delete over") for s in starts]
            elif t in ("-exec", "-execdir", "-ok", "-okdir"):
                k = j + 1
                while k < len(expr) and expr[k].text not in (";", "+"):
                    k += 1
                sub = expr[j + 1:k]
                sub_name = normalize(os.path.basename(sub[0].text)) if sub else ""
                if sub and sub_name not in READ_ONLY:
                    if sub_name not in MODELLED:    # unknown commands run on every file found
                        effects += [(s, ASK, ASK, f"{t} {sub_name} over") for s in starts]
                    # {} is a path under the start, known at run time; -execdir
                    # and -okdir run the command in that path's directory. Each
                    # distinct command is judged once.
                    runs = {}
                    for value, is_glob in (c for s in starts for c in s.cands):
                        found = value.rstrip("/") + "/" + UNKNOWN
                        cands = tuple(tuple((v.replace("{}", found), g or (is_glob and "{}" in v))
                                            for v, g in a.cands) for a in sub)
                        run_cwd = cwd
                        if t.endswith("dir"):
                            start = resolve_dir(Arg([(value, is_glob)]), cwd)
                            run_cwd = start and os.path.join(start, UNKNOWN)
                        runs[cands, run_cwd] = None
                    for cands, run_cwd in runs:
                        self.run([Arg(list(c)) for c in cands], run_cwd,
                                 State(run_cwd, dict(st.env)), depth + 1)
                j = k
            elif t in ("-fprint", "-fprint0", "-fls", "-fprintf") and j + 1 < len(expr):
                effects.append((expr[j + 1], DENY, None, f"{t} target"))
                j += 2 if t == "-fprintf" else 1
            j += 1
        return effects


def check_bash(command: str, cwd: str, roots: list[str], root_texts=None) -> None:
    global WALK, DEADLINE
    if UNKNOWN in command:      # no shell command contains NUL; do not guess what runs
        decision(ASK, "command contains a NUL byte; review it manually.")
    # The first pass matches no glob on disk. Matching only adds paths, so a deny
    # found without it stands, and a slow walk cannot delay it past the timeout.
    # Out of time, the hook answers with what it has found (pass 1's result
    # included), or ask: a hook that times out does not block the call.
    DEADLINE = time.monotonic() + ANALYSIS_SECONDS
    result = None
    for walk in (False, True):
        WALK = Walker(walk)
        analyzer = Analyzer(roots, root_texts if root_texts is not None else roots)
        try:
            analyzer.script(command, cwd, environment(cwd))
            result = analyzer.result()
        except OutOfTime:
            decision(*strongest(([result] if result else []) + analyzer.decisions + [
                (ASK, "the command could not be evaluated in time; review it manually.")]))
        if result and (walk or result[0] == DENY):
            decision(*result)


def main() -> None:
    data = json.load(sys.stdin)
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    cwd = data.get("cwd") or os.getcwd()
    roots, root_texts = evidence_roots()

    if tool in FILE_TOOLS:
        path = tool_input.get(FILE_TOOLS[tool], "")
        if is_evidence(path, cwd, roots):
            decision("deny", f"{tool} into evidence path '{path}' is not permitted; "
                             "write derived artifacts to the case analysis/ or exports/ directory.")
    elif tool == "Bash":
        check_bash(str(tool_input.get("command", "")), cwd, roots, root_texts)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # never guess: ask a human
        print(f"pre_tool_use hook error: {exc}", file=sys.stderr)
        decision("ask", "hook could not evaluate this call; review it manually.")
