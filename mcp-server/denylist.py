"""
VALKYRIE MCP Server — Command Denylist and Evidence Write Guard

Two checks used by the MCP server's own tool wrappers:

* ``check_binary`` / ``check_arguments``: a denylist applied to the binaries the
  server itself launches. The server only ever launches hard-coded forensic
  tools, so this is a backstop against programming mistakes, not a control on
  the model (the model never chooses the binary).
* ``check_write_path``: refuses writes into registered evidence directories.
  This is the check that matters for evidence integrity at the MCP layer.

Neither replaces OS-level protection (read-only evidence mounts) or Claude Code
permission rules; see SECURITY.md.
"""

# Binaries that must never be executed by the MCP server.
# These cover: data destruction, network exfiltration, remote access, and
# filesystem modification tools.
BLOCKED_BINARIES: set[str] = {
    # Data destruction
    "rm",
    "rmdir",
    "del",
    "shred",
    "wipe",
    "srm",
    # Disk modification
    "dd",
    "mkfs",
    "fdisk",
    "parted",
    "gdisk",
    "format",
    "diskpart",
    # Network / exfiltration
    "wget",
    "curl",
    "ssh",
    "scp",
    "rsync",
    "nc",
    "ncat",
    "netcat",
    "ftp",
    "sftp",
    "telnet",
    # System modification
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "init",
    "systemctl",
    "kill",
    "killall",
    "pkill",
    # Package management (prevent installing anything)
    "apt",
    "apt-get",
    "yum",
    "dnf",
    "pip",
    "pip3",
    # Shell escalation
    "bash",
    "sh",
    "zsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
}

# Path prefixes that tools must never write to. The MCP server registers the
# evidence paths at startup and refuses every tool call when none is configured
# (server.check_configuration), so an empty set here never means "unguarded"
# for a tool call that reaches a tool.
BLOCKED_WRITE_PATHS: set[str] = set()

# Arguments/flags that are blocked regardless of which binary is called.
BLOCKED_ARGUMENTS: set[str] = {
    "-exec",      # find -exec can run arbitrary commands
    "--exec",
    "-delete",    # find -delete removes files
    "-i",         # sed -i modifies files in place (when used with sed)
}


def check_binary(binary: str) -> str | None:
    """Check if a binary is on the denylist.

    Returns None if allowed, or a reason string if blocked.
    """
    # Normalize: strip path, lowercase, strip common extensions
    name = binary.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for ext in (".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break

    if name in BLOCKED_BINARIES:
        return f"Blocked binary: '{name}' is on the VALKYRIE denylist"
    return None


def check_arguments(binary: str, args: list[str]) -> str | None:
    """Check if any arguments are dangerous for the given binary.

    Returns None if allowed, or a reason string if blocked.
    """
    name = binary.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()

    # sed -i is dangerous (in-place file modification)
    if name == "sed" and "-i" in args:
        return "Blocked: 'sed -i' modifies files in place"

    # find -exec and -delete are dangerous
    if name == "find":
        for arg in args:
            if arg in ("-exec", "-execdir", "-delete", "-ok"):
                return f"Blocked: 'find {arg}' can modify or delete files"

    # tar extraction could overwrite files
    if name == "tar":
        for arg in args:
            if arg in ("-x", "--extract", "-C"):
                return "Blocked: 'tar' extraction can overwrite files"

    # awk system() can execute arbitrary commands
    if name in ("awk", "gawk", "mawk"):
        for arg in args:
            if "system(" in arg:
                return "Blocked: 'awk system()' can execute arbitrary commands"

    return None


def check_write_path(path: str) -> str | None:
    """Check if a path is in a protected (evidence) directory.

    Both paths are resolved with ``realpath`` (so symlinks and ``..`` cannot
    escape) and compared by path components, so a sibling such as
    ``evidence2/`` is not mistaken for ``evidence/``.

    Returns None if allowed, or a reason string if blocked.
    """
    import os
    target = os.path.realpath(os.path.abspath(path))

    for blocked in BLOCKED_WRITE_PATHS:
        root = os.path.realpath(os.path.abspath(blocked))
        try:
            inside = os.path.commonpath([target, root]) == root
        except ValueError:  # different drives on Windows
            inside = False
        if inside:
            return f"Blocked: write to evidence directory '{blocked}'"
    return None


def register_evidence_path(path: str) -> None:
    """Register an evidence directory as write-protected.

    Called at server startup or when a new case is initialized. A blank path
    is refused: it would resolve to the working directory, not the evidence.
    """
    if not path or not path.strip():
        raise ValueError("evidence path is empty")
    BLOCKED_WRITE_PATHS.add(path)
