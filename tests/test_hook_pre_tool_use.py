"""
Tests for .claude/hooks/pre_tool_use.py (evidence write guard, defense in depth).

The real boundaries are read-only mounts, permission deny rules and the Bash
sandbox, so these tests pin down both what the hook must catch and what it must
leave alone: false positives on read-only forensic commands make the agent unusable.

Fixtures: hook payloads are synthetic but follow the documented PreToolUse input
schema (code.claude.com/docs/en/hooks: session_id, transcript_path, cwd,
permission_mode, hook_event_name, tool_name, tool_input, tool_use_id). The
/cases/... paths do not exist on the test machine; the hook judges them by path.
Symlink cases build a real directory tree under tmp_path.

Most cases run the hook's main() in-process (fast, and an exception fails the
test instead of turning into "ask"); TestContract runs the script as a
subprocess to check the stdout/exit-code contract.
"""

import importlib.util
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

HOOKS = Path(__file__).parent.parent / ".claude" / "hooks"
PRE = HOOKS / "pre_tool_use.py"

_spec = importlib.util.spec_from_file_location("valkyrie_pre_tool_use", PRE)
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)

C1, EV, AN, HOME = "/cases/C1", "/cases/C1/evidence", "/cases/C1/analysis", "/home/analyst"
CASE_ENV = {"VALKYRIE_CASE_DIR": "/cases/CASE-001",
            "VALKYRIE_EVIDENCE_PATH": "/cases/CASE-001/evidence"}


def _payload(tool_name, tool_input, cwd):
    return {
        "session_id": "test-session",
        "transcript_path": "/home/analyst/.claude/projects/valkyrie/test-session.jsonl",
        "cwd": cwd,
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_use_id": "toolu_test",
    }


def _clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VALKYRIE_")}
    env.update(extra or {})
    return env


def _pre(tool_name, tool_input, cwd=C1, env=None):
    """Run the hook script as Claude Code does (subprocess, JSON on stdin)."""
    proc = subprocess.run([sys.executable, str(PRE)],
                          input=json.dumps(_payload(tool_name, tool_input, cwd)),
                          capture_output=True, text=True, timeout=30, env=_clean_env(env))
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return "no-opinion"
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecisionReason"].startswith("VALKYRIE evidence protection: ")
    return out["permissionDecision"]


def _run(tool_name, tool_input, cwd=C1, env=None):
    """Run the hook's main() in-process; exceptions propagate to the test."""
    stdin = io.StringIO(json.dumps(_payload(tool_name, tool_input, cwd)))
    stdout = io.StringIO()
    with mock.patch.dict(os.environ, env or {}), mock.patch.object(sys, "stdin", stdin), \
            mock.patch.object(sys, "stdout", stdout):
        try:
            hook.main()
        except SystemExit as exc:
            assert exc.code in (0, None)
    if not stdout.getvalue().strip():
        return "no-opinion"
    out = json.loads(stdout.getvalue())["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] in ("deny", "ask")
    return out["permissionDecision"]


def _bash(command, cwd=C1, env=None):
    return _run("Bash", {"command": command, "description": "test"}, cwd=cwd, env=env)


def _reason(command, cwd):
    """The reason given for a Bash command that gets a decision (no env roots)."""
    stdout = io.StringIO()
    with mock.patch.object(sys, "stdout", stdout), pytest.raises(SystemExit):
        hook.check_bash(command, cwd, [])
    return json.loads(stdout.getvalue())["hookSpecificOutput"]["permissionDecisionReason"]


class TestContract:

    def test_deny_output_shape_from_subprocess(self):
        assert _pre("Bash", {"command": "rm -f /cases/C1/evidence/disk.E01"}) == "deny"

    def test_no_opinion_is_empty_stdout(self):
        assert _pre("Bash", {"command": "ls /cases/C1/evidence"}) == "no-opinion"

    def test_never_answers_allow(self):
        for tool, inp in [("Read", {"file_path": "/cases/C1/evidence/disk.E01"}),
                          ("Bash", {"command": "ls /cases/C1/evidence"}),
                          ("Write", {"file_path": "/cases/C1/analysis/x"})]:
            assert _pre(tool, inp) != "allow"

    def test_unreadable_input_asks(self):
        proc = subprocess.run([sys.executable, str(PRE)], input="not json",
                              capture_output=True, text=True, timeout=30, env=_clean_env())
        assert proc.returncode == 0
        assert json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"

    def test_nul_byte_asks(self):
        assert _pre("Bash", {"command": "ls\x00 /tmp"}) == "ask"

    def test_cd_into_symlinked_evidence_is_deterministic(self, tmp_path):
        # Finding 13: the cd target used to be picked from a set (hash-seed order).
        (tmp_path / "ro" / "case1").mkdir(parents=True)
        (tmp_path / "cases" / "C1").mkdir(parents=True)
        (tmp_path / "cases" / "C1" / "evidence").symlink_to(tmp_path / "ro" / "case1")
        command = f"cd {tmp_path}/cases/C1/evidence && rm -f disk.E01"
        for seed in range(1, 9):
            env = {"PYTHONHASHSEED": str(seed)}
            assert _pre("Bash", {"command": command}, cwd="/tmp", env=env) == "deny", seed


class TestFileTools:

    @pytest.mark.parametrize("tool,key", [("Write", "file_path"), ("Edit", "file_path"),
                                          ("MultiEdit", "file_path"), ("NotebookEdit", "notebook_path")])
    def test_file_tools_into_evidence_denied(self, tool, key):
        assert _run(tool, {key: "/cases/C1/evidence/disk.E01"}) == "deny"

    def test_relative_path_resolved_against_cwd(self):
        assert _run("Edit", {"file_path": "evidence/notes.txt"}, cwd=C1) == "deny"

    def test_write_to_analysis_has_no_opinion(self):
        assert _run("Write", {"file_path": "/cases/C1/analysis/report.md"}) == "no-opinion"

    def test_env_evidence_root(self):
        env = {"VALKYRIE_EVIDENCE_PATH": "/data/case9"}
        assert _run("Write", {"file_path": "/data/case9/x"}, env=env) == "deny"
        assert _bash("rm /data/case9/img.E01", env=env) == "deny"


class TestBashDenied:

    @pytest.mark.parametrize("command", [
        "cat foo > /cases/C1/evidence/out.bin",
        "echo hi>/cases/C1/evidence/out.bin",
        "cd /cases/C1/evidence && rm -f disk.E01",
        "truncate -s 0 /cases/C1/evidence/disk.E01",
        "sed -i s/a/b/ /cases/C1/evidence/log.txt",
        "cp /tmp/x /cases/C1/evidence/x",
        "dd if=/dev/zero of=/cases/C1/evidence/disk.raw",
        "find /cases/C1/evidence -name '*.evtx' -delete",
        "sudo mount -o remount,rw /cases/C1/evidence",
        "mv /cases/C1/evidence/disk.E01 /tmp/",
        "touch /cases/C1/evidence/marker",
        "touch /mnt/evidence/x",
        "echo x | sudo tee -a /cases/C1/evidence/x >/dev/null",
        "> /cases/C1/evidence/x",
        "find /cases/C1/evidence -name '*.tmp' -exec rm {} \\;",
        "find /cases/C1/analysis -type f -exec cp {} /cases/C1/evidence/ \\;",
        "find /cases/C1/analysis -fprint /cases/C1/evidence/list.txt",
        "ls /cases/C1/analysis | xargs -I{} cp {} /cases/C1/evidence/",
        "cp -t /cases/C1/evidence a b",
        "mv -t /tmp /cases/C1/evidence/x",
        "ln -t /cases/C1/evidence /tmp/x",
        "install -D /tmp/x /cases/C1/evidence/y",
        "install -d /cases/C1/evidence/x",
        "scp host:/tmp/x /cases/C1/evidence/",
        "rsync -a --remove-source-files /cases/C1/evidence/ /tmp/x/",
        "rsync -a --log-file=/cases/C1/evidence/log /tmp/a/ /tmp/b/",
        "wipefs -a /cases/C1/evidence/disk.raw",
        "mknod /cases/C1/evidence/x c 1 3",
        "chown root:root /cases/C1/evidence/x",
        "chmod -w /cases/C1/evidence/x",
        "chmod -- 644 /cases/C1/evidence/x",
        "chattr +i /cases/C1/evidence/x",
        "perl -pi -e 's/a/b/' /cases/C1/evidence/x",
        "dc3dd if=/dev/sdb hof=/cases/C1/evidence/img.dd log=/cases/C1/analysis/log",
    ])
    def test_denied(self, command):
        assert _bash(command) == "deny"


class TestBashAsk:

    @pytest.mark.parametrize("command", [
        "python3 -c \"import os; os.remove('/cases/C1/evidence/disk.E01')\"",
        "echo 'unbalanced /cases/C1/evidence",
        "find /cases/C1/evidence -type f -exec evtx_dump {} \\;",
        "find /cases/C1/evidence -exec sh -c 'echo $1' _ {} \\;",
        "bash /opt/valkyrie/scripts/collect.sh /cases/C1/evidence",
        "awk '{print}' /cases/C1/evidence/x.csv > /cases/C1/analysis/y",
        "source /tmp/env.sh && ls /cases/C1/evidence",
        "find /cases/C1/evidence -name '*.tmp' | xargs rm",
        "find /cases/C1/evidence -name '*.py' | xargs python3 check.py",
    ])
    def test_ask(self, command):
        assert _bash(command) == "ask"


READ_ONLY_COMMANDS = [
    "vol -f /cases/C1/evidence/mem.raw windows.pslist 2>/dev/null",
    'grep -- "->" /cases/C1/evidence/notes.txt',
    "grep '>|' /cases/C1/evidence/notes.txt",
    "strings /cases/C1/evidence/mem.raw 2>/dev/null | grep -i powershell > /cases/C1/analysis/ps.txt",
    "tee /cases/C1/analysis/out.txt < /cases/C1/evidence/log.txt",
    "cp /cases/C1/evidence/SYSTEM /cases/C1/analysis/",
    "dd if=/cases/C1/evidence/disk.raw of=/cases/C1/analysis/mbr bs=512 count=1",
    "sha256sum /cases/C1/evidence/disk.E01",
    "find /cases/C1/evidence -name '*.evtx'",
    "cd /cases/C1/evidence && rm -f /tmp/x",
    "rm -rf /tmp/build",
    "ls -la /cases/C1/evidence/",
    "file /cases/C1/evidence/*",
    "sha256sum /cases/C1/evidence/* | tee /cases/C1/analysis/hashes.txt",
    "find /cases/C1/evidence -type f -print0 | xargs -0 sha256sum > /cases/C1/analysis/hashes.txt",
    "find /cases/C1/evidence -type f -exec md5sum {} +",
    "find /cases/C1 -type f -exec sha256sum {} +",
    "find /cases/C1/evidence -type f -exec cp {} /cases/C1/analysis/ \\;",
    "jq -c '.Records[] | select(.eventName==\"ConsoleLogin\")' /cases/C1/evidence/cloudtrail/*.json"
    " > /cases/C1/analysis/logins.jsonl",
    "zcat /cases/C1/evidence/cloudtrail/*.json.gz | jq -r '.Records[].eventName' | sort | uniq -c"
    " | sort -rn | head -50",
    "mkdir -p /cases/C1/analysis/timeline && cd /cases/C1/analysis/timeline && ls",
    "mkdir -p /cases/C1/analysis/{memory,disk,cloud}",
    "head -c 512 /cases/C1/evidence/disk.raw | xxd",
    "mmls /cases/C1/evidence/disk.E01 && fls -r -o 2048 /cases/C1/evidence/disk.E01"
    " > /cases/C1/analysis/fls.txt",
    "icat -o 2048 /cases/C1/evidence/disk.E01 128-128-1 > /cases/C1/analysis/mft.bin",
    "yara -r /opt/rules/index.yar /cases/C1/evidence/ > /cases/C1/analysis/yara.txt 2>&1",
    "vol -f /cases/C1/evidence/mem.raw -o /cases/C1/analysis/dumps windows.malfind --dump",
    "python3 /opt/valkyrie/scripts/summarize.py /cases/C1/analysis/pslist.json"
    " > /cases/C1/analysis/summary.md",
    "diff <(sort /cases/C1/analysis/a) <(sort /cases/C1/analysis/b)",
    "test -d /cases/C1/evidence && echo ok",
    "echo \"Evidence hash: $(sha256sum /cases/C1/evidence/disk.E01 | cut -d' ' -f1)\""
    " >> /cases/C1/analysis/notes.md",
    "cp -r /cases/C1/evidence/logs /cases/C1/analysis/logs-copy",
    "rsync -a /cases/C1/evidence/ /cases/C1/analysis/mirror/",
    "rsync -a /cases/C1/evidence/ backup:/srv/c1/",
    "scp /cases/C1/evidence/x host:/tmp/",
    "ln -s /cases/C1/evidence/disk.E01 /cases/C1/analysis/disk.E01",
    "export OUT=/cases/C1/analysis; jq . /cases/C1/evidence/a.json > \"$OUT/a.json\"",
    "for f in /cases/C1/evidence/evtx/*.evtx; do evtx_dump -o jsonl \"$f\""
    " >> /cases/C1/analysis/evtx.jsonl; done",
    "while IFS=, read -r user ip; do echo \"$user $ip\"; done < /cases/C1/evidence/signins.csv",
    "sort -u -o /cases/C1/analysis/ips.txt /cases/C1/analysis/ips.txt",
    "echo \"rm -rf /cases/C1/evidence\" > /cases/C1/analysis/cmds.txt",
    "printf '%s\\n' /cases/C1/evidence/* > /cases/C1/analysis/list.txt",
    "touch /cases/C1/evidence2/x",
    "rm -rf /mnt/usb",
    "dd if=/cases/C1/evidence/a of=/dev/null",
    "cat /cases/C1/evidence/x >&2",
    "cat < /cases/C1/evidence/x > /cases/C1/analysis/y",
    "cat <<< 'x' > /cases/C1/analysis/y",
    "ls /cases/C1/evidence 2>&1 | tee /cases/C1/analysis/ls.txt",
]


class TestBashReadOnlyNotBlocked:

    @pytest.mark.parametrize("command", READ_ONLY_COMMANDS)
    @pytest.mark.parametrize("cwd", [HOME, C1, AN])
    def test_no_opinion(self, command, cwd):
        assert _bash(command, cwd=cwd) == "no-opinion"


class TestRelativePathsAndEvidenceCwd:
    """Findings 2 and 55: the payload cwd is honoured for every Bash command."""

    @pytest.mark.parametrize("command,cwd,expected", [
        ("truncate -s 0 evidence/disk.E01", C1, "deny"),
        ("mv evidence/disk.E01 analysis/", C1, "deny"),
        ("touch evidence/.marker", C1, "deny"),
        ("chmod 000 evidence/disk.E01", C1, "deny"),
        ("cp /tmp/x evidence/", C1, "deny"),
        ("find evidence -type f -delete", C1, "deny"),
        ("echo x > evidence/disk.E01", C1, "deny"),
        ("mkdir evidence/x", C1, "deny"),
        ("mv disk.E01 disk.E01.bak", EV, "deny"),
        ("gzip -d cloudtrail.json.gz", EV, "deny"),
        ("tar xf bundle.tar", EV, "deny"),
        ("cd /cases/C1/evidence && tar xf bundle.tar", C1, "deny"),
        ("find . -delete", EV, "deny"),
        ("rm -rf ./*", EV, "deny"),
        ("echo x > disk.E01", EV, "deny"),
        ("truncate -s 0 disk.E01", EV, "deny"),
        ("truncate -s 0 ../evidence/disk.E01", EV, "deny"),
        ("sed -i s/a/b/ log.txt", EV, "deny"),
        ("cp /tmp/x disk.E01", EV, "deny"),
        ("tee disk.E01 < /tmp/x", EV, "deny"),
        ("rm -- -x", EV, "deny"),
        ("file -C -m magic", EV, "deny"),
        ("python3 -c \"import os; os.remove('disk.E01')\"", EV, "ask"),
        ("vol -f mem.raw windows.dumpfiles", EV, "ask"),
        ("cd /cases/C1/evidence && vol -f mem.raw windows.malfind --dump", HOME, "ask"),
        ("evtx_dump Security.evtx > ../analysis/sec.json", EV, "ask"),
        ("cat /tmp/cmds.txt | bash", EV, "ask"),
        ("find . -name '*.log' | xargs rm", EV, "ask"),
        # a target only known at run time may be relative to a cwd above evidence
        ("ls | xargs rm -rf", C1, "ask"),
        ('for d in $(ls); do rm -rf "$d"; done', C1, "ask"),
        ('rm -rf "$(ls | head -1)"', C1, "ask"),
        ('echo x > "$OUT"', EV, "ask"),
        ("ls | xargs rm -rf", HOME, "no-opinion"),
        ('rm -rf "$(ls | head -1)"', AN, "no-opinion"),
    ])
    def test_decisions(self, command, cwd, expected):
        assert _bash(command, cwd=cwd) == expected

    @pytest.mark.parametrize("command", [
        "ls -la", "sha256sum *", "file disk.E01", "xxd disk.E01 | head", "wc -c disk.raw",
        "strings mem.raw > /cases/C1/analysis/s.txt", "strings disk.E01 | grep foo",
        "cat log.json | jq . > ../analysis/log.json", "grep -o foo log.txt", "strings -o mem.raw",
        "find . -type f -exec sha256sum {} +", "find . -name '*.log' | xargs grep -l error",
        "gunzip -c a.gz | jq .", "gunzip -c a.gz > ../analysis/a", "echo hi 2>&1", "ls >&2",
        "exec 3>&-", "for f in *.evtx; do sha256sum \"$f\"; done", "mmls disk.E01",
        "fls -o 2048 disk.E01 && icat -o 2048 disk.E01 1234 > /cases/C1/analysis/f",
        "cd ../analysis && touch x", "cp SYSTEM SOFTWARE ../analysis/",
        "sort -t, -k2 signins.csv | uniq -c | sort -rn > ../analysis/top.txt",
        "unzip -l export.zip", "tar tzf logs.tgz", "tar xzf logs.tgz -C ../analysis/",
        "unzip export.zip -d ../analysis/x", "df --output=source,target",
        "cd /cases/C1/analysis && vol -f ../evidence/mem.raw windows.malfind --dump",
        "case x in\n  a|b) ls ;;\n  *) echo no ;;\nesac", "until false; do sleep 1; done",
        "[[ -f x && -s x ]] && echo yes", "if [[ $(wc -l < log.txt) -gt 5 ]]; then echo big; fi",
        "(( n = 1 + 2 )); echo $n", "for ((i=0;i<3;i++)); do echo $i; done", "command -v rm",
        "chmod 755 /cases/C1/analysis/run.sh",
    ])
    def test_read_only_in_evidence_cwd(self, command):
        assert _bash(command, cwd=EV) == "no-opinion"


class TestEnvRoots:
    """Findings 2 and 68: VALKYRIE_EVIDENCE_PATH roots match in lexical and resolved form."""

    @pytest.fixture
    def tree(self, tmp_path):
        (tmp_path / "real" / "ev").mkdir(parents=True)
        (tmp_path / "real" / "ev" / "img.E01").write_bytes(b"")
        (tmp_path / "link").symlink_to(tmp_path / "real" / "ev")
        (tmp_path / "srv" / "data" / "case9").mkdir(parents=True)
        (tmp_path / "data").symlink_to(tmp_path / "srv" / "data")
        return tmp_path

    @pytest.mark.parametrize("command", [
        "truncate -s 0 {R}/link/img.E01",
        "rm -f {R}/link/img.E01",
        "echo x > {R}/link/img.E01",
        "truncate -s 0 {R}/real/ev/img.E01",
        "rm -rf {R}/real",
    ])
    def test_root_is_a_symlink(self, tree, command):
        env = {"VALKYRIE_EVIDENCE_PATH": f"{tree}/link"}
        assert _bash(command.format(R=tree), cwd="/tmp", env=env) == "deny"

    def test_root_is_the_target_and_command_uses_the_link(self, tree):
        env = {"VALKYRIE_EVIDENCE_PATH": f"{tree}/real/ev"}
        assert _bash(f"truncate -s 0 {tree}/link/img.E01", cwd="/tmp", env=env) == "deny"
        assert _bash("rm -f img.E01", cwd=f"{tree}/link", env=env) == "deny"

    @pytest.mark.parametrize("command", [
        "rm {R}/data/case9/img.E01", "echo x > {R}/data/case9/img.E01",
        "rm -f {R}/data//case9/img.E01", "rm -rf {R}/srv",
    ])
    def test_root_has_a_symlinked_component(self, tree, command):
        env = {"VALKYRIE_EVIDENCE_PATH": f"{tree}/data/case9"}
        assert _bash(command.format(R=tree), cwd="/tmp", env=env) == "deny"

    def test_tilde_root(self, tree):
        env = {"VALKYRIE_EVIDENCE_PATH": "~/evtest", "HOME": str(tree)}
        assert _bash("rm -f ~/evtest/img.E01", cwd="/tmp", env=env) == "deny"

    def test_interpreter_code_naming_the_root_as_configured_asks(self, tree):
        # The path only appears inside code text, so it is matched as text: the
        # root must be kept in the spelling the operator configured, not only resolved.
        env = {"VALKYRIE_EVIDENCE_PATH": f"{tree}/link"}
        command = f"python3 -c \"open('{tree}/link/img.E01', 'w')\""
        assert _bash(command, cwd="/tmp", env=env) == "ask"

    def test_reading_through_the_link_has_no_opinion(self, tree):
        env = {"VALKYRIE_EVIDENCE_PATH": f"{tree}/link"}
        assert _bash(f"cat {tree}/link/img.E01 > /tmp/x", cwd="/tmp", env=env) == "no-opinion"


class TestMultiLineAndHeredocs:
    """Finding 3: unquoted newlines separate commands; here-doc bodies are data."""

    @pytest.mark.parametrize("command,expected", [
        ("ls -la /cases/C1/evidence\nmv /cases/C1/evidence/disk.E01 /cases/C1/analysis/", "deny"),
        ("set -e\ntouch /cases/C1/evidence/marker", "deny"),
        ("sha256sum /cases/C1/evidence/x\nsed -i 's/a/b/' /cases/C1/evidence/log.txt", "deny"),
        ("cat <<'EOF' > analysis/notes.md\nhello\nEOF\ntruncate -s 0 /cases/C1/evidence/disk.E01", "deny"),
        ("echo hi\nrm -rf /cases/C1/evidence", "deny"),
        ("echo hi\ncp /tmp/x /cases/C1/evidence/", "deny"),
        ("echo go\ncd /cases/C1/evidence\ntar xf /tmp/a.tar", "deny"),
        ("cat <<-EOF > analysis/n.md\n\tbody\n\tEOF\nrm /cases/C1/evidence/x", "deny"),
        ("cat <<EOF > analysis/notes.md\nresult: $(rm /cases/C1/evidence/x)\nEOF", "deny"),
        ("bash <<'EOF'\nrm -f /cases/C1/evidence/disk.E01\nEOF", "deny"),
        ("X=$(cat <<EOF\nresult $(rm /cases/C1/evidence/x)\nEOF\n)", "deny"),
        ("X=$(cat <<'EOF'\nresult $(rm /cases/C1/evidence/x)\nEOF\n); rm /cases/C1/evidence/y", "deny"),
        ("python3 - <<'EOF'\nimport os\nos.remove('/cases/C1/evidence/disk.E01')\nEOF", "ask"),
        # read-only scripts and reports
        ("mkdir -p /cases/C1/analysis\n"
         "strings -a /cases/C1/evidence/mem.raw > /cases/C1/analysis/strings.txt", "no-opinion"),
        ("touch analysis/.started\nsha256sum /cases/C1/evidence/disk.E01 > analysis/hash.txt", "no-opinion"),
        ("tee /cases/C1/analysis/report.md <<'EOF'\nImage /cases/C1/evidence/disk.E01 was hashed\nEOF",
         "no-opinion"),
        ("cat <<'EOF' > analysis/notes.md\nThe attacker ran: whoami; touch /cases/C1/evidence/y\nEOF",
         "no-opinion"),
        ("cat <<EOF > analysis/notes.md\nran: whoami; touch /cases/C1/evidence/y | rm x & ok\nEOF",
         "no-opinion"),
        ("cat <<'EOF' > analysis/notes.md\nresult: $(rm /cases/C1/evidence/x)\nEOF", "no-opinion"),
        ("cat <<-EOF > analysis/n.md\n\tbody ; rm /cases/C1/evidence/x\n\tEOF\necho done", "no-opinion"),
        ("cat > /cases/C1/analysis/report.md <<'EOF'\n# Report\nThe evidence at "
         "/cases/C1/evidence/disk.E01 shows `rm -rf` usage; > redirects; | pipes.\nEOF", "no-opinion"),
        ("tee -a /cases/C1/analysis/log.md <<EOF\nChecked $(date) evidence intact\nEOF", "no-opinion"),
        # here-doc inside $(...) whose body has an apostrophe and an unbalanced paren
        ("git commit -m \"$(cat <<'EOF'\nFix the attacker's (unbalanced note\nEOF\n)\"", "no-opinion"),
        ("NOTE=$(cat <<'EOF'\nit's done ) here\nEOF\n)\necho \"$NOTE\" > /cases/C1/analysis/n.md",
         "no-opinion"),
        ("X=$(cat <<'EOF'\nresult $(rm /cases/C1/evidence/x)\nEOF\n)", "no-opinion"),
        ("sha256sum /cases/C1/evidence/disk.E01 \\\n  > /cases/C1/analysis/hash.txt", "no-opinion"),
        ("echo 'multi\nline' > /cases/C1/analysis/x\nls /cases/C1/evidence", "no-opinion"),
        ("# rm -rf /cases/C1/evidence\nls /cases/C1/evidence  # comment", "no-opinion"),
        ("for f in /cases/C1/evidence/*.json; do\n  jq -c . \"$f\" >> /cases/C1/analysis/all.jsonl\ndone",
         "no-opinion"),
        ("cd /cases/C1\nfor f in evidence/cloudtrail/*.json.gz; do\n  zcat \"$f\" | jq -c '.Records[]'\n"
         "done > analysis/ct.jsonl", "no-opinion"),
    ])
    def test_scripts(self, command, expected):
        assert _bash(command, cwd=C1) == expected


class TestCompoundCommandsAndWrappers:
    """Finding 4: reserved words, { } groups, ! and wrapper options with values."""

    @pytest.mark.parametrize("command", [
        "for f in /cases/C1/evidence/*.evtx; do mv \"$f\" /cases/C1/analysis/; done",
        "for f in /cases/C1/evidence/*.tmp; do sed -i s/a/b/ \"$f\"; done",
        "if [ -f /cases/C1/evidence/disk.raw ]; then truncate -s 0 /cases/C1/evidence/disk.raw; fi",
        "{ cp /tmp/notes.txt /cases/C1/evidence/notes.txt; }",
        "! rm /cases/C1/evidence/x",
        "while true; do rm /cases/C1/evidence/x; done",
        "for i in 1; do echo x > /cases/C1/evidence/a; done",
        "case \"$1\" in *.gz) gzip -d /cases/C1/evidence/a.gz;; esac",
        "case $f in *.gz|*.zip) rm /cases/C1/evidence/$f;; esac",
        "[[ -f x ]] && rm -rf /cases/C1/evidence",
        "cleanup() { rm -f /cases/C1/evidence/x; }",
        "(cd /cases/C1/evidence && rm x)",
        "sudo -u sansforensics rm /cases/C1/evidence/x",
        "nice -n 19 rm -rf /cases/C1/evidence/tmp",
        "timeout -s KILL 30 rm /cases/C1/evidence/x",
        "ionice -c 3 truncate -s0 /cases/C1/evidence/x",
        "env -u FOO truncate -s0 /cases/C1/evidence/x",
        "sudo -u x cp a /cases/C1/evidence/b",
        "cd /cases/C1/evidence && if true; then rm -f disk.E01; fi",
        "sudo -D /cases/C1/evidence rm disk.E01",
        "env -C /cases/C1/evidence touch x",
        "env -S 'rm /cases/C1/evidence/x'",
        "sudo -e /cases/C1/evidence/notes.txt",
        "sudoedit /cases/C1/evidence/notes.txt",
        "/usr/bin/time -o /cases/C1/evidence/t.txt ls",
        "exec 3<>/cases/C1/evidence/a",
        # one-line "function NAME { ...; }" and "coproc NAME { ...; }" bodies
        "function f { rm /cases/C1/evidence/x; }; f",
        "function f { mv /cases/C1/evidence/x /tmp/; }; f",
        "function f { sed -i s/a/b/ /cases/C1/evidence/x; }",
        "coproc NAME { rm /cases/C1/evidence/x; }",
        "coproc NAME while true; do rm /cases/C1/evidence/x; done",
        "coproc rm /cases/C1/evidence/x",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=HOME) == "deny"

    @pytest.mark.parametrize("command", [
        "{ python3 -c \"import os; os.remove('/cases/C1/evidence/disk.E01')\"; }",
        "if true; then python3 -c \"import os; os.remove('/cases/C1/evidence/disk.E01')\"; fi",
    ])
    def test_ask(self, command):
        assert _bash(command, cwd=HOME) == "ask"

    @pytest.mark.parametrize("command", [
        "time -p sha256sum /cases/C1/evidence/x",
        "cleanup() { rm -f /tmp/x; }; cleanup",
        "(cd /cases/C1/evidence && ls); rm x",
        "case x in\n  a) ls /cases/C1/evidence ;;\n  *) echo no ;;\nesac",
        "function f { ls /cases/C1/evidence; }; f",
        "coproc NAME { cat /cases/C1/evidence/x; }",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=C1) == "no-opinion"


class TestVariablesAndSubstitutions:
    """Finding 5: $VARS, NAME=value, loop variables, $(...)/backticks, eval, sh -c."""

    @pytest.mark.parametrize("command", [
        'rm -f "$VALKYRIE_CASE_DIR/evidence/disk.E01"',
        'cd "$VALKYRIE_CASE_DIR/evidence" && rm -f disk.E01',
        'cp /tmp/notes.txt "$VALKYRIE_EVIDENCE_PATH/"',
        'echo x > "$VALKYRIE_EVIDENCE_PATH/notes.txt"',
        'sed -i s/a/b/ ${VALKYRIE_EVIDENCE_PATH}/log.txt',
        'mkdir "$VALKYRIE_EVIDENCE_PATH/scratch"',
        'grep foo /tmp/x | tee "$VALKYRIE_EVIDENCE_PATH/hits.txt"',
        'truncate -s 0 "${VALKYRIE_CASE_DIR}/evidence/disk.E01"',
        'rm -rf "$VALKYRIE_CASE_DIR"',
        'find "$VALKYRIE_EVIDENCE_PATH" -delete',
        'D=$VALKYRIE_CASE_DIR/evidence\ntouch $D/x',
    ])
    def test_environment_variables(self, command):
        assert _bash(command, cwd="/opt/valkyrie", env=CASE_ENV) == "deny"

    def test_interpreter_with_env_path_asks(self):
        command = 'python3 -c "import os; os.remove(\\"$VALKYRIE_EVIDENCE_PATH/disk.E01\\")"'
        assert _bash(command, cwd="/opt/valkyrie", env=CASE_ENV) == "ask"

    def test_single_quotes_do_not_expand(self):
        command = "echo x > '$VALKYRIE_EVIDENCE_PATH/notes.txt'"
        assert _bash(command, cwd="/opt/valkyrie", env=CASE_ENV) == "no-opinion"

    @pytest.mark.parametrize("command,expected", [
        ("CASE=/cases/C1; rm $CASE/evidence/disk.E01", "deny"),
        ('export EV=/cases/C1/evidence; touch "$EV/x"', "deny"),
        ("echo $(rm /cases/C1/evidence/x)", "deny"),
        ('echo "$(rm /cases/C1/evidence/x)"', "deny"),
        ("echo `rm /cases/C1/evidence/x`", "deny"),
        ("tee >(gzip > /cases/C1/evidence/x.gz) < /tmp/in", "deny"),
        ('for f in /cases/C1/evidence/*.gz; do gzip -dc "$f" > "${f%.gz}"; done', "deny"),
        ("touch /cases/C1/{analysis,evidence}/x", "deny"),
        ('eval "rm /cases/C1/evidence/x"', "deny"),
        ('bash -c "rm /cases/C1/evidence/x"', "deny"),
        ("trap 'rm -rf /cases/C1/evidence' EXIT; ls", "deny"),
        ("bash -lc 'cd /cases/C1/evidence && rm disk.E01'", "deny"),
        ('sudo bash -c "echo x > /cases/C1/evidence/a"', "deny"),
        # only known at run time, with evidence in scope: a human decides
        ('rm -rf "$UNSET_THING"/x; ls /cases/C1/evidence', "ask"),
        ('for f in $(ls /cases/C1/evidence); do rm "$f"; done', "ask"),
        ('$TOOL /cases/C1/evidence/x', "ask"),
        ('vol -f /cases/C1/evidence/mem.raw -o "$OUT" windows.malfind --dump', "ask"),
        ("echo x > /cases/C1/$(date +%s).txt", "ask"),
        ("rm -rf /cases/C1/$x", "ask"),
        ('X=/cases/C1/evidence touch "$X/y"', "ask"),
        ("cd /cases/C1/ev*/ && rm x", "ask"),
        ('cd "$(dirname /cases/C1/evidence/x)" && vol -f mem.raw windows.dumpfiles', "ask"),
        # knowable and harmless
        ('rm -rf "$UNSET_THING"/x', "no-opinion"),
        ("diff <(sort /cases/C1/evidence/a) <(sort /cases/C1/analysis/b)", "no-opinion"),
        ('for f in /cases/C1/evidence/*.evtx; do evtx_dump "$f" > "/cases/C1/analysis/$(basename "$f").json";'
         ' done', "no-opinion"),
        ('for f in /cases/C1/analysis/*.json; do jq . "$f" > "${f%.json}.pretty"; done', "no-opinion"),
        ('cd /cases/C1 && for f in analysis/*.json; do jq . "$f" > "${f%.json}.out"; done', "no-opinion"),
        ('find /cases/C1/evidence -name "*.gz" | while read f; do gzip -dc "$f" > '
         '/cases/C1/analysis/$(basename "$f" .gz); done', "no-opinion"),
        ("OUT=/cases/C1/analysis; vol -f /cases/C1/evidence/mem.raw -o $OUT windows.malfind --dump",
         "no-opinion"),
        ("touch /cases/C1/{analysis,reports}/x", "no-opinion"),
        ('sh -ec "ls /cases/C1/evidence"', "no-opinion"),
        ("echo $'rm /cases/C1/evidence/x'", "no-opinion"),
        ("echo it\\'s fine > /tmp/x", "no-opinion"),
    ])
    def test_shell_values(self, command, expected):
        assert _bash(command, cwd="/opt/valkyrie") == expected


class TestQuotingAndParseFailures:
    """$'...' escapes, quotes and substitutions inside ${...}, and commands that do not parse."""

    @pytest.mark.parametrize("body,value", [
        # values printed by GNU bash 5.2.21: printf '%s' $'<body>' | od -An -tx1
        (r"/cases/C1/evid\x65nce", "/cases/C1/evidence"),
        (r"/cases/C1/evid\145nce", "/cases/C1/evidence"),
        (r"\x41\101\u0041\cA\c?\z\x", "AAA\x01\x7f\\z\\x"),
        (r"it\'s\n", "it's\n"),
        (r"caf\xc3\xa9", "caf\u00e9"),
        (r"\777", "\udcff"),         # byte 0xff, as os.fsdecode spells it
        (r"a\x00b", "a"),            # a NUL byte ends the string
        (r"evid\x{65}nce", "evidence"),
        (r"\x{41}B\x{6}5\x{4", "AB\x065\x04"),
        (r"\x{41}}", "A}"),
        (r"a\x{100}b", "a"),         # only the low byte is kept: NUL
        (r"\c\\x\c\a", "\x1cx\x1ca"),
    ])
    def test_ansi_c_values(self, body, value):
        assert hook.ansi_c(body) == value

    @pytest.mark.parametrize("name,pattern,matches", [
        # GNU bash 5.2.21: for f in <pattern>; do ...; done in a directory holding the name
        ("evidence", "[^a]vidence", True), ("evidence", "[^e]*", False), ("^a", "[^a]*", True),
        ("evidence", "[[:alpha:]]vidence", True), ("9x", "[[:alpha:]]*", False),
        ("9x", "[^[:alpha:]]*", True), ("evidence", "[![:alpha:]]*", False),
        ("Abc", "[[:upper:]]*", True), ("evidence", "[[:foo:]]*", False),
        ("evidence", "[z-a]*", False), ("a]b", "[]a]*", True),
        # equivalence classes and collating symbols; '^' after the start of a set is literal
        ("evidence", "[[=e=]]vidence", True), ("evidence", "[[.e.]]vidence", True),
        ("^", "[a[^]", True), ("!", "[a[^]", False), ("=vidence", "[=e=]vidence", True),
    ])
    def test_glob_brackets_as_in_bash(self, name, pattern, matches):
        assert hook.glob_match(name, pattern) is matches

    @pytest.mark.parametrize("ref,value", [
        # GNU bash 5.2.21: V=/cases/C1/evidence/; printf '%s' "${<ref>}"
        ("V%/", "/cases/C1/evidence"), ("V%/*", "/cases/C1/evidence"), ("V%%/*", ""),
        ("V%/evidence/", "/cases/C1"), ("V%e*", "/cases/C1/evidenc"), ("V%%e*", "/cas"),
        ("V%[[:alpha:]]/", "/cases/C1/evidenc"), ("V%.gz", "/cases/C1/evidence/"),
    ])
    def test_suffix_removal_values(self, ref, value):
        assert hook.lookup(ref, {"V": [("/cases/C1/evidence/", False)]}) == [(value, False)]

    def test_suffix_removal_with_an_equivalence_class(self):
        # bash 5.2.21: X=/cases/C1/evidencee; echo "${X%[[=e=]]}" -> /cases/C1/evidence
        assert hook.lookup("X%[[=e=]]", {"X": [("/cases/C1/evidencee", False)]}) == [("/cases/C1/evidence", False)]
        assert _bash('X=/cases/C1/evidencee; rm -rf "${X%[[=e=]]}"', cwd=HOME) == "deny"

    @pytest.mark.parametrize("command,expected", [
        ("rm $'/cases/C1/evid\\x65nce/x'", "deny"),
        ("rm $'/cases/C1/evid\\145nce/x'", "deny"),
        ("rm $'/cases/C1/evid\\u0065nce/x'", "deny"),
        ("$'\\x72m' /cases/C1/evidence/x", "deny"),
        ("bash -c $'rm /cases/C1/evidence/x\\n'", "deny"),
        ("echo $(echo $'it\\'s'); rm /cases/C1/evidence/x", "deny"),
        ("rm $'/cases/C1/evid\\x00ence/x'", "no-opinion"),
        # quotes and substitutions inside ${...}
        ('echo "${y:-"}"}"; rm "$VALKYRIE_EVIDENCE_PATH/x"', "deny"),
        ("echo ${x#'}'}; truncate -s0 \"$VALKYRIE_EVIDENCE_PATH/disk.E01\"", "deny"),
        ("echo ${x:-{}; rm /cases/C1/evidence/x", "deny"),
        ("echo $(echo ${x:-)}); rm /cases/C1/evidence/x", "deny"),
        ("echo ${x:-$(rm /cases/C1/evidence/x)}", "deny"),
        ('echo "${x:-`rm /cases/C1/evidence/x`}"', "deny"),
        ('echo "${y:-"}"}" > /cases/C1/analysis/x', "no-opinion"),
        # ${NAME:-word} is NAME's value when NAME is set, however complex the word
        ('rm -rf "${VALKYRIE_EVIDENCE_PATH:-${HOME}/ev}"', "deny"),
        ('rm -f "${VALKYRIE_EVIDENCE_PATH:-$(pwd)/ev}/x"', "deny"),
        ('rm -f "${VALKYRIE_EVIDENCE_PATH:-"/tmp"}/x"', "deny"),
        ("rm -f \"${VALKYRIE_EVIDENCE_PATH:-'/tmp'}/x\"", "deny"),
        ('E=${VALKYRIE_EVIDENCE_PATH:-"/cases/x/evidence"}; truncate -s0 "$E/disk.E01"', "deny"),
        ('rm -rf "${VALKYRIE_EVIDENCE_PATH:?}"', "deny"),
        ('rm -f "${VALKYRIE_EVIDENCE_PATH%/}/x"', "deny"),
        ('rm -rf "${VALKYRIE_EVIDENCE_PATH%/*}"', "deny"),
        ('rm -f "${VALKYRIE_CASE_DIR:-"/tmp"}/analysis/x"', "no-opinion"),
        ("rm -f ${VALKYRIE_CASE_DIR%/*}/notes.txt", "no-opinion"),
        # single quotes in an unquoted ${...} make its text literal; in double quotes they do not
        ("echo ${x-'$(echo }'}", "no-opinion"),
        ("echo ${x:-'$(rm /cases/C1/evidence/x)'}", "no-opinion"),
        # a ${...} inside double quotes has its own quoting: bash 5.2.21 runs this rm
        ("""echo ${x:-"${y:-"'$(rm -rf /cases/C1/evidence)'"}"}""", "deny"),
        ("echo \"${x:-'$(rm /cases/C1/evidence/x)'}\"", "deny"),
        ("echo ${x:-\"it's $(rm /cases/C1/evidence/x)\"}", "deny"),
        ("rm $'/cases/C1/evid\\x{65}nce/x'", "deny"),
        # substitutions inside arithmetic run; ((...) ...) is a subshell, not arithmetic
        ("echo $(( $(rm /cases/C1/evidence/x) + 1 ))", "deny"),
        ("x=$(( `rm /cases/C1/evidence/x` ))", "deny"),
        ("(( $(rm /cases/C1/evidence/x) ))", "deny"),
        ("for ((i=$(rm /cases/C1/evidence/x);i<1;i++)); do :; done", "deny"),
        ("((rm /cases/C1/evidence/x); true)", "deny"),
        ("echo $((rm /cases/C1/evidence/x); true)", "deny"),
        ("echo ${x:-$(( $(rm /cases/C1/evidence/x) ))}", "deny"),
        ("echo $(( (1+2) * $(wc -l < /cases/C1/evidence/x) )) > /cases/C1/analysis/n", "no-opinion"),
        # bracket expressions as Bash reads them
        ("rm -rf /cases/C1/[^a]vidence", "deny"),
        ("rm -f /cases/C1/[[:alpha:]]vidence/x", "deny"),
        # any command the hook cannot parse asks, near evidence or not
        ("echo it's", "ask"),
        ('echo "${x:-it\'s}"', "ask"),
        ("ls $(cat /tmp/list", "ask"),
    ])
    def test_decisions(self, command, expected):
        assert _bash(command, cwd=HOME, env=CASE_ENV) == expected


class TestAncestorsOfEvidence:
    """Finding 6: tree-wide writes on directories that contain evidence."""

    @pytest.mark.parametrize("command,cwd,expected", [
        ("rm -rf /cases/C1/*", HOME, "deny"),
        ("rm -rf /cases/C1", HOME, "deny"),
        ("rm -rf /cases", HOME, "deny"),
        ("rm -rf /cases/*", HOME, "deny"),
        ("rm -rf /mnt", HOME, "deny"),
        ("chmod -R 777 /cases/C1", HOME, "deny"),
        ("chown -R sansforensics /cases/C1", HOME, "deny"),
        ("chattr -R +i /cases/C1", HOME, "deny"),
        ("cd /cases/C1 && chmod -R u+w .", HOME, "deny"),
        ("mv /cases/C1 /cases/C1-old", HOME, "deny"),
        ("rsync -a --delete /tmp/staging/ /cases/C1/", HOME, "deny"),
        ("gzip -dr /cases/C1", HOME, "deny"),
        ("tar czf /tmp/x.tgz --remove-files /cases/C1/evidence", HOME, "deny"),
        ("tar -C /cases/C1 -czf /tmp/x.tgz --remove-files evidence", HOME, "deny"),
        # filtered or content-dependent: a human decides
        ("find /cases/C1 -name '*.tmp' -delete", HOME, "ask"),
        ("find /cases -name '*.E01' -delete", HOME, "ask"),
        ("find /cases/C1 -type f -exec rm {} \\;", HOME, "ask"),
        ("find /cases/C1 -path '*/evidence' -prune -o -name '*.tmp' -delete", HOME, "ask"),
        ("find . -delete", C1, "ask"),
        ("cp -r /tmp/restore/* /cases/C1/", HOME, "ask"),
        ("tar xzf bundle.tgz -C /cases/C1", HOME, "ask"),
        ("unzip -o evidence.zip -d /cases/C1", HOME, "ask"),
        ("tar xf /cases/C1/evidence/a.tar", C1, "ask"),
        ("unzip /cases/C1/evidence/export.zip", C1, "ask"),
        ("sudo chmod -R a+w /cases/C1", HOME, "deny"),
        # not ancestors
        ("rm -rf /cases/C1/analysis/tmp", HOME, "no-opinion"),
        ("rm -rf /cases/C1/analysis/*", HOME, "no-opinion"),
        ("rm -rf /cases/C1/*.tmp", HOME, "no-opinion"),
        ("rm -f /cases/C1/notes.txt", HOME, "no-opinion"),
        ("chmod -R u+w /cases/C1/analysis", HOME, "no-opinion"),
        ("chmod 644 /cases/C1/report.md", HOME, "no-opinion"),
        ("cp -r /tmp/restore /cases/C1/analysis/", HOME, "no-opinion"),
        ("cp /tmp/notes.txt /cases/C1/", HOME, "no-opinion"),
        ("mv /tmp/x /cases/C1/", HOME, "no-opinion"),
        ("rsync -av --delete /tmp/src/ /cases/C1/analysis/", HOME, "no-opinion"),
        ("find /cases/C1 -name '*.json' -exec jq . {} \\;", HOME, "no-opinion"),
        ("tar xf /cases/C1/evidence/a.tar", AN, "no-opinion"),
    ])
    def test_decisions(self, command, cwd, expected):
        assert _bash(command, cwd=cwd) == expected

    @pytest.mark.parametrize("command,cwd,expected", [
        # {} is a file under the start directory, so derived names stay under it
        ("find /cases/C1/evidence -name '*.json' -exec cp {} {}.bak \\;", HOME, "deny"),
        ("find /cases/C1/evidence -type f -exec dd if={} of={}.copy \\;", HOME, "deny"),
        ("find /cases/C1/evidence -name '*.json.gz' -exec gunzip {} +", HOME, "deny"),
        ("find /cases/C1/evidence -name '*.gz' -exec gzip -d {} +", HOME, "deny"),
        ("find /cases/C1/evidence -name '*.xz' -exec xz -d {} \\;", HOME, "deny"),
        ("find /cases/C1/evidence -name '*.log' -exec sed -i 's/a/b/' {} +", HOME, "deny"),
        ("find /cases/C1/evidence -type f -exec cp /dev/null {} \\;", HOME, "deny"),
        ("find /cases/C1/{analysis,evidence} -name '*.tmp' -exec rm {} +", HOME, "deny"),
        # -execdir runs in the found file's directory, under the start
        ("find /cases/C1/evidence -name '*.zip' -execdir unzip {} \\;", HOME, "deny"),
        ("find /cases/C1/evidence -name '*.tar' -execdir tar xf {} \\;", HOME, "deny"),
        ("find . -name '*.zip' -okdir unzip -o {} \\;", EV, "deny"),
        # over a directory that only contains evidence: filtered, a human decides
        ("find /cases/C1 -name '*.json.gz' -exec gunzip {} +", HOME, "ask"),
        ("find /cases/C1 -name '*.json.gz' -exec gzip -d {} +", HOME, "ask"),
        ("find /cases/C1 -name '*.xz' -exec xz {} \\;", HOME, "ask"),
        ("find /cases/C1 -name '*.log' -exec sed -i 's/a/b/' {} +", HOME, "ask"),
        ("find /cases/C1 -name '*.log' -exec cp /dev/null {} \\;", HOME, "ask"),
        ("find /cases/C1 -name '*.raw' -exec dd if=/dev/zero of={} \\;", HOME, "ask"),
        ("find /cases/C1 -name '*.zip' -execdir unzip -o {} \\;", HOME, "ask"),
        ("find /cases/C1 -name '*.tar' -execdir tar xf {} \\;", HOME, "ask"),
        ("find /cases/C1 -name '*.tmp' -exec rm -rf {} +", HOME, "ask"),
        ("find . -name '*.tmp' -exec mv {} /tmp/ \\;", C1, "ask"),
        # nowhere near evidence, or read-only
        ("find /cases/C1/analysis -name '*.json' -exec cp {} {}.bak \\;", HOME, "no-opinion"),
        ("find /cases/C1/analysis -name '*.zip' -execdir unzip {} \\;", HOME, "no-opinion"),
        ("find /tmp -name '*.gz' -exec gunzip {} +", HOME, "no-opinion"),
        ("find /cases/C1/evidence -name '*.zip' -execdir unzip -l {} \\;", HOME, "no-opinion"),
    ])
    def test_find_exec(self, command, cwd, expected):
        assert _bash(command, cwd=cwd) == expected

    def test_glob_matched_on_disk(self, tmp_path):
        case = tmp_path / "cases" / "C7"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis").mkdir()
        assert _bash(f"rm -rf {case}/[ae]*", cwd="/tmp") == "deny"
        assert _bash(f"rm -rf {case}/an*", cwd="/tmp") == "no-opinion"

    def test_case_tree_outside_slash_cases_is_found_on_disk(self, tmp_path):
        (tmp_path / "srv" / "cases" / "C2" / "evidence").mkdir(parents=True)
        for target in ("srv", "srv/cases", "srv/cases/C2"):
            assert _bash(f"rm -rf {tmp_path}/{target}", cwd="/tmp") == "deny", target

    def test_glob_over_budget_is_only_known_at_run_time(self, tmp_path):
        case = tmp_path / "cases" / "C7"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis").mkdir()
        command = f"rm -rf {case}/an*"
        assert _bash(command, cwd="/tmp") == "no-opinion"
        for limit, value in (("GLOB_ENTRIES", 0), ("GLOB_SECONDS", -1)):
            with mock.patch.object(hook, limit, value):
                assert _bash(command, cwd="/tmp") == "ask", limit

    def test_glob_with_too_many_matches_is_not_truncated(self, tmp_path):
        case = tmp_path / "cases" / "C7"
        (case / "evidence").mkdir(parents=True)
        for n in range(hook.MAX_GLOB_MATCHES + 1):
            (case / f"d{n:04}").mkdir()
        assert _bash(f"rm -rf {case}/d*", cwd="/tmp") == "ask"
        assert _bash(f"rm -rf {case}/d000*", cwd="/tmp") == "no-opinion"

    def test_literal_targets_are_judged_before_any_glob_walk(self):
        command = "rm -f /tmp/*/zzz.tmp; rm -f /cases/C1/evidence/disk.E01"
        with mock.patch.object(hook.Walker, "_walk", side_effect=AssertionError("walked")):
            assert _bash(command, cwd=HOME) == "deny"

    def test_deep_glob_from_root_finishes_well_within_the_hook_timeout(self):
        # install.sh gives the hook 10 s; a timed-out PreToolUse hook does not
        # block the call, so an unbounded walk would drop the deny that follows.
        for command, expected in [
                ("rm -f /*/*/*/*/*/*/*/*/zzz.tmp; rm -f /cases/C1/evidence/disk.E01", "deny"),
                ("rm -f /*/*/*/*/*/*/*/*/zzz.tmp", "ask")]:
            start = time.monotonic()
            assert _pre("Bash", {"command": command}, cwd=HOME) == expected
            assert time.monotonic() - start < 5, command

    def test_bracket_globs_matched_on_disk_as_in_bash(self, tmp_path):
        case = tmp_path / "cases" / "C7"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis").mkdir()
        assert _bash(f"rm -rf {case}/[^a]*", cwd="/tmp") == "deny"
        assert _bash(f"rm -rf {case}/[[:lower:]]vid*", cwd="/tmp") == "deny"
        assert _bash(f"rm -rf {case}/[^e]*", cwd="/tmp") == "no-opinion"

    def test_execdir_reason_shows_the_run_time_part(self):
        reason = _reason("find /cases/C1/evidence -execdir evtx_dump {} \\;", HOME)
        assert "\0" not in reason and "(/cases/C1/evidence/$…)" in reason

    def test_unrelated_cases_folder_is_not_an_ancestor(self, tmp_path):
        # A repository's test data folder named "cases" holds no evidence.
        (tmp_path / "project" / "tests" / "cases" / "parser").mkdir(parents=True)
        for target in ("project", "project/tests", "project/tests/cases",
                       "project/tests/cases/parser"):
            assert _bash(f"rm -rf {tmp_path}/{target}", cwd="/tmp") == "no-opinion", target


class TestCompressorsAndArchives:
    """Finding 7: in-place (de)compression is a write; listing and extracting elsewhere is not."""

    @pytest.mark.parametrize("command", [
        "gzip -d /cases/C1/evidence/cloudtrail/123456789012_CloudTrail_us-east-1.json.gz",
        "gzip -dr /cases/C1/evidence/cloudtrail/",
        "gzip /cases/C1/evidence/a.json",
        "gzip -dk /cases/C1/evidence/a.gz",
        "gunzip /cases/C1/evidence/a.gz",
        "bzip2 -d /cases/C1/evidence/logs.bz2",
        "pigz -d /cases/C1/evidence/a.gz",
        "lz4 -d --rm /cases/C1/evidence/a.lz4",
        "lz4 -d /cases/C1/analysis/a.lz4 /cases/C1/evidence/a",
        "lzma -d /cases/C1/evidence/a.lzma",
        "xz -d /cases/C1/evidence/a.xz",
        "zstd -d /cases/C1/evidence/a.zst",
        "zstd -d --rm /cases/C1/evidence/a.zst -o /cases/C1/analysis/a",
        "cd /cases/C1/evidence/cloudtrail && gzip -d *.gz",
        "tar -xf /tmp/a.tar -C /cases/C1/evidence",
        "7z x /tmp/evidence.7z -o/cases/C1/evidence",
        "tar czf /cases/C1/evidence/x.tgz /cases/C1/analysis",
        "unzip -T /cases/C1/evidence/export.zip",
        "7z a /cases/C1/evidence/x.7z /tmp/x",
        "7z a /tmp/x.7z /cases/C1/evidence/a -sdel",
        "patch /cases/C1/evidence/a.txt /tmp/x.diff",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=HOME) == "deny"

    @pytest.mark.parametrize("command,cwd", [
        ("unrar x /cases/C1/evidence/a.rar", EV),
        ("cpio -idv < /cases/C1/evidence/a.cpio", EV),
        ("split -b 1M big.bin", EV),
        ("patch -p1 < /tmp/x.diff", EV),
    ])
    def test_denied_in_evidence_cwd(self, command, cwd):
        assert _bash(command, cwd=cwd) == "deny"

    @pytest.mark.parametrize("command", [
        "gunzip -c /cases/C1/evidence/a.gz | jq .",
        "gzip -dc /cases/C1/evidence/a.gz > /cases/C1/analysis/a.json",
        "gzip -t /cases/C1/evidence/a.gz",
        "gzip -l /cases/C1/evidence/a.gz",
        "gzip --stdout -d /cases/C1/evidence/a.gz > /tmp/a",
        "zcat /cases/C1/evidence/a.gz | jq .",
        "xz -dc /cases/C1/evidence/disk.raw.xz > /cases/C1/analysis/disk.raw",
        "zstd -d /cases/C1/evidence/a.zst -o /cases/C1/analysis/a",
        "zstd -d /cases/C1/evidence/a.zst --output-dir-flat /cases/C1/analysis",
        "lz4 -d /cases/C1/evidence/a.lz4 /cases/C1/analysis/a",
        "lz4 -dc /cases/C1/evidence/a.lz4 | strings",
        "bzip2 -dc /cases/C1/evidence/a.bz2 | strings",
        "gzip -9 /cases/C1/analysis/big.json",
        "gzip -c < /cases/C1/evidence/a.json > /cases/C1/analysis/a.gz",
        "tar -tzf /cases/C1/evidence/logs.tgz",
        "tar tvf /cases/C1/evidence/logs.tar",
        "unzip -l /cases/C1/evidence/export.zip",
        "unzip -p /cases/C1/evidence/export.zip | jq .",
        "unzip -t /cases/C1/evidence/export.zip",
        "unzip -Z /cases/C1/evidence/export.zip",
        "7z l /cases/C1/evidence/x.7z",
        "7z t /cases/C1/evidence/x.7z",
        "7z e /cases/C1/evidence/a.7z -so | strings",
        "tar -xzf /cases/C1/evidence/logs.tgz -C /cases/C1/analysis/",
        "tar xzf /cases/C1/evidence/logs.tgz -C /cases/C1/analysis/",
        "tar --extract --file=/cases/C1/evidence/logs.tar --directory=/cases/C1/analysis",
        "tar -xOf /cases/C1/evidence/a.tar etc/passwd",
        "tar czf /cases/C1/exports/x.tgz /cases/C1/evidence",
        "unzip /cases/C1/evidence/export.zip -d /cases/C1/analysis/export",
        "unzip -q /cases/C1/evidence/export.zip -d/cases/C1/analysis/export",
        "unzip -o /cases/C1/evidence/export.zip -d /cases/C1/analysis/export",
        "cd /cases/C1 && unzip evidence/export.zip -d analysis/",
        "7z x /cases/C1/evidence/a.7z -o/cases/C1/analysis/a",
        "unrar x /cases/C1/evidence/a.rar /cases/C1/analysis/",
        "unrar l /cases/C1/evidence/a.rar",
        "cpio -it < /cases/C1/evidence/a.cpio",
        "split -b 1M /cases/C1/evidence/big.bin /cases/C1/analysis/part_",
        "patch --dry-run -p1 < /tmp/x.diff",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=HOME) == "no-opinion"


class TestOutputOptions:
    """Findings 8 and 30: output-file options and tools writing into the cwd."""

    @pytest.mark.parametrize("command,cwd", [
        ("vol -f /cases/C1/evidence/mem.raw -o /cases/C1/evidence windows.memmap --dump", HOME),
        ("vol -f /cases/C1/evidence/mem.raw -o/cases/C1/evidence windows.memmap --dump", HOME),
        ("vol -f /cases/C1/evidence/mem.raw --output-dir=/cases/C1/evidence windows.malfind --dump", HOME),
        ("curl -o /cases/C1/evidence/x https://example.com", HOME),
        ("curl -sSo /cases/C1/evidence/x https://example.com", HOME),
        ("wget -O /cases/C1/evidence/x https://example.com", HOME),
        ("sort -o /cases/C1/evidence/a /cases/C1/evidence/a", HOME),
        ("sort -uo /cases/C1/evidence/a /cases/C1/analysis/in.txt", HOME),
        ("sort --output=/cases/C1/evidence/a /cases/C1/evidence/a", HOME),
        ("sort --out=/cases/C1/evidence/a /tmp/a", HOME),
        ("sort -o /cases/C1/evidence/disk.E01 /dev/null", C1),
        ("cd /cases/C1/evidence && sort -o disk.E01 disk.E01", HOME),
        ("sort -o cases/C1/evidence/Security.evtx cases/C1/analysis/in.txt", "/opt/valkyrie"),
        ("sort -T /cases/C1/evidence /tmp/big", HOME),
        ("uniq /tmp/a /cases/C1/evidence/a", HOME),
        ("uniq cases/C1/analysis/in.txt cases/C1/evidence/u.txt", "/opt/valkyrie"),
        ("xxd /tmp/x /cases/C1/evidence/disk.E01", HOME),
        ("xxd -r -p hex.txt /cases/C1/evidence/disk.raw", HOME),
        ("xxd -r -p hex.txt cases/C1/evidence/disk.raw", "/opt/valkyrie"),
        ("openssl enc -in /tmp/x -out /cases/C1/evidence/x", HOME),
        ("log2timeline.py --storage-file /cases/C1/evidence/x.plaso /cases/C1/evidence/disk.E01", HOME),
        ("psort.py -o l2tcsv -w /cases/C1/evidence/t.csv /cases/C1/analysis/x.plaso", HOME),
        ("ewfacquire -t /cases/C1/evidence/new /dev/sdb", HOME),
        ("tcpdump -r /cases/C1/evidence/a.pcap -w /cases/C1/evidence/b.pcap", HOME),
        ("bulk_extractor -o /cases/C1/evidence/be /cases/C1/evidence/disk.raw", HOME),
        ("MFTECmd.exe -f /cases/C1/evidence/MFT --csv /cases/C1/evidence/out", HOME),
        ("python3 parse.py --output /cases/C1/evidence/out.json", HOME),
        ("somecmd --output-file=/cases/C1/evidence/o", HOME),
    ])
    def test_denied(self, command, cwd):
        assert _bash(command, cwd=cwd) == "deny"

    @pytest.mark.parametrize("command", [
        "vol.py -f /cases/C1/evidence/mem.raw -o /cases/C1/analysis windows.malfind --dump",
        "vol -f /cases/C1/evidence/mem.raw windows.pslist",
        "vol.py -f /cases/C1/evidence/mem.raw procdump -o 0x81234 -D /cases/C1/analysis",
        "sort -k2 -t, /cases/C1/evidence/a.csv | uniq -c > /cases/C1/analysis/counts.txt",
        "sort -o /cases/C1/analysis/sorted.txt /cases/C1/evidence/a.txt",
        "openssl dgst -sha256 /cases/C1/evidence/x",
        "log2timeline.py --storage-file /cases/C1/analysis/x.plaso /cases/C1/evidence/disk.E01",
        "psort.py -o l2tcsv -w /cases/C1/analysis/t.csv /cases/C1/analysis/x.plaso",
        "ewfexport -t /cases/C1/analysis/raw /cases/C1/evidence/disk.E01",
        "tcpdump -nn -r /cases/C1/evidence/a.pcap 'port 53'",
        "bulk_extractor -o /cases/C1/analysis/be /cases/C1/evidence/disk.raw",
        "dotnet MFTECmd.dll -f /cases/C1/evidence/MFT --csv /cases/C1/analysis/out",
        "EvtxECmd -d /cases/C1/evidence/evtx --csv /cases/C1/analysis --csvf evtx.csv",
        "fls -o 2048 -r /cases/C1/evidence/disk.E01",
        "xxd -s 0x200 -l 512 /cases/C1/evidence/disk.raw",
        "xxd -c 32 /cases/C1/evidence/disk.raw /cases/C1/analysis/dump.hex",
        "uniq -c /cases/C1/evidence/x",
        "uniq -f 2 /cases/C1/evidence/x /cases/C1/analysis/u",
        "grep -o 'foo' /cases/C1/evidence/x",
        "lsblk -o NAME,SIZE",
        "trap - EXIT",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=HOME) == "no-opinion"

    def test_dash_means_stdout_only_where_the_tool_says_so(self):
        # wget/curl write "-" to stdout (they still ask: not modelled in an evidence cwd);
        # GNU sort -o - creates a file named "-" (checked with coreutils sort).
        assert _bash("wget -qO- https://example.com | jq .", cwd=EV) == "ask"
        assert _bash("curl -sSo - https://example.com | jq .", cwd=EV) == "ask"
        assert _bash("sort -o - /tmp/a.txt", cwd=EV) == "deny"


class TestMountsAndBlockDevices:
    """Finding 14: mounting or attaching evidence needs read-only mode."""

    @pytest.mark.parametrize("command", [
        "mount -o loop /cases/C1/evidence/disk.raw /mnt/x",
        "sudo mount -o loop /cases/C1/evidence/disk.raw /mnt/img",
        "mount /cases/C1/evidence/disk.raw /mnt/x",
        "sudo mount -w /cases/C1/evidence/disk.raw /mnt/x",
        "sudo mount --options=rw /cases/C1/evidence/disk.raw /mnt/x",
        "sudo mount -orw,loop /cases/C1/evidence/disk.raw /mnt/x",
        "mount -o ro,rw /cases/C1/evidence/disk.raw /mnt/x",
        "mount -r -w /cases/C1/evidence/disk.raw /mnt/x",
        "mount --bind /cases/C1/evidence /mnt/x",
        "sudo mount /dev/sdb1 /cases/C1/evidence/mnt",
        "sudo losetup -f --show /cases/C1/evidence/disk.raw",
        "fsck -y /cases/C1/evidence/disk.raw",
        "sudo e2fsck -fy /cases/C1/evidence/disk.raw",
        "fsck.ext4 -p /cases/C1/evidence/disk.raw",
        "sudo ntfsfix /cases/C1/evidence/disk.raw",
        "xfs_repair /cases/C1/evidence/disk.raw",
        "xfs_repair -L /cases/C1/evidence/disk.raw",
        "sudo kpartx -av /cases/C1/evidence/disk.raw",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=HOME) == "deny"

    @pytest.mark.parametrize("command", [
        "sudo mount -o ro,loop /cases/C1/evidence/disk.raw /mnt/x",
        "sudo mount -o loop,ro,noload,offset=1048576 /cases/C1/evidence/disk.raw /mnt/x",
        "mount -r /cases/C1/evidence/disk.raw /mnt/x",
        "mount -o bind,ro /cases/C1/evidence /mnt/x",
        "sudo mount -o remount,ro /cases/C1/evidence",
        "mount",
        "sudo mount /dev/sdb1 /mnt/usb",
        "sudo mount -o rw /dev/sdb1 /mnt/usb",
        "sudo mount -o rw,loop /tmp/scratch.img /mnt/scratch",
        "sudo mount -o remount,rw /mnt/usb",
        "mount -o rw /dev/sdb1 /cases/C1/analysis/mnt",
        "mount -o rw,ro /cases/C1/evidence/disk.raw /mnt/x",
        "sudo losetup -rf --show /cases/C1/evidence/disk.raw",
        "sudo losetup --read-only -P -f --show /cases/C1/evidence/disk.raw",
        "losetup -a",
        "e2fsck -fn /cases/C1/evidence/disk.raw",
        "fsck -n /cases/C1/evidence/disk.raw",
        "ntfsfix -n /cases/C1/evidence/disk.raw",
        "ntfsfix --no-action /cases/C1/evidence/disk.raw",
        "xfs_repair -n /cases/C1/evidence/disk.raw",
        "sudo kpartx -avr /cases/C1/evidence/disk.raw",
        "kpartx -l /cases/C1/evidence/disk.raw",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=HOME) == "no-opinion"

    def test_read_write_remount_of_a_directory_holding_evidence_asks(self):
        assert _bash("sudo mount -o remount,rw /cases/C1", cwd=HOME) == "ask"


class TestRedirectionOperators:
    """Findings 15 and 56: >| >& &> &>> <> and N>&M forms."""

    @pytest.mark.parametrize("command", [
        "echo x >| /cases/C1/evidence/a",
        "echo x >|/cases/C1/evidence/a",
        "echo x 1>| /cases/C1/evidence/a",
        "echo x 1>|/cases/C1/evidence/a",
        "cat a >| /cases/C1/evidence/f",
        "echo x >& /cases/C1/evidence/f",
        "echo x >&/cases/C1/evidence/f",
        "echo x &> /cases/C1/evidence/f",
        "echo x &>> /cases/C1/evidence/f",
        "echo x >> /cases/C1/evidence/f",
        "echo x 2> /cases/C1/evidence/f",
        "echo x <> /cases/C1/evidence/a",
        "echo x 1<> /cases/C1/evidence/a",
        "printf 'AAAA' 1<> /cases/C1/evidence/disk.raw",
        "exec 3<>/cases/C1/evidence/a",
        "echo x 2>&1 >| /cases/C1/evidence/f",
        "touch 2>&1 /cases/C1/evidence/marker",
        "truncate 2>&1 -s 0 /cases/C1/evidence/disk.E01",
        "chmod 2>&1 777 /cases/C1/evidence/disk.E01",
        ": > /cases/C1/evidence/x",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=HOME) == "deny"

    @pytest.mark.parametrize("command", [
        'grep "a<>b" /cases/C1/evidence/notes.txt 2>&1',
        "grep -c x /cases/C1/evidence/notes.txt >&2",
        "ls 2>&1 | head",
        "echo x >&-",
    ])
    def test_no_opinion_in_evidence_cwd(self, command):
        assert _bash(command, cwd=EV) == "no-opinion"


class TestSedInPlace:
    """Finding 16: every spelling of sed's in-place option."""

    @pytest.mark.parametrize("command", [
        "sed --in-place=.bak 's/a/b/' /cases/C1/evidence/a",
        "sed --in-pl s/a/b/ /cases/C1/evidence/a",
        "sed --in s/a/b/ /cases/C1/evidence/a",
        "sed --i=.orig s/a/b/ /cases/C1/evidence/a",
        "sed -i.bak s/a/b/ /cases/C1/evidence/a",
        "sed --in-place s/a/b/ /cases/C1/evidence/a",
        "sed -ni 's/a/b/p' /cases/C1/evidence/a",
        "sed -e s/a/b/ -i /cases/C1/evidence/a",
        "cd /cases/C1/evidence && sed --in-place=.bak s/a/b/ log.txt",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=HOME) == "deny"

    @pytest.mark.parametrize("command", [
        "sed -n '1,5p' /cases/C1/evidence/a",
        "sed -i s/a/b/ /cases/C1/analysis/report.md",
        "sed -e s/x/y/ /cases/C1/evidence/a > /cases/C1/analysis/a",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=HOME) == "no-opinion"


class TestReferenceAndSingleOperand:
    """Finding 17: reference files are read, and ln TARGET links into the cwd."""

    @pytest.mark.parametrize("command", [
        "ln -s /cases/C1/evidence/disk.E01",
        "ln -s /cases/C1/evidence/disk.E01 disk.E01",
        "ln -s /cases/C1/evidence/disk.E01 .",
        "touch -r /cases/C1/evidence/disk.E01 /cases/C1/analysis/disk.copy",
        "touch --reference=/cases/C1/evidence/a /cases/C1/analysis/b",
        "touch --reference /cases/C1/evidence/a /cases/C1/analysis/b",
        "truncate -r /cases/C1/evidence/a /cases/C1/analysis/b",
        "chmod --reference /cases/C1/evidence/a /cases/C1/analysis/b",
        "chmod --reference=/cases/C1/evidence/a /cases/C1/analysis/b",
        "cp /cases/C1/evidence/disk.E01",
    ])
    def test_no_opinion(self, command):
        assert _bash(command, cwd=AN) == "no-opinion"

    @pytest.mark.parametrize("command", [
        "cd /cases/C1/evidence && ln -s /x",
        "ln -sf /tmp/x /cases/C1/evidence/disk.E01",
        "touch -r /cases/C1/analysis/a /cases/C1/evidence/b",
    ])
    def test_denied(self, command):
        assert _bash(command, cwd=AN) == "deny"


def _nested_find(starts, levels, braces):
    """find STARTS -exec sh -c '<the same, one level down>' ';' nested ``levels`` deep."""
    arg = "{}" if braces else ""
    inner = f"find {arg}{starts} -exec true {arg} ';'"
    for _ in range(levels - 1):
        quoted = "'" + inner.replace("'", "'\\''") + "'"
        inner = f"find {arg}{starts} -exec sh -c {quoted} {arg} ';'"
    return inner


class TestTimeBudget:
    """A PreToolUse hook that times out does not block the call (Claude Code hooks
    documentation), so the hook checks its ANALYSIS_SECONDS budget while it lexes,
    expands and analyses a command, and answers in time for each known slow construct."""

    STARTS = "/tmp/{" + ",".join(f"d{n}" for n in range(16)) + "}"

    def test_out_of_time_asks(self):
        with mock.patch.object(hook, "ANALYSIS_SECONDS", -1):
            assert _bash("ls /tmp", cwd=HOME) == "ask"

    def test_glob_walk_stops_at_the_analysis_deadline(self):
        with mock.patch.object(hook, "DEADLINE", time.monotonic() - 1):
            assert hook.Walker(True).glob("/*") is None

    @pytest.mark.parametrize("command,reason", [
        # pass 1 (no glob matching) asks: the glob may match the evidence directory
        ("rm -rf {case}/an*", "only known at run time"),
        # nothing found before time ran out
        ("rm -rf {case}/analysis/*", "could not be evaluated in time"),
    ])
    def test_out_of_time_while_matching_globs(self, tmp_path, command, reason):
        # Matching the glob on disk would show it is harmless, but time runs out first.
        case = tmp_path / "cases" / "C7"
        (case / "evidence").mkdir(parents=True)
        (case / "analysis" / "a").mkdir(parents=True)
        command = command.format(case=case)
        assert _bash(command, cwd="/tmp") == "no-opinion"
        walk = hook.Walker._walk

        def slow_walk(self, pattern):
            matches = walk(self, pattern)
            hook.DEADLINE = float("-inf")       # the walk used up the time
            return matches
        with mock.patch.object(hook.Walker, "_walk", slow_walk), \
                mock.patch.object(hook, "DEADLINE", hook.DEADLINE):
            assert _bash(command, cwd="/tmp") == "ask"
            assert reason in _reason(command, "/tmp")

    def test_exponential_find_exec_nesting_answers_in_time(self):
        # Each level runs its sub-command once per start; with {} passed down,
        # every run differs (16^5 runs), so only the budget ends the analysis.
        command = _nested_find(self.STARTS, 5, braces=True) + "; rm -f /cases/C1/evidence/x"
        start = time.monotonic()
        with mock.patch.object(hook, "ANALYSIS_SECONDS", 0.5):
            assert _bash(command, cwd=HOME) == "ask"
            assert _bash("rm -f /cases/C1/evidence/x; " + command, cwd=HOME) == "deny"
        assert time.monotonic() - start < 4

    @pytest.mark.parametrize("tail", [
        # ${X%pat} on a long value cost O(len^2) glob matches with no time check (34.8 s);
        # bash never evaluates the skipped branch (round-3 check)
        "X=aaaaaaaaaa; X=$X$X$X$X$X$X$X$X$X$X; X=$X$X$X$X$X$X$X$X$X$X; X=$X$X$X$X$X$X$X$X$X$X; "
        "X=$X$X$X$X$X$X$X$X$X$X; false && echo \"${X%*b*}\"",
        # a brace range was generated in full before it was cut (13.9 s)
        "false && echo " + " ".join(["{1..30000000}"] * 5),
    ])
    def test_slow_expansions_answer_in_time(self, tail):
        start = time.monotonic()
        assert _pre("Bash", {"command": "rm -rf /cases/C1/evidence; " + tail}, cwd=HOME) == "deny"
        assert time.monotonic() - start < 4

    def test_nested_parentheses_answer_in_time(self):
        # Each '((' at a command start was scanned to its end again: O(n^2) lexing with no
        # time check ran past the hook timeout (15.1 s at 4,000 levels; round-3 check).
        command = "rm -rf /cases/C1/evidence; " + "(" * 4000 + "true" + ") " * 4000
        start = time.monotonic()
        with mock.patch.object(hook, "ANALYSIS_SECONDS", 0.5):
            assert _bash(command, cwd=HOME) in ("deny", "ask")
        assert time.monotonic() - start < 4

    def test_identical_find_exec_commands_are_judged_once(self):
        # Without {} the sub-command is the same for every start: judged once per level.
        for starts in (self.STARTS, " ".join(f"/tmp/d{n}" for n in range(16))):
            command = _nested_find(starts, 5, braces=False) + "; rm -f /cases/C1/evidence/x"
            assert _bash(command, cwd=HOME) == "deny"

    def test_each_path_is_classified_once_per_pass(self, tmp_path):
        for n in range(20):
            (tmp_path / f"f{n}").write_bytes(b"")
        glob = f"{tmp_path}/*{{,,,}}"                       # four copies of each match
        command = "rm -f " + " ".join([glob] * 5)
        real = hook.contains_evidence_abs
        with mock.patch.object(hook, "contains_evidence_abs", side_effect=real) as spy:
            assert _bash(command, cwd="/tmp") == "no-opinion"
        counts = {}
        for call in spy.call_args_list:
            counts[call.args[0]] = counts.get(call.args[0], 0) + 1
        assert f"{tmp_path}/f0" in counts and max(counts.values()) <= 2   # one per pass
