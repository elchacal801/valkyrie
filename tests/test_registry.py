"""
Tests for mcp-server/tools/registry.py (RECmd-backed registry reading).

Fixture provenance
------------------
CAPTURED fixtures come from RECmd 2026.5.0 built from source
(EricZimmerman/RECmd @ bcd0ac3; Program.cs and SimpleKey.cs unchanged, project
retargeted from net9.0 to net8.0 with the Fody packaging removed). It was run on
the public test hives of EricZimmerman/Registry @ 1b0b3c4
(Registry.Test/Hives/SOFTWARE, NTUSER.DAT, NotAHive, SYSTEM). The JSON strings
are the files RECmd wrote, byte for byte. Console text is verbatim except that
absolute paths are replaced by <HIVE>/<JSONDIR>/<JSONF> and, where noted, the
key name by <KN>. Every run exited 0.

SCHEMA fixtures were built by hand from RECmd's source, for cases with no
capture. They follow Program.cs ``BuildJson`` with SimpleKey.cs for the JSON,
and the cited Program.cs log templates for console text.
"""

import base64
import hashlib
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "mcp-server"))

from parsers.common import ToolExecutionError  # noqa: E402
from tools import registry  # noqa: E402


# --- CAPTURED RECmd output -----------------------------------------------------
# SOFTWARE, --kn Microsoft\Windows\CurrentVersion\Run.
RUN_KEY_STDOUT = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: -f <HIVE> --kn Microsoft\\Windows\\CurrentVersion\\Run --json <JSONDIR> --jsonf <JSONF>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
    '\n'
    'Saving key to json file <JSONDIR>/<JSONF>\n'
    '\n'
    '\tKey path: Microsoft\\Windows\\CurrentVersion\\Run\n'
    '\tLast write time: 2013-10-10 01:35:26.6962000\n'
    '\n'
    '\tSubkey count: 0\n'
    '\tValues count: 1\n'
    '\n'
    '\n'
    '\t------------ Value #0 ------------\n'
    '\tName: VMware User Process (RegSz)\n'
    '\tData: "C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe" -n vmusr (Slack: 00-00)\n'
    '\n'
    '\n'
    '\n'
)
RUN_KEY_JSON = (
    '{"KeyPath":"CMI-CreateHive{199DAFC2-6F16-4946-BF90-5A3FC3A60902}\\\\Microsoft\\\\Win'
    'dows\\\\CurrentVersion\\\\Run","KeyName":"Run","LastWriteTimestamp":"2013-10-10 01:3'
    '5:26.6962000","SubKeys":[],"Values":[{"ValueName":"VMware User Process","ValueTy'
    'pe":"RegSz","ValueData":"\\"C:\\\\Program Files\\\\VMware\\\\VMware Tools\\\\vmtoolsd.exe'
    '\\" -n vmusr","DataRaw":"IgBDADoAXABQAHIAbwBnAHIAYQBtACAARgBpAGwAZQBzAFwAVgBNAHcA'
    'YQByAGUAXABWAE0AdwBhAHIAZQAgAFQAbwBvAGwAcwBcAHYAbQB0AG8AbwBsAHMAZAAuAGUAeABlACIA'
    'IAAtAG4AIAB2AG0AdQBzAHIAAAA=","Slack":"AAA="}]}'
)

# CAPTURED: NOT_FOUND_STDOUT is SOFTWARE with --kn Microsoft\NoSuchKey (key name
# replaced by <KN>). DIRTY_HIVE_STDOUT is NTUSER.DAT, which is dirty and has no
# .LOG1/.LOG2. NOT_A_HIVE_STDOUT is NotAHive. BAD_ARGUMENT_* is SOFTWARE with an
# extra "--recursive"; the help text on stdout is trimmed after the -d line.
# SECURITY_PROVIDERS_JSON and SELECT_JSON come from the SYSTEM hive. That hive is
# dirty, so those two runs used --nl (the JSON format does not depend on it).
NOT_FOUND_STDOUT = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: -f <HIVE> --kn <KN> --json <JSONDIR> --jsonf <JSONF>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
    '\n'
    'Key <KN> not found\n'
    '\n'
)
DIRTY_HIVE_STDOUT = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: -f <HIVE> --kn Software\\Microsoft\\Windows\\CurrentVersion\\Run --json <JSONDIR> --jsonf <JSONF>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
    'Registry hive is dirty and no transaction logs were found in the same directory! LOGs should have same base name as the hive. Aborting!!\n'
    '\n'
)
NOT_A_HIVE_STDOUT = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: -f <HIVE> --kn Software\\Microsoft\\Windows\\CurrentVersion\\Run --json <JSONDIR> --jsonf <JSONF>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
    'Data in byte array is not a Registry hive (bad signature)\n'
    '\n'
)
BAD_ARGUMENT_STDOUT = (
    '\n'
    'Description:\n'
    '\n'
    'Usage:\n'
    '  RECmd [options]\n'
    '\n'
    'Options:\n'
    '  -f <f>               Hive to search. -f or -d is required\n'
    '  -d <d>               Directory to look for hives (recursively). -f or -d is required\n'
)
BAD_ARGUMENT_STDERR = "Unrecognized command or argument '--recursive'.\n\n"
# CAPTURED: Registry.Test/Hives/UsrClassDeletedBags.dat (a truncated hive: parsing
# stops at the bad hbin) with --kn "Local Settings\Software\Microsoft\Windows\Shell\NoSuchKey"
# (key name replaced by <KN>).
TRUNCATED_HIVE_NOT_FOUND_STDOUT = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: -f <HIVE> --kn <KN> --json <JSONDIR> --jsonf <JSONF>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
    'hbin header incorrect at absolute offset 0x35000!!! Percent done: 82.81 %\n'
    'Extra, non-zero data found beyond hive length! Check for erroneous data starting at 0x35000!\n'
    '\n'
    'Key <KN> not found\n'
    '\n'
)
SECURITY_PROVIDERS_JSON = (
    '{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}\\\\ControlSe'
    't001\\\\Control\\\\SecurityProviders","KeyName":"SecurityProviders","LastWriteTimest'
    'amp":"2013-08-22 15:37:10.2656908","SubKeys":[{"KeyPath":"CsiTool-CreateHive-{00'
    '000000-0000-0000-0000-000000000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\'
    'SaslProfiles","KeyName":"SaslProfiles","LastWriteTimestamp":"2013-08-22 13:25:43'
    '.5046677","SubKeys":[],"Values":[{"ValueName":"GSSAPI","ValueType":"RegSz","Valu'
    'eData":"Kerberos","DataRaw":"SwBlAHIAYgBlAHIAbwBzAAAA","Slack":"AAA="}]},{"KeyPa'
    'th":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}\\\\ControlSet001\\\\C'
    'ontrol\\\\SecurityProviders\\\\SCHANNEL","KeyName":"SCHANNEL","LastWriteTimestamp":"'
    '2013-08-22 14:47:16.3216086","SubKeys":[{"KeyPath":"CsiTool-CreateHive-{00000000'
    '-0000-0000-0000-000000000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANN'
    'EL\\\\Ciphers","KeyName":"Ciphers","LastWriteTimestamp":"2013-08-22 15:37:09.84381'
    '70","SubKeys":[],"Values":[]},{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000'
    '-0000-000000000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\Cipher'
    'Suites","KeyName":"CipherSuites","LastWriteTimestamp":"2013-08-22 15:37:09.84381'
    '70","SubKeys":[],"Values":[]},{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000'
    '-0000-000000000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\Hashes'
    '","KeyName":"Hashes","LastWriteTimestamp":"2013-08-22 15:37:09.8438170","SubKeys'
    '":[],"Values":[]},{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000'
    '000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\KeyExchangeAlgorit'
    'hms","KeyName":"KeyExchangeAlgorithms","LastWriteTimestamp":"2013-08-22 15:37:09'
    '.8438170","SubKeys":[],"Values":[]},{"KeyPath":"CsiTool-CreateHive-{00000000-000'
    '0-0000-0000-000000000000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\'
    'Protocols","KeyName":"Protocols","LastWriteTimestamp":"2013-08-22 15:37:09.84381'
    '70","SubKeys":[{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000'
    '000}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\Protocols\\\\SSL 2.0","'
    'KeyName":"SSL 2.0","LastWriteTimestamp":"2013-08-22 15:37:09.8438170","SubKeys":'
    '[{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}\\\\ControlS'
    'et001\\\\Control\\\\SecurityProviders\\\\SCHANNEL\\\\Protocols\\\\SSL 2.0\\\\Client","KeyNam'
    'e":"Client","LastWriteTimestamp":"2013-08-22 15:37:09.8438170","SubKeys":[],"Val'
    'ues":[{"ValueName":"DisabledByDefault","ValueType":"RegDword","ValueData":"1","D'
    'ataRaw":"AQAAAA==","Slack":""}]}],"Values":[]}],"Values":[]}],"Values":[{"ValueN'
    'ame":"EventLogging","ValueType":"RegDword","ValueData":"1","DataRaw":"AQAAAA==",'
    '"Slack":""}]},{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-0000000000'
    '00}\\\\ControlSet001\\\\Control\\\\SecurityProviders\\\\WDigest","KeyName":"WDigest","La'
    'stWriteTimestamp":"2013-08-22 14:45:10.2621632","SubKeys":[],"Values":[{"ValueNa'
    'me":"UTF8SASL","ValueType":"RegDword","ValueData":"1","DataRaw":"AQAAAA==","Slac'
    'k":""},{"ValueName":"Debuglevel","ValueType":"RegDword","ValueData":"0","DataRaw'
    '":"AAAAAA==","Slack":""},{"ValueName":"UTF8HTTP","ValueType":"RegDword","ValueDa'
    'ta":"1","DataRaw":"AQAAAA==","Slack":""},{"ValueName":"Negotiate","ValueType":"R'
    'egDword","ValueData":"0","DataRaw":"AAAAAA==","Slack":""},{"ValueName":"DigestEn'
    'cryptionAlgorithms","ValueType":"RegSz","ValueData":"3des,rc4","DataRaw":"MwBkAG'
    'UAcwAsAHIAYwA0AAAA","Slack":"AAA="}]}],"Values":[{"ValueName":"SecurityProviders'
    '","ValueType":"RegSz","ValueData":"credssp.dll","DataRaw":"YwByAGUAZABzAHMAcAAuA'
    'GQAbABsAAAA","Slack":"AAAAAA=="}]}'
)
SELECT_JSON = (
    '{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}\\\\Select","'
    'KeyName":"Select","LastWriteTimestamp":"2013-08-22 13:25:43.5202917","SubKeys":['
    '],"Values":[{"ValueName":"Current","ValueType":"RegDword","ValueData":"1","DataR'
    'aw":"AQAAAA==","Slack":""},{"ValueName":"Default","ValueType":"RegDword","ValueD'
    'ata":"1","DataRaw":"AQAAAA==","Slack":""},{"ValueName":"Failed","ValueType":"Reg'
    'Dword","ValueData":"0","DataRaw":"AAAAAA==","Slack":""},{"ValueName":"LastKnownG'
    'ood","ValueType":"RegDword","ValueData":"1","DataRaw":"AQAAAA==","Slack":""}]}'
)

# CAPTURED: two values copied verbatim from the JSON RECmd wrote for SYSTEM with
# --kn "ControlSet001\Control\Session Manager" --nl. The node's own fields are
# from the same file, but its other 17 values and 14 subkeys are left out.
_BOOT_EXECUTE = {"ValueName": "BootExecute", "ValueType": "RegMultiSz",
                 "ValueData": "autocheck autochk *",
                 "DataRaw": "YQB1AHQAbwBjAGgAZQBjAGsAIABhAHUAdABvAGMAaABrACAAKgAAAAAA",
                 "Slack": "AAA="}
_OBJECT_DIRECTORIES = {"ValueName": "ObjectDirectories", "ValueType": "RegMultiSz",
                       "ValueData": "\\Windows \\RPC Control",
                       "DataRaw": "XABXAGkAbgBkAG8AdwBzAAAAXABSAFAAQwAgAEMAbwBuAHQAcgBvAGwAAAAAAA==",
                       "Slack": "AAAAAAAA"}
SESSION_MANAGER_JSON = json.dumps({
    "KeyPath": "CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}"
               "\\ControlSet001\\Control\\Session Manager",
    "KeyName": "Session Manager",
    "LastWriteTimestamp": "2015-02-24 04:02:52.5966919",
    "SubKeys": [],
    "Values": [_OBJECT_DIRECTORIES, _BOOT_EXECUTE],
})

# SCHEMA: Program.cs prints "\tKey path: {Path} (Deleted: {Del})" (line 1456)
# for a key recovered from unallocated hive space. A probe that used RECmd's
# Serilog.Sinks.Console with the same "{Message:lj}" template rendered the bool
# as "True".
DELETED_RUN_KEY_STDOUT = (
    "Saving key to json file <JSONDIR>/<JSONF>\n"
    "\n"
    "\tKey path: Microsoft\\Windows\\CurrentVersion\\Run (Deleted: True)\n"
    "\tLast write time: 2013-10-10 01:35:26.6962000\n"
)

# SCHEMA: the console output of a run that loaded the hive and then stopped
# without a message or any JSON. It is the header of RUN_KEY_STDOUT, cut after
# "Processing hive". RECmd's catch block (Program.cs ~1680) swallows e.g.
# "No logs were supplied" this way. The same output was seen from the real build
# for a dirty SYSTEM hive whose SYSTEM.LOG1/.LOG2 were empty.
SILENT_STOP_STDOUT = RUN_KEY_STDOUT[:RUN_KEY_STDOUT.index("Processing hive <HIVE>\n")
                                    + len("Processing hive <HIVE>\n")]

GENERIC_SUCCESS_STDOUT = "Saving key to json file <JSONDIR>/<JSONF>\n"


def _schema_key(path, values=(), subkeys=(), ts="2024-01-15 10:30:00.1234567"):
    """SCHEMA: a SimpleKey node shaped like Program.cs BuildJson output."""
    return {"KeyPath": "ROOT\\" + path, "KeyName": path.rsplit("\\", 1)[-1],
            "LastWriteTimestamp": ts, "SubKeys": list(subkeys), "Values": list(values)}


def _with_current_control_set(n):
    """SELECT_JSON (CAPTURED) with Select\\Current changed from 1 to n (data and DataRaw)."""
    doc = json.loads(SELECT_JSON)
    for v in doc["Values"]:
        if v["ValueName"] == "Current":
            v["ValueData"] = str(n)
            v["DataRaw"] = base64.b64encode(n.to_bytes(4, "little")).decode()
    return json.dumps(doc)


# --- Test doubles ----------------------------------------------------------------

def _found(json_text, stdout=GENERIC_SUCCESS_STDOUT):
    return {"json": json_text, "stdout": stdout, "stderr": ""}


def _console(stdout, stderr=""):
    return {"json": None, "stdout": stdout, "stderr": stderr}


NOT_FOUND = _console(NOT_FOUND_STDOUT)


class FakeRECmd:
    """Stands in for safe_subprocess and emulates RECmd: it writes the --json file
    (if the scenario has one), prints the scenario's console text and always
    exits 0, as RECmd does. Keys missing from ``responses`` get RECmd's
    "Key <kn> not found" output."""

    def __init__(self, responses=None, default=NOT_FOUND):
        self.responses = responses or {}
        self.default = default
        self.calls = []

    def __call__(self, binary, args, **kwargs):
        self.calls.append({"binary": binary, "args": list(args), **kwargs})
        kn = args[args.index("--kn") + 1]
        scenario = self.responses.get(kn, self.default)
        out_dir = json_name = ""
        if "--json" in args:  # without --json, RECmd only prints to the console
            out_dir = args[args.index("--json") + 1]
            json_name = args[args.index("--jsonf") + 1] if "--jsonf" in args else "key.json"
            if scenario["json"] is not None:
                Path(out_dir, json_name).write_text(scenario["json"], encoding="utf-8")

        def fill(text):
            return (text.replace("<HIVE>", args[args.index("-f") + 1])
                        .replace("<JSONDIR>", out_dir).replace("<JSONF>", json_name)
                        .replace("<KN>", kn))

        return {
            "execution_id": f"EXEC-{len(self.calls)}",
            "stdout": fill(scenario["stdout"]),
            "stderr": fill(scenario["stderr"]),
            "exit_code": 0,
            "sha256": "0" * 64,
            "duration_seconds": 0.1,
            "truncated": False,
        }

    def keys_requested(self):
        return [c["args"][c["args"].index("--kn") + 1] for c in self.calls]


@pytest.fixture(autouse=True)
def _no_real_recmd(monkeypatch, tmp_path):
    """Never pick up a RECmd installed on the test machine."""
    monkeypatch.delenv("VALKYRIE_RECMD", raising=False)
    monkeypatch.setattr(registry, "SIFT_RECMD_DLL", str(tmp_path / "no-sift" / "RECmd.dll"))


@pytest.fixture
def hive(tmp_path):
    path = tmp_path / "SOFTWARE"
    path.write_bytes(b"regf" + b"\0" * 508)
    return str(path)


def _install(monkeypatch, fake):
    monkeypatch.setattr(registry, "safe_subprocess", fake)
    return fake


# --- get_registry_key --------------------------------------------------------------

class TestGetRegistryKey:

    def test_run_key_value_is_parsed_from_recmd_json(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        fake = _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON, RUN_KEY_STDOUT)}))

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["key_present"] is True
        assert data["key_deleted"] is False
        assert data["resolved_key_path"] == key
        assert data["last_write_utc"] == "2013-10-10T01:35:26.6962000Z"
        assert data["value_count"] == 1 and data["subkey_count"] == 0
        assert data["values"] == [{
            "name": "VMware User Process",
            "type": "RegSz",
            "data": '"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe" -n vmusr',
        }]
        assert data["recmd_json_sha256"] == hashlib.sha256(RUN_KEY_JSON.encode()).hexdigest()
        args = fake.calls[0]["args"]
        assert fake.calls[0]["binary"] == "RECmd"
        assert args[:4] == ["-f", hive, "--kn", key]
        assert args[4] == "--json" and args[6] == "--jsonf"

    def test_json_dir_is_a_fresh_temp_dir_outside_the_hive_dir_and_removed(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        fake = _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))

        registry.get_registry_key(hive, key)

        out_dir = fake.calls[0]["args"][fake.calls[0]["args"].index("--json") + 1]
        assert os.path.dirname(hive) not in out_dir
        assert not os.path.exists(out_dir)

    def test_key_not_found_is_an_explicit_absence(self, monkeypatch, hive):
        _install(monkeypatch, FakeRECmd())

        result = registry.get_registry_key(hive, "Microsoft\\NoSuchKey")

        assert result["status"] == "success", result.get("error")
        assert result["data"]["key_present"] is False
        assert result["data"]["absence_reliable"] is True
        assert "values" not in result["data"]

    def test_not_found_in_a_partly_parsed_hive_is_not_a_reliable_absence(self, monkeypatch, hive):
        _install(monkeypatch, FakeRECmd(default=_console(TRUNCATED_HIVE_NOT_FOUND_STDOUT)))

        result = registry.get_registry_key(hive, "Local Settings\\Software\\Microsoft\\Windows\\Shell\\NoSuchKey")

        data = result["data"]
        assert data["key_present"] is False
        assert data["absence_reliable"] is False
        assert data["hive_integrity_warnings"][0].startswith("hbin header incorrect at absolute offset 0x35000")

    def test_dirty_hive_abort_with_exit_code_0_is_an_error(self, monkeypatch, tmp_path):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(default=_console(DIRTY_HIVE_STDOUT)))

        result = registry.get_registry_key(str(ntuser), "Software\\Microsoft\\Windows\\CurrentVersion\\Run")

        assert result["status"] == "error"
        assert "dirty" in result["error"]
        assert "NTUSER.DAT.LOG1" in result["error"]
        assert result["data"] is None

    def test_not_a_hive_is_an_error(self, monkeypatch, hive):
        _install(monkeypatch, FakeRECmd(default=_console(NOT_A_HIVE_STDOUT)))

        result = registry.get_registry_key(hive, "Software")

        assert result["status"] == "error"
        assert "not a registry hive" in result["error"]

    def test_missing_json_with_exit_code_0_is_an_error(self, monkeypatch, hive):
        _install(monkeypatch, FakeRECmd(default=_console(SILENT_STOP_STDOUT)))

        result = registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")

        assert result["status"] == "error"
        assert "no JSON output" in result["error"]

    def test_rejected_command_line_is_an_error_with_wrapper_hint(self, monkeypatch, hive):
        key = "Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
        _install(monkeypatch, FakeRECmd(default=_console(BAD_ARGUMENT_STDOUT, BAD_ARGUMENT_STDERR)))

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "error"
        assert "Unrecognized command or argument" in result["error"]
        assert "VALKYRIE_RECMD" in result["error"]

    @pytest.mark.parametrize("bad_json", [
        RUN_KEY_JSON[:200],                    # truncated file
        '{"KeyName": "Run"}',                  # not a SimpleKey
        RUN_KEY_JSON.replace('"Values":[', '"Values":[1,'),
    ])
    def test_invalid_json_output_is_an_error(self, monkeypatch, hive, bad_json):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({key: _found(bad_json)}))

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "error"
        assert "not valid" in result["error"]

    def test_recursive_walks_json_subkeys_and_passes_no_recursive_flag(self, monkeypatch, hive):
        key = "ControlSet001\\Control\\SecurityProviders"
        fake = _install(monkeypatch, FakeRECmd({key: _found(SECURITY_PROVIDERS_JSON)}))

        flat = registry.get_registry_key(hive, key)
        deep = registry.get_registry_key(hive, key, recursive=True)

        assert all("--recursive" not in c["args"] for c in fake.calls)
        assert [k["name"] for k in flat["data"]["subkeys"]] == ["SaslProfiles", "SCHANNEL", "WDigest"]
        assert "descendant_keys" not in flat["data"]
        data = deep["data"]
        assert data["descendant_key_count"] == 10
        paths = [k["path"] for k in data["descendant_keys"]]
        assert paths[:3] == [key + "\\SaslProfiles", key + "\\SCHANNEL", key + "\\SCHANNEL\\Ciphers"]
        client = next(k for k in data["descendant_keys"] if k["path"].endswith("SSL 2.0\\Client"))
        assert client["values"] == [{"name": "DisabledByDefault", "type": "RegDword", "data": "1"}]
        assert data["descendant_keys_truncated"] is False

    def test_value_name_filter_and_multi_sz_strings(self, monkeypatch, hive):
        key = "ControlSet001\\Control\\Session Manager"
        _install(monkeypatch, FakeRECmd({key: _found(SESSION_MANAGER_JSON)}))

        everything = registry.get_registry_key(hive, key)["data"]
        boot = registry.get_registry_key(hive, key, value_name="bootexecute")["data"]

        objdirs = everything["values"][0]
        assert objdirs["data"] == "\\Windows \\RPC Control"     # RECmd joins with spaces
        assert objdirs["data_list"] == ["\\Windows", "\\RPC Control"]
        assert boot["value_present"] is True
        assert [v["name"] for v in boot["values"]] == ["BootExecute"]
        assert boot["values"][0]["data_list"] == ["autocheck autochk *"]

    def test_deleted_key_marker_is_reported(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON, DELETED_RUN_KEY_STDOUT)}))

        result = registry.get_registry_key(hive, key)

        assert result["data"]["key_deleted"] is True

    def test_long_value_data_is_cut_and_flagged(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        big = "A" * (registry.MAX_VALUE_DATA_CHARS + 10)
        doc = _schema_key(key, values=[{"ValueName": "x", "ValueType": "RegSz", "ValueData": big,
                                        "DataRaw": "", "Slack": ""}])
        _install(monkeypatch, FakeRECmd({key: _found(json.dumps(doc))}))

        value = registry.get_registry_key(hive, key)["data"]["values"][0]

        assert len(value["data"]) == registry.MAX_VALUE_DATA_CHARS
        assert value["data_truncated"] is True
        assert value["data_length"] == len(big)

    def test_json_is_kept_in_the_case_log_dir(self, monkeypatch, hive, tmp_path):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))
        case_dir = tmp_path / "case"

        data = registry.get_registry_key(hive, key, case_dir=str(case_dir))["data"]

        kept = Path(data["recmd_json_file"])
        assert kept.parent == case_dir / "logs" / "raw"
        assert kept.read_bytes() == RUN_KEY_JSON.encode()

    @pytest.mark.parametrize("key", [
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft",
        "CurrentControlSet\\Services",
        "",
    ])
    def test_paths_that_cannot_exist_offline_are_rejected(self, monkeypatch, hive, key):
        fake = _install(monkeypatch, FakeRECmd())

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "error"
        assert fake.calls == []

    def test_timestamps(self):
        assert registry._utc_timestamp("2013-10-10 01:35:26.6962000") == "2013-10-10T01:35:26.6962000Z"
        # RECmd before 2025 (no DateTimeOffset SerializeFn): ServiceStack's WCF form.
        assert registry._utc_timestamp("/Date(1381368926696)/") == "2013-10-10T01:35:26.696Z"
        assert registry._utc_timestamp("garbage") is None


# --- RECmd invocation ----------------------------------------------------------------

def _fake_executable(path, body):
    path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    path.chmod(0o755)


# A stand-in for RECmd run as a real process. It logs its argv, writes the JSON file
# named by FAKE_RECMD_JSON into --json/--jsonf, prints a line and exits 0.
_EMULATOR = """
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["FAKE_RECMD_LOG"], "w") as f:
        json.dump(argv, f)
    out = os.path.join(argv[argv.index("--json") + 1], argv[argv.index("--jsonf") + 1])
    with open(os.environ["FAKE_RECMD_JSON"]) as src, open(out, "w") as dst:
        dst.write(src.read())
    print("Saving key to json file " + out)
"""


class TestRecmdInvocation:

    def _setup(self, monkeypatch, tmp_path):
        log = tmp_path / "argv.json"
        fixture = tmp_path / "fixture.json"
        fixture.write_text(RUN_KEY_JSON)
        monkeypatch.setenv("FAKE_RECMD_LOG", str(log))
        monkeypatch.setenv("FAKE_RECMD_JSON", str(fixture))
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        return log, bin_dir

    def test_valkyrie_recmd_dll_is_run_with_dotnet(self, monkeypatch, tmp_path):
        log, bin_dir = self._setup(monkeypatch, tmp_path)
        _fake_executable(bin_dir / "dotnet", _EMULATOR)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        dll = tmp_path / "zimmerman tools" / "RECmd.dll"
        dll.parent.mkdir()
        dll.write_bytes(b"MZ")
        monkeypatch.setenv("VALKYRIE_RECMD", str(dll))
        case_dir = tmp_path / "My Case"
        hive = case_dir / "SOFTWARE"
        case_dir.mkdir()
        hive.write_bytes(b"regf")
        key = "Microsoft\\Windows NT\\CurrentVersion\\Winlogon"

        result = registry.get_registry_key(str(hive), key)

        argv = json.loads(log.read_text())
        assert argv[0] == str(dll)
        assert argv[1:5] == ["-f", str(hive), "--kn", key]   # spaces intact, one argument each
        assert argv[5] == "--json" and argv[7:] == ["--jsonf", "key.json"]
        assert result["status"] == "success", result.get("error")
        assert result["data"]["values"][0]["name"] == "VMware User Process"

    def test_valkyrie_recmd_executable_override(self, monkeypatch, tmp_path, hive):
        log, bin_dir = self._setup(monkeypatch, tmp_path)
        recmd = bin_dir / "MyRECmd"
        _fake_executable(recmd, _EMULATOR)
        monkeypatch.setenv("VALKYRIE_RECMD", str(recmd))

        result = registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")

        assert result["status"] == "success", result.get("error")
        assert json.loads(log.read_text())[0] == "-f"

    def test_missing_valkyrie_recmd_dll_is_an_error(self, monkeypatch, tmp_path, hive):
        monkeypatch.setenv("VALKYRIE_RECMD", str(tmp_path / "nope" / "RECmd.dll"))

        with pytest.raises(ToolExecutionError, match="does not exist"):
            registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")

    def test_sift_dll_is_preferred_over_the_path_wrapper(self, monkeypatch, tmp_path, hive):
        dll = tmp_path / "RECmd.dll"
        dll.write_bytes(b"MZ")
        monkeypatch.setattr(registry, "SIFT_RECMD_DLL", str(dll))
        fake = _install(monkeypatch, FakeRECmd())

        registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")

        assert fake.calls[0]["binary"] == "dotnet"
        assert fake.calls[0]["args"][0] == str(dll)

    def test_recmd_not_installed_is_an_error(self, monkeypatch, tmp_path, hive):
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))

        with pytest.raises(ToolExecutionError, match="Binary not found"):
            registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")


# --- check_persistence ---------------------------------------------------------------

class TestCheckPersistence:

    def test_run_value_is_found_and_missing_keys_are_known_absent(self, monkeypatch, hive):
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({run: _found(RUN_KEY_JSON, RUN_KEY_STDOUT)}))

        result = registry.check_persistence(hive, "software")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        locations = {loc["key_path"]: loc for loc in data["persistence_locations"]}
        assert locations[run]["found"] is True
        assert locations[run]["values"][0]["data"] == \
            '"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe" -n vmusr'
        others = [loc for path, loc in locations.items() if path != run]
        assert all(loc["found"] is False and loc["key_present"] is False for loc in others)
        assert data["keys_failed"] == 0
        assert data["keys_absent"] == 6
        assert data["keys_with_entries"] == 1
        assert data["total_entries_found"] == 1

    def test_empty_key_is_present_but_has_no_entries(self, monkeypatch, hive):
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        empty = json.loads(RUN_KEY_JSON)
        empty["Values"] = []
        _install(monkeypatch, FakeRECmd({run: _found(json.dumps(empty))}))

        result = registry.check_persistence(hive, "software")

        loc = result["data"]["persistence_locations"][0]
        assert loc["found"] is False and loc["key_present"] is True

    def test_dirty_hive_fails_instead_of_reporting_no_persistence(self, monkeypatch, tmp_path):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(default=_console(DIRTY_HIVE_STDOUT)))

        result = registry.check_persistence(str(ntuser), "ntuser")

        assert result["status"] == "error"
        assert "cannot be concluded" in result["error"]
        assert "dirty" in result["error"]

    def test_missing_keys_in_a_partly_parsed_hive_are_unknown(self, monkeypatch, hive):
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({run: _found(RUN_KEY_JSON)},
                                        default=_console(TRUNCATED_HIVE_NOT_FOUND_STDOUT)))

        mixed = registry.check_persistence(hive, "software")
        _install(monkeypatch, FakeRECmd(default=_console(TRUNCATED_HIVE_NOT_FOUND_STDOUT)))
        nothing = registry.check_persistence(hive, "software")

        others = [loc for loc in mixed["data"]["persistence_locations"] if loc["key_path"] != run]
        assert all(loc["found"] is None for loc in others)
        assert mixed["data"]["keys_failed"] == 6 and mixed["data"]["keys_absent"] == 0
        assert nothing["status"] == "error"
        assert "cannot be concluded" in nothing["error"]

    def test_without_parser_fails_loudly(self, monkeypatch, tmp_path, hive):
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))

        result = registry.check_persistence(hive, "software")

        assert result["status"] == "error"
        assert "cannot be concluded" in result["error"]

    def test_partial_failure_marks_unknown(self, monkeypatch, tmp_path):
        hive = tmp_path / "NTUSER.DAT"
        hive.write_bytes(b"regf")
        calls = {"n": 0}

        def fake_get(hive_path, key_path, value_name=None, case_dir=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "error", "error": "boom", "data": None, "execution_id": "EXEC-1"}
            return {"status": "success", "data": {"key_present": False},
                    "execution_id": f"EXEC-{calls['n']}"}

        monkeypatch.setattr(registry, "get_registry_key", fake_get)
        result = registry.check_persistence(str(hive), "ntuser")
        assert result["status"] == "success"
        assert result["data"]["keys_failed"] == 1
        assert result["data"]["persistence_locations"][0]["found"] is None
        assert result["data"]["persistence_locations"][1]["found"] is False
        assert result["execution_id"] == "EXEC-1"

    def test_system_hive_uses_select_current_and_value_locations(self, monkeypatch, tmp_path):
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        fake = _install(monkeypatch, FakeRECmd({
            "Select": _found(_with_current_control_set(2)),
            "ControlSet002\\Control\\Session Manager": _found(SESSION_MANAGER_JSON),
            "ControlSet002\\Control\\SecurityProviders": _found(SECURITY_PROVIDERS_JSON),
        }))

        result = registry.check_persistence(str(system), "system")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["control_set"] == "ControlSet002"
        assert data["control_set_source"] == "Select\\Current"
        requested = fake.keys_requested()
        assert not any(k.startswith("ControlSet001") for k in requested)
        assert "ControlSet002\\Control\\Session Manager\\BootExecute" not in requested
        locations = {(loc["key_path"], loc.get("value_name")): loc for loc in data["persistence_locations"]}
        boot = locations[("ControlSet002\\Control\\Session Manager", "BootExecute")]
        assert boot["found"] is True
        assert boot["values"][0]["data_list"] == ["autocheck autochk *"]
        ssp = locations[("ControlSet002\\Control\\SecurityProviders", "SecurityProviders")]
        assert ssp["found"] is True
        assert [v["data"] for v in ssp["values"]] == ["credssp.dll"]
        assert locations[("ControlSet002\\Services", None)]["found"] is False

    def test_value_missing_from_present_key_is_known_absent(self, monkeypatch, tmp_path):
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        no_boot = json.loads(SESSION_MANAGER_JSON)
        no_boot["Values"] = [_OBJECT_DIRECTORIES]
        _install(monkeypatch, FakeRECmd({
            "Select": _found(SELECT_JSON),
            "ControlSet001\\Control\\Session Manager": _found(json.dumps(no_boot)),
        }))

        result = registry.check_persistence(str(system), "system")

        boot = next(loc for loc in result["data"]["persistence_locations"]
                    if loc.get("value_name") == "BootExecute")
        assert boot["found"] is False
        assert boot["key_present"] is True and boot["value_present"] is False

    def test_control_set_falls_back_when_select_is_missing(self, monkeypatch, tmp_path):
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        fake = _install(monkeypatch, FakeRECmd())

        result = registry.check_persistence(str(system), "system")

        assert result["data"]["control_set"] == "ControlSet001"
        assert result["data"]["control_set_source"].startswith("assumed")
        assert "ControlSet001\\Services" in fake.keys_requested()
