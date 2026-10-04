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

CAPTURED (round 2) fixtures come from the same build. The dirty-hive runs used a
copy of NTUSER.DAT (primary/secondary sequence numbers 128028/128027) with
transaction logs crafted for the test, because the test hives ship without
logs. Each crafted log is the hive's own base block with new sequence numbers
and a recomputed checksum, and has no log entries:
* "stale" log: sequence numbers 128000, below the hive's secondary one;
* "current" log: sequence numbers 128028.
The console text is RECmd's own. Besides the replacements above, the
"Command line:" arguments are replaced by <ARGS> (Program.cs prints its
arguments there; the test double fills in the real ones).

CAPTURED (round 3) fixtures come from the same build, run with each option's
value attached ("-f=<hive>", "--kn=<key>"), as registry.py runs it. The
replacements are the same as for round 2.

SCHEMA fixtures were built by hand from RECmd's source, for cases with no
capture. They follow Program.cs ``BuildJson`` with SimpleKey.cs for the JSON,
and the cited Program.cs log templates for console text.
"""

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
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

# CAPTURED (round 2): RECmd's banner, identical in every run.
_BANNER = (
    'RECmd version 2026.5.0\r\n'
    '\r\n'
    'Author: Eric Zimmerman (saericzimmerman@gmail.com)\r\n'
    'https://github.com/EricZimmerman/RECmd\r\n'
    '\r\n'
    'Note: Enclose all strings containing spaces (and all RegEx) with double quotes\n'
    '\n'
    'Command line: <ARGS>\n'
    '\n'
    '\n'
    'Processing hive <HIVE>\n'
)
_DROPPED_LOG = ("Dropping <HIVE>.LOG1 because the log's header.PrimarySequenceNumber is less than "
                "the hive's header.SecondarySequenceNumber\n")
_UNREPLAYED = ("Sequence numbers do not match! Hive is dirty and the transaction logs should be "
               "reviewed for relevant data!\n")
# CAPTURED (round 2): NTUSER.DAT copy, --kn Software\NoSuchKey (key name replaced by <KN>).
# STALE_LOG_*: only a stale .LOG1, which RECmd drops, so the hive is parsed dirty.
STALE_LOG_NOT_FOUND_STDOUT = _BANNER + _DROPPED_LOG + _UNREPLAYED + "\nKey <KN> not found\n\n"
# A stale .LOG1 (dropped) and a current .LOG2 (replayed).
DROPPED_LOG_NOT_FOUND_STDOUT = (
    _BANNER + _DROPPED_LOG
    + "Single log file available: <HIVE>.LOG2\n"
    + "Replaying log file: <HIVE>.LOG2\n"
    + "At least one transaction log was applied. Sequence numbers have been updated to 0x0000. "
      "New Checksum: 0xE94FB357\n"
    + "\nKey <KN> not found\n\n")
# A current .LOG1 that is not replayed because the hive copy's header checksum
# was altered (RegistryHive.ProcessTransactionLogs replays only with a valid one).
UNREPLAYED_LOG_NOT_FOUND_STDOUT = (
    _BANNER + "Single log file available: <HIVE>.LOG1\n" + _UNREPLAYED + "\nKey <KN> not found\n\n")
# CAPTURED (round 2): the stale-log NTUSER.DAT copy with --kn Environment --json.
STALE_LOG_ENVIRONMENT_STDOUT = (
    _BANNER + _DROPPED_LOG + _UNREPLAYED
    + '\n'
    'Saving key to json file <JSONDIR>/<JSONF>\n'
    '\n'
    '\tKey path: Environment\n'
    '\tLast write time: 2014-06-27 19:12:14.6102277\n'
    '\n'
    '\tSubkey count: 0\n'
    '\tValues count: 3\n'
    '\n'
    '\n'
    '\t------------ Value #0 ------------\n'
    '\tName: TMP (RegExpandSz)\n'
    '\tData: %USERPROFILE%\\AppData\\Local\\Temp (Slack: 00-00)\n'
    '\n'
    '\t------------ Value #1 ------------\n'
    '\tName: TEMP (RegExpandSz)\n'
    '\tData: %USERPROFILE%\\AppData\\Local\\Temp (Slack: 00-00)\n'
    '\n'
    '\t------------ Value #2 ------------\n'
    '\tName: Path (RegSz)\n'
    '\tData: C:\\Program Files (x86)\\IDM Computer Solutions\\UltraEdit\\ (Slack: 00-00)\n'
    '\n'
    '\n'
    '\n'
)
ENVIRONMENT_JSON = (
    '{"KeyPath":"CsiTool-CreateHive-{00000000-0000-0000-0000-000000000000}\\\\Environment",'
    '"KeyName":"Environment","LastWriteTimestamp":"2014-06-27 19:12:14.6102277","SubKeys":[],'
    '"Values":[{"ValueName":"TMP","ValueType":"RegExpandSz","ValueData":"%USERPROFILE%\\\\AppData'
    '\\\\Local\\\\Temp","DataRaw":"JQBVAFMARQBSAFAAUgBPAEYASQBMAEUAJQBcAEEAcABwAEQAYQB0AGEAXABMAG8A'
    'YwBhAGwAXABUAGUAbQBwAAAA","Slack":"AAA="},{"ValueName":"TEMP","ValueType":"RegExpandSz",'
    '"ValueData":"%USERPROFILE%\\\\AppData\\\\Local\\\\Temp","DataRaw":"JQBVAFMARQBSAFAAUgBPAEYA'
    'SQBMAEUAJQBcAEEAcABwAEQAYQB0AGEAXABMAG8AYwBhAGwAXABUAGUAbQBwAAAA","Slack":"AAA="},'
    '{"ValueName":"Path","ValueType":"RegSz","ValueData":"C:\\\\Program Files (x86)\\\\IDM Computer '
    'Solutions\\\\UltraEdit\\\\","DataRaw":"QwA6AFwAUAByAG8AZwByAGEAbQAgAEYAaQBsAGUAcwAgACgAeAA4'
    'ADYAKQBcAEkARABNACAAQwBvAG0AcAB1AHQAZQByACAAUwBvAGwAdQB0AGkAbwBuAHMAXABVAGwAdAByAGEARQBkAGkA'
    'dABcAAAA","Slack":"AAA="}]}'
)

# CAPTURED (round 2): probes of the SOFTWARE hive without --json (names replaced
# by <KN>/<VN>). KEY_PROBE_STDOUT is --kn Microsoft, cut after the first of its
# 133 subkeys. VALUE_PROBE_STDOUT is --kn Microsoft\Windows\CurrentVersion\Run
# --vn "VMware User Process". VALUE_NOT_FOUND_PROBE_STDOUT is --kn Microsoft
# --vn NoSuchKey. A missing key prints NOT_FOUND_STDOUT's "Key <KN> not found"
# with or without --vn (seen for --kn Software and for --kn
# SOFTWARE\Microsoft\Windows\CurrentVersion --vn Run).
KEY_PROBE_STDOUT = _BANNER + (
    '\n'
    '\tKey path: <KN>\n'
    '\tLast write time: 2013-10-24 01:54:05.5807756\n'
    '\n'
    '\tSubkey count: 133\n'
    '\tValues count: 0\n'
    '\n'
    '\t------------ Subkey #0 ------------\n'
    '\tName: .NETFramework (Last write: 2013-10-10 04:29:52.9392609) Value count: 2\n'
    '\n'
)
VALUE_PROBE_STDOUT = _BANNER + (
    '\n'
    '\tKey path: <KN>\n'
    '\tLast write time: 2013-10-10 01:35:26.6962000\n'
    '\n'
    '\tValue name: <VN> (RegSz)\n'
    '\tValue data: "C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe" -n vmusr (Slack: 00-00)\n'
    '\n'
    '\n'
)
VALUE_NOT_FOUND_PROBE_STDOUT = _BANNER + "\nValue <VN> not found for key <KN>\n\n"
# CAPTURED (round 3): key listings without --json or --vn. RUN_LISTING_STDOUT is
# the SOFTWARE hive with --kn=Microsoft\Windows\CurrentVersion\Run.
# STALE_LOG_LISTING_STDOUT is the stale-log NTUSER.DAT copy with --kn=Software,
# cut after the first of its 79 subkeys.
RUN_LISTING_STDOUT = _BANNER + (
    '\n'
    '\tKey path: <KN>\n'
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
STALE_LOG_LISTING_STDOUT = _BANNER + _DROPPED_LOG + _UNREPLAYED + (
    '\n'
    '\tKey path: <KN>\n'
    '\tLast write time: 2014-12-08 13:51:22.8896111\n'
    '\n'
    '\tSubkey count: 79\n'
    '\tValues count: 0\n'
    '\n'
    '\t------------ Subkey #0 ------------\n'
    '\tName: 7-Zip (Last write: 2014-05-29 18:26:01.3168221) Value count: 2\n'
    '\n'
)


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


def _opt(args, name):
    """The value of RECmd option ``name``, given as "name=value" or as "name value"
    (System.CommandLine accepts both)."""
    for i, arg in enumerate(args):
        if arg.startswith(name + "="):
            return arg[len(name) + 1:]
        if arg == name:
            return args[i + 1]
    return None


class FakeRECmd:
    """Stands in for safe_subprocess and emulates RECmd, which always exits 0.

    A call with --json is a key read: it writes the scenario's JSON file (if it
    has one) and prints its console text. Keys missing from ``responses`` get
    RECmd's "Key <kn> not found" output. A call without --json is a probe of
    key K: ``probes[K]`` (a key listing) if given; else the scenario's console
    text when K has no JSON (RECmd prints the same messages either way); else
    KEY_PROBE_STDOUT. With --vn V, a key with a listing prints
    VALUE_PROBE_STDOUT or VALUE_NOT_FOUND_PROBE_STDOUT depending on whether V
    is among the JSON's values, matched case-sensitively as RECmd does
    (registry.py does not use --vn; this keeps the tests failing against code
    that would)."""

    def __init__(self, responses=None, default=NOT_FOUND, probes=None, truncated=False):
        self.responses = responses or {}
        self.default = default
        self.probes = probes or {}
        self.truncated = truncated
        self.calls = []

    def _probe(self, scenario, kn, vn):
        if kn not in self.probes and scenario["json"] is None:
            return scenario
        if vn is not None:
            names = [v["ValueName"] for v in json.loads(scenario["json"] or '{"Values": []}')["Values"]]
            return _console(VALUE_PROBE_STDOUT if vn in names else VALUE_NOT_FOUND_PROBE_STDOUT)
        return _console(self.probes.get(kn, KEY_PROBE_STDOUT))

    def __call__(self, binary, args, **kwargs):
        self.calls.append({"binary": binary, "args": list(args), **kwargs})
        kn, vn, out_dir = _opt(args, "--kn"), _opt(args, "--vn"), _opt(args, "--json")
        scenario = self.responses.get(kn, self.default)
        json_name = ""
        if out_dir is not None:  # without --json, RECmd only prints to the console
            json_name = _opt(args, "--jsonf") or "key.json"
            if scenario["json"] is not None:
                Path(out_dir, json_name).write_text(scenario["json"], encoding="utf-8")
        else:
            scenario = self._probe(scenario, kn, vn)
        # Program.cs echoes its arguments.
        recmd_args = " ".join(args[next(i for i, a in enumerate(args) if a.startswith("-")):])

        def fill(text):
            text = re.sub(r"(?m)^Command line: .*$", lambda _: "Command line: " + recmd_args, text)
            return (text.replace("<HIVE>", _opt(args, "-f"))
                        .replace("<JSONDIR>", out_dir or "").replace("<JSONF>", json_name)
                        .replace("<KN>", kn).replace("<VN>", vn or ""))

        return {
            "execution_id": f"EXEC-{len(self.calls)}",
            "stdout": fill(scenario["stdout"]),
            "stderr": fill(scenario["stderr"]),
            "exit_code": 0,
            "sha256": "0" * 64,
            "duration_seconds": 0.1,
            "truncated": self.truncated,
        }

    def keys_requested(self):
        return [_opt(c["args"], "--kn") for c in self.calls]

    def probe_calls(self):
        return [c["args"] for c in self.calls if _opt(c["args"], "--json") is None]


def _anchor_present(hive_type):
    """Probe output saying that hive_type's anchor key exists."""
    return {registry.HIVE_TYPE_ANCHORS[hive_type]: KEY_PROBE_STDOUT}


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
        assert args[:2] == [f"-f={hive}", f"--kn={key}"]
        assert args[2].startswith("--json=") and args[3] == "--jsonf=key.json"

    def test_json_dir_is_a_fresh_temp_dir_outside_the_hive_dir_and_removed(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        fake = _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))

        registry.get_registry_key(hive, key)

        out_dir = _opt(fake.calls[0]["args"], "--json")
        assert os.path.dirname(hive) not in out_dir
        assert not os.path.exists(out_dir)

    def test_key_not_found_is_an_explicit_absence_once_its_parent_is_found(self, monkeypatch, hive):
        fake = _install(monkeypatch, FakeRECmd(probes={"Microsoft": KEY_PROBE_STDOUT}))

        result = registry.get_registry_key(hive, "Microsoft\\NoSuchKey")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["key_present"] is False
        assert data["absence_reliable"] is True
        assert data["parent_present"] is True and data["parent_has_value_named"] is False
        assert data["parent_check_execution_id"] == "EXEC-2"
        assert "values" not in data
        # The parent check is one more RECmd run, without --json (nothing is written).
        assert fake.probe_calls() == [[f"-f={hive}", "--kn=Microsoft"]]

    @pytest.mark.parametrize("key, value", [
        ("@rsp", None),                                      # a response file in the cwd
        ("Microsoft\\Windows\\CurrentVersion\\Run\\@/tmp/rsp.txt", None),   # the parent check's value
        ("--saveTo", None),
        ("Microsoft\\-d", "@rsp"),
    ])
    def test_no_recmd_argument_can_be_read_as_a_response_file_or_an_option(
            self, monkeypatch, tmp_path, key, value):
        # System.CommandLine (RECmd 2026.5.0) expands an argument that starts with
        # '@' into the arguments in that file, e.g. "--saveTo <path>".
        monkeypatch.chdir(tmp_path)
        Path("@SOFTWARE").write_bytes(b"regf")
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        fake = _install(monkeypatch, FakeRECmd(probes={run: RUN_LISTING_STDOUT, "Microsoft": KEY_PROBE_STDOUT}))

        registry.get_registry_key("@SOFTWARE", key, value_name=value)
        registry.check_persistence("@SOFTWARE", "software")

        assert fake.probe_calls()
        for call in fake.calls:  # every value attached to its option, as "--kn=<key>"
            assert all(re.match(r"--?[A-Za-z]+=", arg) for arg in call["args"]), call["args"]
        assert _opt(fake.calls[0]["args"], "-f") == os.path.join(os.getcwd(), "@SOFTWARE")
        assert fake.keys_requested()[0] == key

    @pytest.mark.parametrize("body, refused", [
        ('#!/bin/sh\ndotnet /opt/zimmermantools/RECmd/RECmd.dll ${*}\n', True),  # SIFT's wrapper (zimmerman.sls)
        ('#!/bin/sh\nexec dotnet /opt/RECmd.dll $@\n', True),
        ('#!/bin/sh\nexec dotnet /opt/RECmd.dll "$@"\n', False),                # quoted: arguments kept whole
    ])
    def test_wrapper_that_resplits_arguments_gets_no_whitespace(self, monkeypatch, tmp_path, hive, body, refused):
        # An unquoted ${*} splits "--kn=...\\Run @/path/rsp" into a separate "@/path/rsp",
        # which RECmd reads as a response file (round-3 check, real RECmd behind such a wrapper).
        wrapper = tmp_path / "RECmd"
        wrapper.write_text(body)
        wrapper.chmod(0o755)
        monkeypatch.setenv("VALKYRIE_RECMD", str(wrapper))
        key = "Microsoft\\Windows NT\\CurrentVersion @/tmp/rsp"
        fake = _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))

        if refused:
            with pytest.raises(ToolExecutionError, match="splits its arguments at spaces"):
                registry.get_registry_key(hive, key)
            assert fake.calls == []
            registry.get_registry_key(hive, "Microsoft")  # no whitespace: still run through the wrapper
            assert fake.keys_requested() == ["Microsoft"]
        else:
            assert registry.get_registry_key(hive, key)["status"] == "success"

    def test_hive_path_is_made_absolute_without_normalising_it(self, monkeypatch, tmp_path):
        # os.path.abspath collapses "link/.." lexically, so RECmd read a different file from the
        # one the OS resolves (round-3 check, real RECmd: a SOFTWARE hive read for a SAM path).
        (tmp_path / "real").mkdir()
        (tmp_path / "case").mkdir()
        (tmp_path / "case" / "link").symlink_to(tmp_path / "real")
        (tmp_path / "HIVE").write_bytes(b"regf")
        monkeypatch.chdir(tmp_path / "case")
        fake = _install(monkeypatch, FakeRECmd({"Microsoft": _found(RUN_KEY_JSON)}))

        registry.get_registry_key("link/../HIVE", "Microsoft")  # the kernel resolves it to tmp_path/HIVE

        assert _opt(fake.calls[0]["args"], "-f") == str(tmp_path / "case") + "/link/../HIVE"

    def test_value_name_with_stray_whitespace_is_not_a_reliable_absence(self, monkeypatch, hive):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))

        data = registry.get_registry_key(hive, key, value_name="VMware User Process ")["data"]

        assert data["value_present"] is False
        assert data["value_absence_reliable"] is False
        assert "'VMware User Process'" in data["value_name_warning"]
        exact = registry.get_registry_key(hive, key, value_name="Nonexistent")["data"]
        assert exact["value_present"] is False and "value_absence_reliable" not in exact

    def test_missing_parent_makes_the_absence_unreliable(self, monkeypatch, hive):
        # The SOFTWARE hive has no SOFTWARE key: the live path HKLM\SOFTWARE\... minus HKLM.
        _install(monkeypatch, FakeRECmd())

        result = registry.get_registry_key(hive, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")

        data = result["data"]
        assert data["key_present"] is False
        assert data["parent_key_path"] == "SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
        assert data["parent_present"] is False
        assert data["absence_reliable"] is False
        assert "hive name such as SOFTWARE" in data["note"]

    # Registry value names are case-insensitive; RECmd's --vn match is not.
    @pytest.mark.parametrize("name", ["VMware User Process", "vmware user process"])
    def test_value_named_as_a_key_is_reported(self, monkeypatch, hive, name):
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({run: _found(RUN_KEY_JSON)}, probes={run: RUN_LISTING_STDOUT}))

        result = registry.get_registry_key(hive, f"{run}\\{name}")

        data = result["data"]
        assert data["key_present"] is False
        assert data["parent_present"] is True
        assert data["parent_has_value_named"] is True
        assert f"key_path='{run}' and value_name='{name}'" in data["note"]
        assert registry.get_registry_key(hive, run, value_name=name)["data"]["value_present"] is True

    @pytest.mark.parametrize("key, parent", [
        (" Microsoft\\Windows\\CurrentVersion\\Run", " Microsoft\\Windows\\CurrentVersion"),
        ("Microsoft\\Windows\\CurrentVersion\\Run ", "Microsoft\\Windows\\CurrentVersion"),
        ("Microsoft\\Windows\\CurrentVersion\\ Run", "Microsoft\\Windows\\CurrentVersion"),
        ("Microsoft\\Windows\\CurrentVersion/Run", "Microsoft\\Windows"),   # '/' is part of the name
    ])
    def test_stray_whitespace_or_slash_makes_the_absence_unreliable(self, monkeypatch, hive, key, parent):
        # RECmd looks such paths up literally, so Run is "not found" although it exists.
        fake = _install(monkeypatch, FakeRECmd(probes={"Microsoft\\Windows\\CurrentVersion": KEY_PROBE_STDOUT,
                                                       "Microsoft\\Windows": KEY_PROBE_STDOUT}))

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["key_present"] is False
        assert data["absence_reliable"] is False
        assert "remove stray whitespace" in data["note"]
        # The parent is derived from exactly the path RECmd was given.
        assert fake.keys_requested() == [key, parent]
        assert data["parent_key_path"] == parent

    @pytest.mark.parametrize("listing, truncated", [
        # SCHEMA: RUN_LISTING_STDOUT with value data that spans lines and holds a
        # second value header (RECmd prints data as is).
        (RUN_LISTING_STDOUT.replace(" -n vmusr", " -n vmusr\n\t------------ Value #1 ------------\n"
                                                 "\tName: NoSuchKey (RegSz)"), False),
        (RUN_LISTING_STDOUT[:RUN_LISTING_STDOUT.index("\t------------ Value #0")], False),  # cut short
        (RUN_LISTING_STDOUT, True),   # safe_subprocess capped the output
    ], ids=["forged-header", "cut", "truncated"])
    def test_unreadable_value_listing_makes_the_absence_unreliable(self, monkeypatch, hive, listing, truncated):
        run = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd(probes={run: listing}, truncated=truncated))

        data = registry.get_registry_key(hive, run + "\\NoSuchKey")["data"]

        assert data["key_present"] is False
        assert data["parent_present"] is True
        assert data["parent_has_value_named"] is None
        assert data["absence_reliable"] is False

    @pytest.mark.parametrize("probe_stdout", [
        SILENT_STOP_STDOUT,
        # CAPTURED: the --vn warning, which a probe without --vn never prints.
        VALUE_NOT_FOUND_PROBE_STDOUT,
        None,  # the run itself fails
    ], ids=["silent-stop", "unexpected-output", "run-fails"])
    def test_failed_parent_check_makes_the_absence_unreliable(self, monkeypatch, hive, probe_stdout):
        fake = FakeRECmd(probes={"Microsoft": probe_stdout})

        def run(binary, args, **kwargs):
            if probe_stdout is None and _opt(args, "--json") is None:
                raise ToolExecutionError("RECmd", "timed out")
            return fake(binary, args, **kwargs)

        monkeypatch.setattr(registry, "safe_subprocess", run)

        data = registry.get_registry_key(hive, "Microsoft\\NoSuchKey")["data"]

        assert data["key_present"] is False
        assert data["parent_present"] is None
        assert data["absence_reliable"] is False
        assert data["parent_check_error"]

    def test_top_level_key_and_check_parent_false_need_no_second_run(self, monkeypatch, hive):
        fake = _install(monkeypatch, FakeRECmd())

        top = registry.get_registry_key(hive, "NoSuchTopLevelKey")["data"]
        unchecked = registry.get_registry_key(hive, "Microsoft\\NoSuchKey", check_parent=False)["data"]

        assert top["absence_reliable"] is True and unchecked["absence_reliable"] is True
        assert "parent_present" not in top and "parent_present" not in unchecked
        assert fake.probe_calls() == []

    @pytest.mark.parametrize("stdout, warnings", [
        (STALE_LOG_NOT_FOUND_STDOUT, ["Dropping", "Sequence"]),
        (DROPPED_LOG_NOT_FOUND_STDOUT, ["Dropping"]),
        (UNREPLAYED_LOG_NOT_FOUND_STDOUT, ["Sequence"]),
    ], ids=["stale-log", "dropped-log-other-replayed", "log-not-replayed"])
    def test_dirty_hive_parsed_without_all_its_logs_is_not_a_reliable_absence(
            self, monkeypatch, tmp_path, stdout, warnings):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(default=_console(stdout),
                                        probes={"Software": KEY_PROBE_STDOUT}))

        result = registry.get_registry_key(str(ntuser), "Software\\NoSuchKey")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["key_present"] is False
        assert data["parent_present"] is True
        assert data["absence_reliable"] is False
        assert [w.split()[0] for w in data["hive_integrity_warnings"]] == warnings
        assert "transaction logs" in data["note"]

    def test_parent_check_warnings_are_kept(self, monkeypatch, tmp_path):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(probes={"Software": STALE_LOG_LISTING_STDOUT}))

        data = registry.get_registry_key(str(ntuser), "Software\\NoSuchKey")["data"]

        assert data["parent_present"] is True
        assert data["absence_reliable"] is False
        assert data["hive_integrity_warnings"][0] == (
            f"Dropping {ntuser}.LOG1 because the log's header.PrimarySequenceNumber is less than "
            "the hive's header.SecondarySequenceNumber")

    def test_key_read_from_a_dirty_hive_carries_integrity_warnings(self, monkeypatch, tmp_path):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(
            {"Environment": _found(ENVIRONMENT_JSON, STALE_LOG_ENVIRONMENT_STDOUT)}))

        result = registry.get_registry_key(str(ntuser), "Environment")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["key_present"] is True
        assert [v["name"] for v in data["values"]] == ["TMP", "TEMP", "Path"]
        assert len(data["hive_integrity_warnings"]) == 2
        assert "out of date" in data["note"]

    @pytest.mark.parametrize("stdout", [
        # SCHEMA: NOT_FOUND_STDOUT's warning, but for another key.
        NOT_FOUND_STDOUT.replace("Key <KN> not found", "Key Microsoft\\Other not found"),
        # SCHEMA: Program.cs "Value {Vn} not found for key {Kn}" (only printed with --vn).
        VALUE_NOT_FOUND_PROBE_STDOUT.replace("<VN>", "Run"),
    ])
    def test_other_not_found_messages_are_errors(self, monkeypatch, hive, stdout):
        _install(monkeypatch, FakeRECmd(default=_console(stdout)))

        result = registry.get_registry_key(hive, "Microsoft\\NoSuchKey")

        assert result["status"] == "error"
        assert result["data"] is None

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
        assert "neither returned the key nor reported it missing" in result["error"]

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

    def test_recursive_listing_is_capped_and_flagged_with_the_full_count(self, monkeypatch, hive):
        key = "Classes\\CLSID"
        clsids = [_schema_key(f"{key}\\{{{i:08d}}}", subkeys=[_schema_key(f"{key}\\{{{i:08d}}}\\InprocServer32")])
                  for i in range(300)]
        _install(monkeypatch, FakeRECmd({key: _found(json.dumps(_schema_key(key, subkeys=clsids)))}))

        data = registry.get_registry_key(hive, key, recursive=True)["data"]

        assert data["descendant_key_count"] == 600
        assert len(data["descendant_keys"]) == registry.MAX_OUTPUT_ROWS == 500
        assert data["descendant_keys_truncated"] is True
        assert data["descendant_keys"][1]["path"] == key + "\\{00000000}\\InprocServer32"  # pre-order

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

    def test_json_copy_is_never_written_through_a_symlink(self, monkeypatch, hive, tmp_path):
        key = "Microsoft\\Windows\\CurrentVersion\\Run"
        _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))
        raw = tmp_path / "case" / "logs" / "raw"
        raw.mkdir(parents=True)
        victim = tmp_path / "victim"
        victim.write_bytes(b"original")
        (raw / "EXEC-1.recmd.json").symlink_to(victim)   # the name the next run's copy gets

        result = registry.get_registry_key(hive, key, case_dir=str(tmp_path / "case"))

        assert result["status"] == "success", result.get("error")
        assert result["data"]["recmd_json_file"] is None
        assert result["data"]["recmd_json_persist_error"]
        assert victim.read_bytes() == b"original"

    @pytest.mark.parametrize("value_name", ["", "  "])
    def test_empty_value_name_is_an_error(self, monkeypatch, hive, value_name):
        fake = _install(monkeypatch, FakeRECmd())

        result = registry.get_registry_key(hive, "Select", value_name=value_name)

        assert result["status"] == "error"
        assert "(default)" in result["error"]
        assert fake.calls == []

    @pytest.mark.parametrize("key", [
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft",
        "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",     # PowerShell drive
        "HKCU:Software",
        "Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft",              # PowerShell provider
        "Microsoft.PowerShell.Core\\Registry::HKEY_CURRENT_USER\\Software",
        "Computer\\HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft",            # regedit address bar
        "Microsoft\\\\Windows\\\\CurrentVersion\\\\Run",                      # escaped twice
        "Microsoft/Windows/CurrentVersion/Run",
        "CurrentControlSet\\Services",
        # RECmd resolves ROOT only on its own: "ROOT\\Microsoft" is "not found" while its parent
        # "ROOT" is found, which read as a reliable absence (round-3 check, real RECmd 2026.5.0).
        "ROOT\\Microsoft",
        "",
    ])
    def test_paths_that_cannot_exist_offline_are_rejected(self, monkeypatch, hive, key):
        fake = _install(monkeypatch, FakeRECmd())

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "error"
        assert fake.calls == []

    @pytest.mark.parametrize("key", [
        # CAPTURED: NTUSER.DAT (test hive) has System\CurrentControlSet as a real key.
        "System\\CurrentControlSet\\Control",
        "Classes\\MIME\\Database\\Content Type\\text/html",  # '/' inside a key name
        "\\Microsoft\\Windows\\CurrentVersion\\Run\\",          # RegistryHive.GetKey trims '\\'
        "Microsoft\\Windows\\CurrentVersion\\Run ",            # key names may end in a space
    ])
    def test_valid_paths_are_passed_to_recmd(self, monkeypatch, hive, key):
        fake = _install(monkeypatch, FakeRECmd({key: _found(RUN_KEY_JSON)}))

        result = registry.get_registry_key(hive, key)

        assert result["status"] == "success", result.get("error")
        assert fake.keys_requested() == [key]

    def test_timestamps(self):
        assert registry._utc_timestamp("2013-10-10 01:35:26.6962000") == "2013-10-10T01:35:26.6962000Z"
        # RECmd before 2025 (no DateTimeOffset SerializeFn): ServiceStack's WCF form.
        assert registry._utc_timestamp("/Date(1381368926696)/") == "2013-10-10T01:35:26.696Z"
        assert registry._utc_timestamp("garbage") is None


# --- RECmd invocation ----------------------------------------------------------------

def _fake_executable(path, body, python=sys.executable):
    """Write an executable that runs ``body`` with Python. The interpreter is
    named on a quoted exec line, not in a shebang, which cannot hold a path with
    spaces."""
    script = path.with_name(path.name + ".py")
    script.write_text(textwrap.dedent(body))
    path.write_text(f'#!/bin/sh\nexec {shlex.quote(python)} {shlex.quote(str(script))} "$@"\n')
    path.chmod(0o755)


def test_fake_executable_works_with_spaces_in_the_interpreter_path(tmp_path):
    python = tmp_path / "python with spaces" / "python3"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    stub = tmp_path / "bin dir" / "tool"
    stub.parent.mkdir()
    _fake_executable(stub, "import sys; print(sys.argv[1:])", python=str(python))

    out = subprocess.run([str(stub), "a b"], capture_output=True, text=True, check=True).stdout

    assert out.strip() == "['a b']"


# A stand-in for RECmd run as a real process. It logs its argv, writes the JSON file
# named by FAKE_RECMD_JSON into --json=/--jsonf=, prints a line and exits 0.
_EMULATOR = """
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["FAKE_RECMD_LOG"], "w") as f:
        json.dump(argv, f)
    opts = dict(arg.split("=", 1) for arg in argv if arg.startswith("-"))
    out = os.path.join(opts["--json"], opts["--jsonf"])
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
        assert argv[1:3] == [f"-f={hive}", f"--kn={key}"]   # spaces intact, one argument each
        assert argv[3].startswith("--json=") and argv[4:] == ["--jsonf=key.json"]
        assert result["status"] == "success", result.get("error")
        assert result["data"]["values"][0]["name"] == "VMware User Process"

    def test_valkyrie_recmd_executable_override(self, monkeypatch, tmp_path, hive):
        log, bin_dir = self._setup(monkeypatch, tmp_path)
        recmd = bin_dir / "MyRECmd"
        _fake_executable(recmd, _EMULATOR)
        monkeypatch.setenv("VALKYRIE_RECMD", str(recmd))

        result = registry.get_registry_key(hive, "Microsoft\\Windows\\CurrentVersion\\Run")

        assert result["status"] == "success", result.get("error")
        assert json.loads(log.read_text())[0] == f"-f={hive}"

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
        fake = _install(monkeypatch, FakeRECmd({run: _found(RUN_KEY_JSON, RUN_KEY_STDOUT)},
                                               probes=_anchor_present("software")))

        result = registry.check_persistence(hive, "software")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        assert data["hive_type_check"] == {"anchor_key": "Microsoft", "anchor_present": True,
                                           "execution_id": "EXEC-1"}
        assert fake.probe_calls() == [[f"-f={hive}", "--kn=Microsoft"]]  # no per-key parent checks
        assert "hive_integrity_warnings" not in data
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
        _install(monkeypatch, FakeRECmd({run: _found(json.dumps(empty))}, probes=_anchor_present("software")))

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
                                        default=_console(TRUNCATED_HIVE_NOT_FOUND_STDOUT),
                                        probes=_anchor_present("software")))

        mixed = registry.check_persistence(hive, "software")
        # The anchor key is reported missing too, but from a partly parsed hive,
        # so the scan goes on and every location is unknown.
        _install(monkeypatch, FakeRECmd(default=_console(TRUNCATED_HIVE_NOT_FOUND_STDOUT)))
        nothing = registry.check_persistence(hive, "software")

        others = [loc for loc in mixed["data"]["persistence_locations"] if loc["key_path"] != run]
        assert all(loc["found"] is None for loc in others)
        assert mixed["data"]["keys_failed"] == 6 and mixed["data"]["keys_absent"] == 0
        assert nothing["status"] == "error"
        assert nothing["error"].startswith("No persistence key could be read")
        assert "cannot be concluded" in nothing["error"]

    def test_without_parser_fails_loudly(self, monkeypatch, tmp_path, hive):
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))

        result = registry.check_persistence(hive, "software")

        assert result["status"] == "error"
        assert "cannot be concluded" in result["error"]

    def test_partial_failure_marks_unknown(self, monkeypatch, tmp_path):
        hive = tmp_path / "NTUSER.DAT"
        hive.write_bytes(b"regf")
        _install(monkeypatch, FakeRECmd(probes=_anchor_present("ntuser")))
        calls = {"n": 0}

        def fake_get(hive_path, key_path, value_name=None, case_dir=None, check_parent=True):
            assert check_parent is False
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "error", "error": "boom", "data": None, "execution_id": "GET-1"}
            return {"status": "success", "data": {"key_present": False, "absence_reliable": True},
                    "execution_id": f"GET-{calls['n']}"}

        monkeypatch.setattr(registry, "get_registry_key", fake_get)
        result = registry.check_persistence(str(hive), "ntuser")
        assert result["status"] == "success"
        assert result["data"]["keys_failed"] == 1
        assert result["data"]["persistence_locations"][0]["found"] is None
        assert result["data"]["persistence_locations"][1]["found"] is False
        assert result["execution_id"] == "EXEC-1"  # the hive-type check ran first
        assert result["data"]["execution_ids"][:3] == ["EXEC-1", "GET-1", "GET-2"]

    def test_system_hive_uses_select_current_and_value_locations(self, monkeypatch, tmp_path):
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        fake = _install(monkeypatch, FakeRECmd({
            "Select": _found(_with_current_control_set(2)),
            "ControlSet002\\Control\\Session Manager": _found(SESSION_MANAGER_JSON),
            "ControlSet002\\Control\\SecurityProviders": _found(SECURITY_PROVIDERS_JSON),
        }, probes={"ControlSet002": KEY_PROBE_STDOUT}))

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
        }, probes={"ControlSet001": KEY_PROBE_STDOUT}))

        result = registry.check_persistence(str(system), "system")

        boot = next(loc for loc in result["data"]["persistence_locations"]
                    if loc.get("value_name") == "BootExecute")
        assert boot["found"] is False
        assert boot["key_present"] is True and boot["value_present"] is False

    def test_control_set_falls_back_when_select_current_is_missing(self, monkeypatch, tmp_path):
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        select = json.loads(SELECT_JSON)
        select["Values"] = [v for v in select["Values"] if v["ValueName"] != "Current"]
        fake = _install(monkeypatch, FakeRECmd({"Select": _found(json.dumps(select))},
                                               probes={"ControlSet001": KEY_PROBE_STDOUT}))

        result = registry.check_persistence(str(system), "system")

        assert result["data"]["control_set"] == "ControlSet001"
        assert result["data"]["control_set_source"].startswith("assumed")
        assert "ControlSet001\\Services" in fake.keys_requested()

    @pytest.mark.parametrize("select, why", [
        (_with_current_control_set(3), "did not find the control set key ControlSet003 (Select\\Current)"),
        (json.dumps({**json.loads(SELECT_JSON), "Values": []}), "ControlSet001 (assumed"),
        (SELECT_JSON, "timed out"),   # the existence check itself fails
    ], ids=["select-current", "assumed", "check-fails"])
    def test_missing_control_set_is_an_error_not_no_persistence(self, monkeypatch, tmp_path, select, why):
        # Every SYSTEM location is below the control set, so each would read as a known absence.
        system = tmp_path / "SYSTEM"
        system.write_bytes(b"regf")
        fake = FakeRECmd({"Select": _found(select)})

        def run(binary, args, **kwargs):
            if why == "timed out" and _opt(args, "--kn") == "ControlSet001":
                raise ToolExecutionError("RECmd", "timed out after 300s")
            return fake(binary, args, **kwargs)

        monkeypatch.setattr(registry, "safe_subprocess", run)

        result = registry.check_persistence(str(system), "system")

        assert result["status"] == "error"
        assert why in result["error"]
        assert "cannot be concluded" in result["error"]
        assert fake.keys_requested()[:2] == ["Select", "Select"]   # the type check and Select\Current
        assert len(fake.calls) <= 3                                # no location was read

    @pytest.mark.parametrize("hive_type, anchor", [
        ("ntuser", "Software"),   # CAPTURED: the SOFTWARE hive has no Software key
        ("system", "Select"),
        ("software", "Microsoft"),
        ("sam", "SAM\\Domains"),
    ])
    def test_wrong_hive_type_is_an_error_not_no_persistence(self, monkeypatch, hive, hive_type, anchor):
        fake = _install(monkeypatch, FakeRECmd())

        result = registry.check_persistence(hive, hive_type)

        assert result["status"] == "error"
        assert f"no '{anchor}' key" in result["error"]
        assert "cannot be concluded" in result["error"]
        assert result["execution_id"] == "EXEC-1"
        assert fake.keys_requested() == [anchor]  # nothing else was read

    def test_failed_hive_type_check_is_an_error(self, monkeypatch, hive):
        fake = FakeRECmd()  # every key read would report "not found"

        def run(binary, args, **kwargs):
            if _opt(args, "--json") is None:
                raise ToolExecutionError("RECmd", "timed out after 300s")
            return fake(binary, args, **kwargs)

        monkeypatch.setattr(registry, "safe_subprocess", run)

        result = registry.check_persistence(hive, "software")

        assert result["status"] == "error"
        assert "could not check that this is a software hive" in result["error"]
        assert "timed out" in result["error"]
        assert fake.calls == []

    def test_dirty_hive_without_all_its_logs_makes_no_entry_locations_unknown(self, monkeypatch, tmp_path):
        ntuser = tmp_path / "NTUSER.DAT"
        ntuser.write_bytes(b"regf")
        run_once = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
        # SCHEMA: an empty key, with the captured Environment run's console text
        # up to its key listing.
        empty = json.dumps(_schema_key(run_once))
        _install(monkeypatch, FakeRECmd(
            {"Environment": _found(ENVIRONMENT_JSON, STALE_LOG_ENVIRONMENT_STDOUT),
             run_once: _found(empty, STALE_LOG_ENVIRONMENT_STDOUT[:STALE_LOG_ENVIRONMENT_STDOUT.index("\tKey path")])},
            default=_console(STALE_LOG_NOT_FOUND_STDOUT),
            probes=_anchor_present("ntuser")))

        result = registry.check_persistence(str(ntuser), "ntuser")

        assert result["status"] == "success", result.get("error")
        data = result["data"]
        locations = {loc["key_path"]: loc for loc in data["persistence_locations"]}
        assert locations["Environment"]["found"] is True
        assert locations[run_once]["found"] is None and locations[run_once]["key_present"] is True
        others = [loc for path, loc in locations.items() if path not in ("Environment", run_once)]
        assert all(loc["found"] is None and loc["key_present"] is False for loc in others)
        assert data["keys_absent"] == 0 and data["keys_failed"] == 5
        assert [w.split()[0] for w in data["hive_integrity_warnings"]] == ["Dropping", "Sequence"]
