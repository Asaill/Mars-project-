"""Agent 2: noise filter, behaviour patterns, network evidence and YARA."""

import json

import pytest

from agent_one import cape_client
from agent_two import calls as calls_module
from agent_two import yara_scan
from agent_two.names import canon
from agent_two.preprocess import preprocess
from tests.helpers import EXE, SELF, STORED, USER, call, names, one, process, report, summary_of

RUN = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"


def test_all_stored_reports_are_summarised():
    assert len(STORED) == 6
    for sha in STORED:
        raw = json.loads((cape_client.REPORTS / f"{sha}.json").read_bytes())
        st = preprocess(raw)["stats"]
        # every call is accounted for: kept, or removed by a named filter
        assert st["calls_before"] == st["calls_after_noise"] + sum(st["calls_removed"].values())
        assert st["reduction_percent"] > 90 and st["summary_bytes"] < st["raw_bytes"]


@pytest.mark.parametrize(
    "broken",
    [
        {"behavior": {"processes": "x"}},
        {"behavior": {"summary": []}},
        {"behavior": {"summary": {"files": [1]}}},
        {"behavior": {"summary": {"write_files": "C:\\a"}}},
    ],
)
def test_invalid_structure_is_refused(broken):
    with pytest.raises(ValueError):
        preprocess(broken)


def test_variants_of_one_api_share_a_name():
    assert canon("CreateFileW") == canon("NtCreateFile") == "CreateFile"
    assert canon("RegSetValueExA") == canon("NtSetValueKey") == "RegSetValue"
    assert canon("CreateRemoteThread") == canon("NtCreateThreadEx") == "CreateThread"
    s = summary_of([call("RegOpenKeyExA"), call("RegOpenKeyExW"), call("RegOpenKeyExW")])
    assert s["api_calls"] == {"RegOpenKey": 3}


def test_noise_is_removed_and_counted_by_group():
    s = summary_of([call("NtClose")] * 5 + [call("GetProcessHeap")] * 3 + [call("__anomaly__")] + [call("NtWriteFile", HandleName="C:\\a.txt")])
    st = s["stats"]
    assert st["calls_before"] == 10 and st["calls_after_noise"] == 1
    assert st["calls_removed"] == {"handle housekeeping": 5, "heap and memory housekeeping": 3, "sandbox events": 1}
    assert s["api_calls"] == {"WriteFile": 1}


def test_windows_background_process_is_left_out_unless_the_sample_touched_it():
    svchost = "C:\\Windows\\System32\\svchost.exe"
    idle = process(800, "svchost.exe", svchost, [call("NtWriteFile", HandleName="C:\\Windows\\Temp\\x.log")] * 4)
    sample = process(1000, "sample.exe", EXE, [call("NtDelayExecution", Milliseconds="5")])
    s = preprocess(report("sample.exe", [idle, sample]))
    assert s["stats"]["processes_left_out"] == ["svchost.exe"]
    assert s["stats"]["calls_removed"]["Windows background processes"] == 4
    # the same process is kept when the sample writes into it
    inject = [
        call("NtOpenProcess", ProcessHandle="0x1f0", ProcessIdentifier="800"),
        call("WriteProcessMemory", ProcessHandle="0x1f0", Buffer="MZ\\x90", BufferLength="4096"),
        call("NtCreateThreadEx", ProcessHandle="0x1f0", ProcessId="800"),
    ]
    s = preprocess(report("sample.exe", [idle, process(1000, "sample.exe", EXE, inject)]))
    assert s["stats"]["processes_left_out"] == [] and "Process injection" in names(s)
    # and when the sample started it
    child = process(801, "svchost.exe", svchost, [call("NtWriteFile", HandleName="C:\\a.txt")], parent=1000)
    s = preprocess(report("sample.exe", [child, sample]))
    assert s["stats"]["processes_left_out"] == []


def hollowing(order):
    steps = {
        "create": call("CreateProcessInternalW", ApplicationName="C:\\Windows\\System32\\notepad.exe", CommandLine="notepad.exe", CreationFlags="CREATE_SUSPENDED", ProcessId="2000", ProcessHandle="0x2a0", ThreadHandle="0x2a4"),
        "unmap": call("NtUnmapViewOfSection", ProcessHandle="0x2a0"),
        "write": call("WriteProcessMemory", ProcessHandle="0x2a0", Buffer="MZ\\x90\\x00", BufferLength="65536"),
        "context": call("NtSetContextThread", ThreadHandle="0x2a4"),
        "resume": call("NtResumeThread", ProcessId="2000"),
    }
    return [steps[name] for name in order]


def test_process_hollowing_needs_the_steps_in_order():
    s = summary_of(hollowing(["create", "unmap", "write", "context", "resume"]))
    found = [b for b in s["behaviours"] if b["name"] == "Process hollowing"]
    assert found and "set its thread context and resumed it" in found[0]["detail"]
    assert s["suspicious_sequences"] == ["Process hollowing"]
    # the thread context is set before anything is written: not hollowing
    s = summary_of(hollowing(["create", "context", "resume", "write"]))
    assert "Process hollowing" not in names(s) and "Process injection" not in names(s)


def test_memory_calls_in_the_own_process_are_not_injection():
    own = [
        call("NtAllocateVirtualMemory", ProcessHandle=SELF, RegionSize="4096"),
        call("NtProtectVirtualMemory", ProcessHandle=SELF),
        call("WriteProcessMemory", ProcessHandle=SELF, Buffer="MZ", BufferLength="10"),
        call("NtCreateThreadEx", ProcessHandle=SELF, ProcessId="1000"),
    ]
    s = summary_of(own)
    assert not names(s) & {"Process injection", "Process hollowing"} and s["suspicious_sequences"] == []


def test_patterns_do_not_join_calls_of_different_processes():
    a = process(1000, "a.exe", EXE, [call("NtOpenProcess", ProcessHandle="0x1f0", ProcessIdentifier="3000"), call("WriteProcessMemory", ProcessHandle="0x1f0", Buffer="x", BufferLength="8")])
    b = process(1001, "b.exe", EXE.replace("sample", "b"), [call("NtCreateThreadEx", ProcessHandle="0x1f0", ProcessId="3000")])
    assert "Process injection" not in names(preprocess(report("a.exe", [a, b])))


def test_drop_and_execute_and_self_copy():
    dropped = USER + "\\AppData\\Local\\Temp\\next.exe"
    s = summary_of([
        call("NtWriteFile", HandleName=dropped, Buffer="MZ\\x90"),
        call("CreateProcessInternalW", ApplicationName=dropped, CommandLine=dropped, ProcessId="2000"),
        call("CopyFileExW", ExistingFileName=EXE, NewFileName="C:\\ProgramData\\copy.exe"),
    ])
    assert {"Drop and execute", "Self-copy"} <= names(s)
    assert "Executable_Written_To_Temp" in s["yara_matches"]
    # a file that is written but never started is not "drop and execute"
    assert "Drop and execute" not in names(summary_of([call("NtWriteFile", HandleName=dropped, Buffer="MZ\\x90")]))


def test_run_key_must_be_written_not_only_read():
    read = summary_of([call("RegOpenKeyExW", FullName=RUN), call("RegQueryValueExW", FullName=RUN + "\\OneDrive")], summary={"read_keys": [RUN + "\\OneDrive"]})
    assert "Startup registry entry" not in names(read) and "Run_Key_Value_Written" not in read["yara_matches"]
    written = summary_of([call("RegSetValueExW", FullName=RUN + "\\Updater", ValueName="Updater", Buffer=EXE)], summary={"write_keys": [RUN + "\\Updater"]})
    assert "Startup registry entry" in names(written) and "Run_Key_Value_Written" in written["yara_matches"]
    # reports without call arguments still show the write in the summary section
    assert "Startup registry entry" in names(summary_of(summary={"write_keys": [RUN + "\\Updater"]}))


def test_only_keyboard_hooks_count_as_keylogging():
    assert "Keyboard hook" in names(summary_of([call("SetWindowsHookExW", HookIdentifier="WH_KEYBOARD_LL")]))
    for other in ("WH_MOUSE_LL", "WH_CBT", "18446744073709551615"):
        assert "Keyboard hook" not in names(summary_of([call("SetWindowsHookExW", HookIdentifier=other)]))
    assert "Key state polling" not in names(summary_of([call("GetAsyncKeyState")] * 29))
    assert "Key state polling" in names(summary_of([call("GetAsyncKeyState")] * 30))


def test_endless_wait_is_not_a_long_sleep():
    assert "Long sleep" not in names(summary_of([call("Sleep", Miliseconds="4294967295")]))
    assert "Long sleep" in names(summary_of([call("NtDelayExecution", Milliseconds="60000")] * 2))


def test_ransom_patterns_have_thresholds():
    def renames(n):
        return [call("MoveFileWithProgressW", ExistingFileName=f"C:\\d\\f{i}.docx", NewFileName=f"C:\\d\\f{i}.docx.locked") for i in range(n)]

    assert "Mass file rename" not in names(summary_of(renames(19)))
    assert "Mass file rename" in names(summary_of(renames(20)))
    notes = [call("NtWriteFile", HandleName=f"C:\\d{i}\\README_DECRYPT.txt", Buffer="pay") for i in range(3)]
    assert "Ransom note dropped" not in names(summary_of(notes[:2]))
    assert "Ransom note dropped" in names(summary_of(notes))
    # renaming to an ordinary extension is not counted
    plain = [call("MoveFileWithProgressW", ExistingFileName=f"C:\\d\\f{i}.docx", NewFileName=f"C:\\d\\f{i}.tmp") for i in range(30)]
    assert "Mass file rename" not in names(summary_of(plain))


def test_service_and_command_patterns():
    s = summary_of(
        [call("OpenServiceW", ret="0x00a1", ServiceName="WinDefend"), call("ControlService", ServiceHandle="0x00a1", ControlCode="SERVICE_CONTROL_STOP")],
        summary={"executed_commands": ["cmd.exe /c vssadmin delete shadows /all /quiet", 'schtasks /create /tn "Updater" /tr C:\\a.exe /sc onlogon', "net stop wscsvc"]},
    )
    assert {"Security service stopped", "Recovery features disabled", "Scheduled task created", "Command shell used"} <= names(s)
    assert {"Shadow_Copies_Deleted", "Scheduled_Task_Created"} <= set(s["yara_matches"])


def test_network_sources_are_kept_apart():
    s = summary_of(
        [
            call("GetAddrInfoW", NodeName="files.demo-host.example"),
            call("WSAConnect", ip="203.0.113.9", port="4444"),
            call("WSAConnect", ip="192.168.1.5", port="445"),
            call("NtWriteFile", HandleName="C:\\a.txt", Buffer="see http://only-a-string.example/x.exe and http://www.microsoft.com/pki/crl"),
        ],
        summary={"files": ["C:\\a.txt"]},
        strings=["http://only-a-string.example/x.exe"],
    )
    assert s["domains"] == ["files.demo-host.example"] and s["ips"] == ["203.0.113.9"]  # the private address is dropped
    assert s["connections"][0]["to"] == "203.0.113.9:4444" and s["connections"][0]["source"] == "api_calls"
    assert s["has_network_section"] is False and s["network_evidence"]["api_calls"] >= 2
    # a URL that only occurs as text is not a contacted destination
    assert "http://only-a-string.example/x.exe" not in s["urls"]
    assert "Connection on an uncommon port" in names(s)


def test_network_section_is_read_and_trusted_hosts_are_separated():
    raw = one([], network={
        "hosts": [{"ip": "203.0.113.77"}, {"ip": "10.0.0.2"}],
        "domains": [{"domain": "c2.demo-host.example", "ip": "203.0.113.77"}, {"domain": "ctldl.windowsupdate.com", "ip": "203.0.113.200"}],
        "http": [{"uri": "http://c2.demo-host.example/gate.php", "host": "c2.demo-host.example", "method": "POST"},
                 {"uri": "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab", "host": "ctldl.windowsupdate.com"}],
    })
    s = preprocess(raw)
    assert s["has_network_section"] and s["urls"] == ["http://c2.demo-host.example/gate.php"]
    assert any("windowsupdate.com" in u for u in s["trusted_urls"])
    assert "c2.demo-host.example" in s["domains"] and "ctldl.windowsupdate.com" not in s["domains"]
    assert "203.0.113.77" in s["ips"] and "10.0.0.2" not in s["ips"]


def test_wininet_cookie_folder_is_not_cookie_theft():
    s = summary_of(summary={"read_files": [USER + "\\AppData\\Local\\Microsoft\\Windows\\INetCookies\\ABCD.cookie"]})
    assert "Browser cookies accessed" not in names(s)
    s = summary_of(summary={"read_files": [USER + "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies"]})
    assert "Browser cookies accessed" in names(s) and "Browser_Credential_Store_Opened" in s["yara_matches"]


def test_cape_yara_hits_and_family_names_are_read():
    raw = one(
        [],
        signatures=[("cape_detected_threat", "CAPE detected the RedLine malware family", 3)],
        detections=[{"family": "RedLine"}],
        avclass_detection="redline",
        CAPE={"payloads": [{"cape_yara": [{"name": "RedLine"}], "yara": [{"name": "INDICATOR_EXE_Packed_ConfuserEx"}]}], "configs": [{"RedLine": {"C2": "x"}, "_associated_config_hashes": []}]},
    )
    raw["target"]["file"]["yara"] = [{"name": "shellcode_get_eip"}]
    s = preprocess(raw)
    rules = {(h["rule"], h["where"], h["family"]) for h in s["cape_yara"]}
    assert ("RedLine", "extracted payload", True) in rules and ("INDICATOR_EXE_Packed_ConfuserEx", "extracted payload", False) in rules
    assert ("shellcode_get_eip", "sample", False) in rules
    assert "RedLine" in s["family_names"] and not any(n.startswith("_") for n in s["family_names"])


def test_own_yara_rules_compile_and_carry_a_description():
    yara = pytest.importorskip("yara")
    rules = yara.compile(filepath=str(yara_scan.Path(yara_scan.__file__).parent / "rules.yar"))
    listed = list(rules)
    assert len(listed) == 9 and all(r.meta.get("description") for r in listed)


def test_lists_are_limited_and_the_limit_is_a_setting(monkeypatch):
    files = [f"C:\\data\\file{i}.txt" for i in range(80)]
    assert len(summary_of(summary={"write_files": files})["files"]) == 30
    monkeypatch.setenv("MAX_LIST_ITEMS", "5")
    s = summary_of(summary={"write_files": files})
    assert len(s["files"]) == 5 and s["stats"]["files_seen"] == 80 and s["stats"]["files_kept"] == 5
    monkeypatch.setenv("TOP_API_CALLS", "2")
    s = summary_of([call("NtWriteFile", HandleName="C:\\a")] * 3 + [call("RegOpenKeyExW")] * 2 + [call("NtReadFile")])
    assert list(s["api_calls"]) == ["WriteFile", "RegOpenKey"]


def test_watched_calls_use_names_from_the_api_table():
    assert all(name in calls_module.canon.__globals__["TABLE"] or name == canon(name) for name in calls_module.WATCHED)
