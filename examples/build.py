"""Builds the five demonstration reports in this folder (demo_*.json).

The reports are synthetic: no malware was run to make them. Each one is written in the format of a
CAPE report (processes with API calls and arguments, a behaviour summary, signatures) and contains
the behaviour that is typical of one threat type, so that the whole pipeline can be shown and
tested without a sandbox. Every report carries "synthetic": true, and MARS marks its result as a
demonstration that must be left out of any evaluation.

Host names end in .example and addresses come from 203.0.113.0/24; both are reserved for
documentation and belong to nobody.

    python examples/build.py        writes the five files again
"""

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent
USER = "C:\\Users\\analyst"
SELF = "0xffffffffffffffff"


def call(api, ret="0x00000000", category="system", **arguments):
    """One API call as CAPE records it."""
    return {
        "timestamp": "",  # filled in by process()
        "category": category,
        "api": api,
        "return": ret,
        "arguments": [{"name": name, "value": value} for name, value in arguments.items()],
    }


def process(pid, name, path, calls, parent=4):
    """One monitored process. Calls get rising time stamps, one millisecond apart."""
    for i, c in enumerate(calls):
        c["timestamp"] = f"2026-01-01 10:00:{i // 1000:02d},{i % 1000:03d}"
    return {
        "process_id": pid,
        "process_name": name,
        "parent_id": parent,
        "module_path": path,
        "first_seen": "2026-01-01 10:00:00,000",
        "calls": calls,
        "threads": [],
        "environ": {"CommandLine": f'"{path}"'},
    }


def report(name, processes, signatures=(), summary=None, **extra):
    """A complete report. The SHA-256 is the hash of the file name, so that it is stable."""
    return {
        "synthetic": True,
        "info": {"version": "synthetic", "package": "exe"},
        "target": {"file": {"name": name, "sha256": hashlib.sha256(name.encode()).hexdigest()}},
        "behavior": {"processes": processes, "summary": summary or {}},
        # each signature: (name, description, severity) or (name, description, severity, marks)
        "signatures": [{"name": g[0], "description": g[1], "severity": g[2], "data": list(g[3]) if len(g) > 3 else []} for g in signatures],
        **extra,
    }


def ransomware():
    exe = USER + "\\Downloads\\invoice_scan.exe"
    docs = [f"{USER}\\Documents\\report_{i:02d}.docx" for i in range(1, 13)]
    docs += [f"{USER}\\Pictures\\holiday_{i:02d}.jpg" for i in range(1, 9)]
    docs += [f"{USER}\\Desktop\\budget_{i}.xlsx" for i in range(1, 6)]
    notes = [f"{USER}\\{folder}\\HOW_TO_RECOVER_FILES.txt" for folder in ("Documents", "Pictures", "Desktop", "Downloads")]
    shadow = "cmd.exe /c vssadmin.exe delete shadows /all /quiet"
    calls = [
        call("CreateProcessInternalW", ApplicationName="", CommandLine=shadow, CreationFlags="0x08000000", ProcessId="2210"),
        call("OpenServiceW", ret="0x00a1", ServiceName="VSS", DesiredAccess="0x00000020"),
        call("ControlService", ServiceHandle="0x00a1", ControlCode="SERVICE_CONTROL_STOP"),
    ]
    for path in docs:
        calls.append(call("NtReadFile", category="filesystem", HandleName=path))
        calls.append(call("CryptEncrypt", category="crypto"))
        calls.append(call("NtWriteFile", category="filesystem", HandleName=path, Buffer="\\x8f\\x02\\xd1\\x5c"))
        calls.append(call("MoveFileWithProgressW", category="filesystem", ExistingFileName=path, NewFileName=path + ".locked"))
    calls += [call("NtWriteFile", category="filesystem", HandleName=n, Buffer="Your files are encrypted.") for n in notes]
    return report(
        "invoice_scan.exe",
        [process(2100, "invoice_scan.exe", exe, calls)],
        signatures=[
            ("ransomware_file_modifications", "Exhibits possible ransomware file modification behavior", 3, [{"file": docs[0] + ".locked"}]),
            ("deletes_shadow_copies", "Attempts to delete or modify volume shadow copies", 3, [{"command": shadow}]),
        ],
        summary={
            "write_files": [p + ".locked" for p in docs] + notes,
            "read_files": docs,
            "executed_commands": [shadow],
        },
    )


def info_stealer():
    exe = USER + "\\AppData\\Local\\Temp\\setup_x64.exe"
    stores = [
        USER + "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
        USER + "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies",
        USER + "\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\k3x9.default-release\\logins.json",
        USER + "\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\k3x9.default-release\\key4.db",
        USER + "\\AppData\\Roaming\\FileZilla\\recentservers.xml",
        USER + "\\AppData\\Roaming\\Thunderbird\\Profiles\\a1b2.default\\logins.json",
        USER + "\\AppData\\Roaming\\Electrum\\wallets\\default_wallet",
    ]
    key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\Outlook\\Profiles\\Outlook"
    calls = [call("NtCreateFile", category="filesystem", FileName=p, DesiredAccess="GENERIC_READ") for p in stores]
    calls += [call("NtReadFile", category="filesystem", HandleName=p) for p in stores]
    calls += [
        call("RegOpenKeyExW", category="registry", FullName=key),
        call("CryptUnprotectData", category="crypto"),
        call("GetAddrInfoW", category="network", NodeName="panel.stealer-demo.example"),
        call("InternetConnectW", ret="0x00cc0004", category="network", ServerName="panel.stealer-demo.example", ServerPort="443"),
        call("HttpOpenRequestW", ret="0x00cc0008", category="network", InternetHandle="0x00cc0004", Path="/gate/upload.php", Verb="POST", Flags="0x00800000"),
        call("HttpSendRequestW", category="network", RequestHandle="0x00cc0008"),
    ]
    return report(
        "setup_x64.exe",
        [process(3100, "setup_x64.exe", exe, calls)],
        signatures=[
            ("infostealer_browser", "Steals private information from local Internet browsers", 3, [{"file": stores[0]}, {"file": stores[2]}]),
            ("infostealer_ftp", "Harvests credentials from local FTP client softwares", 3, [{"file": stores[4]}]),
        ],
        summary={"read_files": stores, "read_keys": [key]},
    )


def rat():
    exe = USER + "\\AppData\\Roaming\\Microsoft\\winupd.exe"
    run_key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    commands = ["cmd.exe /c whoami", "cmd.exe /c ipconfig /all"]
    calls = [
        call("RegSetValueExW", category="registry", FullName=run_key + "\\WindowsUpdater", ValueName="WindowsUpdater", Buffer=exe),
        call("SetWindowsHookExW", HookIdentifier="WH_KEYBOARD_LL"),
        call("GetAddrInfoW", category="network", NodeName="c2.rat-demo.example"),
        call("WSAConnect", category="network", ip="203.0.113.45", port="4782"),
    ]
    calls += [call("GetAsyncKeyState") for _ in range(40)]
    calls += [call("CreateToolhelp32Snapshot")] + [call("Process32NextW") for _ in range(14)]
    calls += [call("CreateProcessInternalW", ApplicationName="", CommandLine=c, CreationFlags="0x08000000", ProcessId=str(4300 + i)) for i, c in enumerate(commands)]
    calls += [call("GetClipboardData")]
    return report(
        "winupd.exe",
        [process(4100, "winupd.exe", exe, calls)],
        signatures=[
            ("infostealer_keylog", "Sniffs keystrokes", 3, [{"type": "call", "pid": 4100, "cid": 1}]),
            ("persistence_autorun", "Installs itself for autorun at Windows startup", 3, [{"regkey": run_key + "\\WindowsUpdater"}, {"data": exe}]),
        ],
        summary={"write_keys": [run_key + "\\WindowsUpdater"], "executed_commands": commands},
    )


def loader_dropper():
    exe = USER + "\\Downloads\\document_viewer.exe"
    stage = USER + "\\AppData\\Local\\Temp\\stage2.exe"
    plugin = USER + "\\AppData\\Local\\Temp\\plugin_a.exe"
    calls = [
        call("GetAddrInfoW", category="network", NodeName="cdn.loader-demo.example"),
        call("InternetConnectW", ret="0x00cc0004", category="network", ServerName="cdn.loader-demo.example", ServerPort="80"),
        call("HttpOpenRequestW", ret="0x00cc0008", category="network", InternetHandle="0x00cc0004", Path="/files/stage2.exe", Verb="GET", Flags="0x00000000"),
        call("HttpSendRequestW", category="network", RequestHandle="0x00cc0008"),
        call("InternetReadFile", category="network", RequestHandle="0x00cc0008"),
        call("NtWriteFile", category="filesystem", HandleName=stage, Buffer="MZ\\x90\\x00\\x03"),
        call("CreateProcessInternalW", ApplicationName=stage, CommandLine=f'"{stage}"', CreationFlags="0x00000000", ProcessId="5200"),
    ]
    second = [
        call("NtWriteFile", category="filesystem", HandleName=plugin, Buffer="MZ\\x90\\x00\\x03"),
        call("CreateProcessInternalW", ApplicationName=plugin, CommandLine=f'"{plugin}"', CreationFlags="0x00000000", ProcessId="5300"),
    ]
    return report(
        "document_viewer.exe",
        [
            process(5100, "document_viewer.exe", exe, calls),
            process(5200, "stage2.exe", stage, second, parent=5100),
            process(5300, "plugin_a.exe", plugin, [call("NtDelayExecution", Milliseconds="1000")], parent=5200),
        ],
        signatures=[("dropper", "Drops a binary and executes it", 2, [{"binary": stage}])],
        summary={"write_files": [stage, plugin], "executed_commands": [f'"{stage}"', f'"{plugin}"']},
    )


def worm_botnet():
    exe = USER + "\\Downloads\\photos_2026.exe"
    copies = ["E:\\photos_2026.exe", "F:\\photos_2026.exe", "C:\\Windows\\System32\\wmsvc32.exe"]
    calls = [call("CopyFileExW", category="filesystem", ExistingFileName=exe, NewFileName=c) for c in copies]
    calls += [
        call("NtWriteFile", category="filesystem", HandleName="E:\\autorun.inf", Buffer="[autorun]\\r\\nopen=photos_2026.exe"),
        call("NtWriteFile", category="filesystem", HandleName="F:\\autorun.inf", Buffer="[autorun]\\r\\nopen=photos_2026.exe"),
        call("CreateServiceW", ServiceName="wmsvc32", BinaryPathName=copies[2], StartType="SERVICE_AUTO_START"),
    ]
    calls += [call("WSAConnect", category="network", ip=f"203.0.113.{i}", port="445") for i in range(10, 36)]
    return report(
        "photos_2026.exe",
        [process(6100, "photos_2026.exe", exe, calls)],
        signatures=[("spreading_autoruninf", "Creates an autorun.inf file", 3, [{"file": "E:\\autorun.inf"}])],
        summary={"write_files": copies + ["E:\\autorun.inf", "F:\\autorun.inf"], "created_services": ["wmsvc32"]},
    )


DEMOS = {
    "demo_ransomware.json": ransomware,
    "demo_info_stealer.json": info_stealer,
    "demo_rat.json": rat,
    "demo_loader_dropper.json": loader_dropper,
    "demo_worm_botnet.json": worm_botnet,
}


def main():
    for name, make in DEMOS.items():
        (HERE / name).write_text(json.dumps(make(), indent=1) + "\n", encoding="utf-8")
        print("wrote", name)


if __name__ == "__main__":
    main()
