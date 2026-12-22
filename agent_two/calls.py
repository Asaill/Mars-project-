"""One pass over the API calls of every process: filtering, counting and the events the patterns need."""

import json
import re
from collections import Counter
from pathlib import Path

from .names import canon

HERE = Path(__file__).parent
FILTERS = json.loads((HERE / "filters.json").read_text(encoding="utf-8"))
NOISE = {api: group for group, apis in FILTERS["noise_calls"].items() for api in apis}
SANDBOX_EVENTS = set(FILTERS["sandbox_events"]["names"])
SYSTEM_PROCESSES = set(FILTERS["system_processes"]["names"])

# Calls that matter for security even when they are rare. They are always reported with their
# counts, and their arguments are read to build the events used by behaviours.py.
WATCHED = {
    "CreateProcess", "OpenProcess", "OpenThread", "AllocateMemory", "ProtectMemory", "WriteProcessMemory",
    "MapSection", "UnmapSection", "CreateThread", "ResumeThread", "SuspendThread", "SetThreadContext", "QueueApc",
    "WriteFile", "CopyFile", "MoveFile", "DeleteFile", "RegSetValue", "RegCreateKey", "RegDeleteKey",
    "RegDeleteValue", "OpenService", "CreateService", "StartService", "ControlService", "DeleteService",
    "SetWindowsHook", "GetKeyState", "GetClipboardData", "SetClipboardData", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent", "OutputDebugString", "SetThreadInformation", "Sleep", "ListProcesses", "Connect",
    "ResolveHost", "InternetConnect", "InternetOpenUrl", "HttpOpenRequest", "HttpSendRequest", "InternetReadFile",
    "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpProxyLookup", "DownloadToFile", "Bind",
    "Listen", "Send", "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptExportKey", "CryptUnprotectData",
    "LookupPrivilege", "AdjustPrivileges", "TerminateProcess",
}  # fmt: skip
# Memory and thread calls are only interesting when they act on another process.
ONLY_REMOTE = {
    "AllocateMemory", "ProtectMemory", "WriteProcessMemory", "MapSection", "UnmapSection", "CreateThread",
    "ResumeThread", "SuspendThread", "SetThreadContext", "QueueApc", "TerminateProcess", "OpenProcess", "OpenThread",
}  # fmt: skip
ACTS_ON_ANOTHER_PROCESS = {"VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx"}
OWN_HANDLE = {"0xffffffffffffffff", "0xffffffff", "0xfffffffffffffffe", "0xfffffffe", "-1", "0x00000000", "0", ""}
KEYBOARD_HOOKS = {"wh_keyboard", "wh_keyboard_ll", "2", "13"}


def arguments(call):
    out = {}
    for arg in call.get("arguments") or []:
        if isinstance(arg, dict) and "name" in arg:
            pretty = arg.get("pretty_value")
            out[str(arg["name"])] = str(pretty if pretty not in (None, "") else arg.get("value", ""))
    return out


def number(text):
    try:
        return int(str(text), 0)
    except ValueError:
        return None


class Process:
    """What one monitored process did: its counts, and its watched calls in the order they happened."""

    def __init__(self, raw):
        self.pid = number(raw.get("process_id"))
        self.parent = number(raw.get("parent_id"))
        self.name = str(raw.get("process_name") or "")
        self.path = str(raw.get("module_path") or "")
        self.total = 0
        self.removed = Counter()
        self.counts = Counter()
        self.watched = Counter()
        self.events = []
        self.handles, self.threads, self.services, self.internet = {}, {}, {}, {}
        for call in raw.get("calls") or []:
            self.read(call)

    def read(self, call):
        api = str(call.get("api") or "")
        self.total += 1
        if api in SANDBOX_EVENTS or call.get("category") == "__notification__":
            self.removed["sandbox events"] += 1
            return
        # Older reports mark the monitor's own calls this way.
        if call.get("source") in ("monitor", "sandbox") or call.get("relevance") in (0, "low"):
            self.removed["sandbox events"] += 1
            return
        if api in NOISE:
            self.removed[NOISE[api]] += 1
            return
        name = canon(api)
        if not name:
            return
        self.counts[name] += 1
        if name in WATCHED:
            event = self.event(name, api, call)
            if event is None:
                return
            label = name + " (other process)" if event.get("remote") else name
            if event.get("remote") or name not in ONLY_REMOTE:
                self.watched[label] += 1
            self.events.append(event)

    def event(self, name, api, call):
        a = arguments(call)
        e = {"api": name, "raw": api, "pid": self.pid, "process": self.name, "at": str(call.get("timestamp") or "")}
        # A report without the handle argument cannot show the target, so the Win32 calls that
        # exist only to act on another process are taken at their name.
        by_name = "ProcessHandle" not in a and "ProcessId" not in a and api in ACTS_ON_ANOTHER_PROCESS
        get = lambda *keys: next((a[k] for k in keys if a.get(k)), "")

        if name == "CreateProcess":
            child = number(a.get("ProcessId"))
            flags = a.get("CreationFlags", "")
            value = number(flags)
            e.update(
                path=get("ApplicationName", "ImagePathName", "FilePath"),
                command=get("CommandLine", "CmdLine", "Parameters"),
                child=child,
                suspended="CREATE_SUSPENDED" in flags or bool(value is not None and value & 0x4),
                hidden=a.get("Show") in ("SW_HIDE", "0") or a.get("CmdShow") == "0",
            )
            if child:
                self.handles[a.get("ProcessHandle", "").lower()] = child
                self.threads[a.get("ThreadHandle", "").lower()] = child
        elif name == "OpenProcess":
            target = number(a.get("ProcessIdentifier"))
            self.handles[a.get("ProcessHandle", "").lower()] = target
            e.update(target=target, remote=target not in (None, self.pid), access=a.get("DesiredAccess", ""))
        elif name == "OpenThread":
            target = number(a.get("ProcessId"))
            self.threads[a.get("ThreadHandle", "").lower()] = target
            e.update(target=target, remote=target not in (None, self.pid))
        elif name in ("AllocateMemory", "ProtectMemory", "WriteProcessMemory", "MapSection", "UnmapSection"):
            handle = a.get("ProcessHandle", "").lower()
            target = self.handles.get(handle)
            if (handle in OWN_HANDLE or target == self.pid) and not by_name:
                return None  # its own memory: counted above, but not an event
            e.update(
                target=target,
                remote=True,
                image=a.get("Buffer", "").startswith("MZ"),
                size=number(get("BufferLength", "RegionSize", "ViewSize")) or 0,
            )
        elif name == "CreateThread":
            handle = a.get("ProcessHandle", "").lower()
            target = number(a.get("ProcessId"))
            if (handle in OWN_HANDLE or target == self.pid) and not by_name:
                return None
            e.update(target=target if target is not None else self.handles.get(handle), remote=True)
        elif name in ("ResumeThread", "SuspendThread", "QueueApc"):
            target = number(a.get("ProcessId"))
            if target in (None, self.pid):
                return None
            e.update(target=target, remote=True)
        elif name == "SetThreadContext":
            target = self.threads.get(a.get("ThreadHandle", "").lower())
            if target == self.pid:
                return None
            e.update(target=target, remote=True)
        elif name == "TerminateProcess":
            handle = a.get("ProcessHandle", "").lower()
            if handle in OWN_HANDLE or self.handles.get(handle) == self.pid:
                return None
            e.update(target=self.handles.get(handle), remote=True)
        elif name == "WriteFile":
            e.update(path=a.get("HandleName", ""), image=a.get("Buffer", "").startswith("MZ"))
        elif name in ("CopyFile", "MoveFile"):
            e.update(source=a.get("ExistingFileName", ""), path=a.get("NewFileName", ""))
        elif name == "DeleteFile":
            e.update(path=a.get("FileName", ""))
        elif name in ("RegSetValue", "RegDeleteValue"):
            key, value = get("FullName"), a.get("ValueName", "")
            if value and not key.lower().endswith("\\" + value.lower()):
                key = key + "\\" + value if key else value
            e.update(key=key, value=value, data=a.get("Buffer", "")[:200])
        elif name in ("RegCreateKey", "RegDeleteKey"):
            e.update(key=get("FullName", "ObjectAttributes"), created=a.get("Disposition") == "REG_CREATED_NEW_KEY")
        elif name == "OpenService":
            self.services[str(call.get("return") or "").lower()] = a.get("ServiceName", "")
            e.update(service=a.get("ServiceName", ""), access=a.get("DesiredAccess", ""))
        elif name == "CreateService":
            e.update(service=a.get("ServiceName", ""), path=a.get("BinaryPathName", ""), start=a.get("StartType", ""))
        elif name in ("StartService", "ControlService", "DeleteService"):
            service = a.get("ServiceName") or self.services.get(a.get("ServiceHandle", "").lower(), "")
            e.update(service=service, control=a.get("ControlCode", ""))
        elif name == "SetWindowsHook":
            kind = a.get("HookIdentifier", "")
            e.update(hook=kind, keyboard=kind.lower() in KEYBOARD_HOOKS)
        elif name == "SetThreadInformation":
            e.update(hide_from_debugger=a.get("ThreadInformationClass") == "ThreadHideFromDebugger")
        elif name == "Sleep":
            e.update(milliseconds=number(get("Milliseconds", "Miliseconds")) or 0)
        elif name in ("Connect", "Bind"):
            e.update(ip=a.get("ip", ""), port=number(a.get("port")))
        elif name == "ResolveHost":
            e.update(host=get("NodeName", "Name", "HostName"))
        elif name in ("InternetConnect", "WinHttpConnect"):
            e.update(host=a.get("ServerName", ""), port=number(a.get("ServerPort")))
            self.internet[str(call.get("return") or "").lower()] = (e["host"], e["port"])
        elif name in ("HttpOpenRequest", "WinHttpOpenRequest"):
            host, port = self.internet.get(a.get("InternetHandle", "").lower(), ("", None))
            secure = port == 443 or bool((number(a.get("Flags")) or 0) & 0x00800000)
            e.update(host=host, port=port, path=get("Path", "ObjectName"), verb=a.get("Verb", ""), secure=secure)
        elif name in ("InternetOpenUrl", "DownloadToFile", "WinHttpProxyLookup"):
            e.update(url=get("URL", "Url"), path=a.get("FileName", ""))
        elif name == "LookupPrivilege":
            e.update(privilege=a.get("PrivilegeName", ""))
        return e


def in_scope(processes):
    """Leave out Windows background processes that the sample neither started nor wrote into."""
    by_pid = {p.pid: p for p in processes}

    def background(p):
        return p.name.lower() in SYSTEM_PROCESSES and p.path.lower().startswith("c:\\windows\\")

    def decide(written):
        kept = {}

        def keep(p, seen=()):
            if p.pid not in kept:
                parent = by_pid.get(p.parent)
                started = parent is not None and parent.pid not in seen and keep(parent, (*seen, p.pid))
                kept[p.pid] = not background(p) or p.pid in written or started
            return kept[p.pid]

        return [p for p in processes if keep(p)]

    first = decide(set())
    written = {
        e.get("target")
        for p in first
        for e in p.events
        if e.get("remote") and e["api"] in ("WriteProcessMemory", "MapSection", "CreateThread", "QueueApc")
    }
    return decide(written)


def walk(raw_processes):
    """Return the processes that count, and the numbers before and after each filter."""
    processes = [Process(p) for p in raw_processes if isinstance(p, dict)]
    kept = in_scope(processes)
    kept_ids = {id(p) for p in kept}
    outside = [p for p in processes if id(p) not in kept_ids]
    removed = Counter()
    for p in kept:
        removed.update(p.removed)
    removed["Windows background processes"] = sum(p.total for p in outside)
    counts, watched = Counter(), Counter()
    for p in kept:
        counts.update(p.counts)
        watched.update(p.watched)
    stats = {
        "calls_before": sum(p.total for p in processes),
        "calls_removed": {k: v for k, v in removed.most_common() if v},
        "calls_after_noise": sum(counts.values()),
        "unique_calls": len(counts),
        "processes_before": len(processes),
        "processes_after": len(kept),
        "processes_left_out": sorted({p.name for p in outside}),
    }
    return kept, counts, watched, stats
