"""Behaviour patterns: what the trace shows the sample doing, each with the evidence behind it.

Every function returns a list of findings {"name", "detail", "process"}. The names are the vocabulary
that Agent 5 maps to ATT&CK techniques (techniques.json) and to threat types (threat_rules.json).
"""

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

P = json.loads((Path(__file__).parent / "patterns.json").read_text(encoding="utf-8"))
LIMITS = P["limits"]
EXECUTABLE = tuple(P["executable_extensions"])
rx = lambda pattern: re.compile(pattern, re.I)
STARTUP_KEYS = [rx(k) for k in P["startup_keys"]]
STARTUP_FOLDER = rx(P["startup_folder"])
IFEO = rx(P["ifeo_key"])
SECURITY_KEYS = [rx(k) for k in P["security_settings_keys"]]
UAC_KEYS = [rx(k) for k in P["uac_keys"]]
SETTINGS_KEYS = [rx(k) for k in P["settings_keys"]]
COMMANDS = {name: rx(pattern) for name, pattern in P["commands"].items()}
STORES = {label: rx(pattern) for label, pattern in P["credential_stores"].items()}
STORE_KEYS = {label: rx(pattern) for label, pattern in P["credential_registry"].items()}
SERVICE_STOP = [rx(pattern) for pattern in P["service_stop_commands"]]
RANSOM_NOTE = rx(P["ransom_note_name"])
WINDOWS_FOLDERS = rx(P["windows_process_folders"])
COMMAND_NAMES = {
    "command_shell": "Command shell used",
    "powershell": "PowerShell used",
    "scheduled_task": "Scheduled task created",
    "service_create": "Service installed",
    "recovery_disabled": "Recovery features disabled",
    "security_settings": "Security settings changed",
    "firewall": "Firewall settings changed",
    "wifi_profiles": "Wi-Fi profiles listed",
    "file_permissions": "File permissions changed",
    "hidden_attribute": "File hidden",
    "delete_after_wait": "Delayed self-deletion command",
    "system_information": "System information commands",
}


def stop_kind(service):
    low = service.lower()
    if any(s in low for s in P["security_services"]):
        return "Security service stopped"
    if any(s in low for s in P["backup_services"]):
        return "Backup service stopped"
    return "Service stopped"


def found(name, detail, process=""):
    return {"name": name, "detail": str(detail)[:300], "process": process}


def base(path):
    return path.replace("/", "\\").rpartition("\\")[2].lower()


def extension(path):
    name = base(path)
    return "." + name.rpartition(".")[2] if "." in name else ""


def examples(items, limit=3):
    items = list(dict.fromkeys(items))
    more = f" (and {len(items) - limit} more)" if len(items) > limit else ""
    return "; ".join(items[:limit]) + more


def injection(processes):
    """Writing into another process and then making it run the written code.

    Process hollowing: start a process suspended, replace its memory, point its thread at the new code.
    Process injection: write into another process, then start a thread or queue an APC there.
    """
    names = {p.pid: p.name for p in processes}
    out = []
    for p in processes:
        targets, last = {}, None
        state = lambda pid: targets.setdefault(
            pid, dict(created=False, suspended=False, writes=0, image=False, unmapped=False, run=set(), path="")
        )
        for e in p.events:
            api = e["api"]
            if api == "CreateProcess" and e.get("child"):
                state(e["child"]).update(created=True, suspended=e["suspended"], path=e["path"] or e["command"])
                continue
            if not e.get("remote"):
                continue
            pid = e.get("target") if e.get("target") is not None else last
            t = state(pid)
            if api in ("WriteProcessMemory", "MapSection"):
                t["writes"] += 1
                t["image"] = t["image"] or bool(e.get("image"))
                last = pid
            elif api == "UnmapSection":
                t["unmapped"] = True
                last = pid
            elif t["writes"] or t["unmapped"]:  # order matters: these only count after a write
                step = {"SetThreadContext": "set its thread context", "CreateThread": "started a thread in it",
                        "QueueApc": "queued an APC in it", "ResumeThread": "resumed it"}.get(api)  # fmt: skip
                if step:
                    t["run"].add(step)
        for pid, t in targets.items():
            if not (t["writes"] or t["unmapped"]):
                continue
            who = names.get(pid) or base(t["path"]) or ("process " + str(pid) if pid else "another process")
            wrote = f"wrote {t['writes']} memory block(s) into {who}" + (", including an executable image" if t["image"] else "")
            order = ["set its thread context", "started a thread in it", "queued an APC in it", "resumed it"]
            steps = [step for step in order if step in t["run"]]
            if t["created"] and "set its thread context" in steps:
                how = "started " + who + (" suspended" if t["suspended"] else "") + ", " + wrote + ", then " + " and ".join(steps)
                out.append(found("Process hollowing", f"{p.name} {how}", p.name))
            elif steps and steps != ["resumed it"] or (t["suspended"] and steps):
                out.append(found("Process injection", f"{p.name} {wrote}, then {' and '.join(steps)}", p.name))
    return out


def files_and_processes(processes):
    """Dropped files that were started, copies of the sample, deleted traces, startup folder and autorun.inf."""
    out, written, started, copies, deleted = [], {}, [], defaultdict(list), []
    images = {p.path.lower() for p in processes if p.path}
    for p in processes:
        for e in p.events:
            api, path = e["api"], str(e.get("path") or "")
            low = path.lower()
            if api in ("WriteFile", "CopyFile", "MoveFile") and path:
                if (api == "WriteFile" and e.get("image")) or low.endswith(EXECUTABLE):
                    written.setdefault(low, (path, p.name, e["at"]))
                if STARTUP_FOLDER.search(path):
                    out.append(found("Startup folder entry", f"{p.name} placed {path}", p.name))
                if base(path) == "autorun.inf":
                    out.append(found("Autorun.inf written", f"{p.name} wrote {path}", p.name))
                if api == "CopyFile" and str(e.get("source") or "").lower() == p.path.lower() and low != p.path.lower():
                    copies[p.name].append(path)
            elif api == "CreateProcess":
                started.append((str(e.get("path") or "").lower(), str(e.get("command") or "").lower(), p.name, e["at"]))
            elif api == "DeleteFile" and path:
                deleted.append((path, p.name))
    for low, (path, writer, at) in written.items():
        for image, command, runner, when in started:
            if (image == low or low in command) and (not at or not when or at <= when):
                out.append(found("Drop and execute", f"{writer} wrote {path} and {runner} started it", writer))
                break
    for name, paths in copies.items():
        out.append(found("Self-copy", f"{name} copied itself to {examples(paths)}", name))
    total = len({p.lower() for paths in copies.values() for p in paths})
    if total >= LIMITS["repeated_self_copies"]:
        out.append(found("Repeated self-copy", f"The sample copied itself to {total} different paths"))
    other = []
    for path, name in deleted:
        low = path.lower()
        if low in images:
            out.append(found("Own executable deleted", f"{name} deleted {path}", name))
        elif low in written:
            out.append(found("Dropped file deleted", f"{name} deleted {path}, which was written during the run", name))
        else:
            other.append(path)
    if other:
        out.append(found("Files deleted", f"{len(other)} file(s) deleted: {examples(other)}"))
    for p in processes:
        if p.name.lower() in P["windows_process_names"] and p.path and not WINDOWS_FOLDERS.search(p.path):
            out.append(found("Windows process name in an unusual folder", f"{p.name} ran from {p.path}", p.name))
    return out


def registry(processes, keys):
    """Registry values that were written: startup entries, security settings and other system settings."""
    out, seen = [], set()
    groups = [
        ("Startup registry entry", STARTUP_KEYS),
        ("Debugger set for another program", [IFEO]),
        ("Security settings changed", SECURITY_KEYS),
        ("User Account Control setting changed", UAC_KEYS),
        ("System settings changed", SETTINGS_KEYS),
    ]

    def check(key, data, process):
        for name, patterns in groups:
            if any(p.search(key) for p in patterns) and (name, key.lower()) not in seen:
                seen.add((name, key.lower()))
                value = f" = {data}" if data else ""
                out.append(found(name, f"{process + ' set ' if process else 'Value written: '}{key}{value}", process))
                return

    for p in processes:
        for e in p.events:
            if e["api"] == "RegSetValue" and e.get("key"):
                check(e["key"], e.get("data", ""), p.name)
    # Reports without call arguments still list written keys in the summary.
    for key, actions in keys.items():
        if "write" in actions:
            check(key, "", "")
    return out


def services(processes, summary):
    out = []
    def stopped(service, how, process=""):
        out.append(found(stop_kind(service), f"{service or 'A service'} was {how}", process))

    for p in processes:
        for e in p.events:
            if e["api"] == "CreateService":
                out.append(found("Service installed", f"{p.name} created service {e['service']} for {e['path']}", p.name))
            elif e["api"] == "ControlService" and "STOP" in str(e.get("control")).upper():
                stopped(e.get("service", ""), "stopped", p.name)
            elif e["api"] == "DeleteService":
                stopped(e.get("service", ""), "deleted", p.name)
    for name in summary.get("created_services") or []:
        if isinstance(name, str) and not any(name in f["detail"] for f in out if f["name"] == "Service installed"):
            out.append(found("Service installed", f"Service {name} was created"))
    return out


def commands(lines):
    out = []
    for name, pattern in COMMANDS.items():
        hits = [c for c in lines if pattern.search(c)]
        if hits:
            out.append(found(COMMAND_NAMES[name], examples(hits, 2)))
    for line in lines:
        for pattern in SERVICE_STOP:
            m = pattern.search(line)
            if m:
                out.append(found(stop_kind(m.group("service").strip()), line))
                break
    return out


def input_capture(processes):
    out = []
    for p in processes:
        hooks = [e for e in p.events if e["api"] == "SetWindowsHook" and e.get("keyboard")]
        if hooks:
            out.append(found("Keyboard hook", f"{p.name} installed a {hooks[0]['hook']} hook", p.name))
        polls = sum(e["raw"] == "GetAsyncKeyState" for e in p.events)
        if polls >= LIMITS["key_state_polls"]:
            out.append(found("Key state polling", f"{p.name} called GetAsyncKeyState {polls} times", p.name))
        clip = sum(e["api"] == "GetClipboardData" for e in p.events)
        if clip:
            out.append(found("Clipboard read", f"{p.name} read the clipboard {clip} time(s)", p.name))
    return out


def analysis_checks(processes):
    out = []
    for p in processes:
        apis = Counter(e["api"] for e in p.events)
        if any(e.get("hide_from_debugger") for e in p.events):
            out.append(found("Thread hidden from debugger", f"{p.name} set ThreadHideFromDebugger", p.name))
        if apis["CheckRemoteDebuggerPresent"]:
            out.append(found("Remote debugger check", f"{p.name} called CheckRemoteDebuggerPresent", p.name))
        if apis["IsDebuggerPresent"]:
            out.append(found("Debugger presence check", f"{p.name} called IsDebuggerPresent {apis['IsDebuggerPresent']} time(s)", p.name))
        # A wait of 0xFFFFFFFF milliseconds means "for ever" and is not a delay of the analysis.
        waits = [e.get("milliseconds", 0) for e in p.events if e["api"] == "Sleep"]
        seconds = sum(ms for ms in waits if 0 < ms < 0x7FFFFFFF) / 1000
        if seconds >= LIMITS["long_sleep_seconds"]:
            out.append(found("Long sleep", f"{p.name} asked to sleep for {seconds:.0f} seconds in total", p.name))
        if apis["ListProcesses"] >= LIMITS["process_listing_calls"]:
            out.append(found("Process listing", f"{p.name} listed running processes ({apis['ListProcesses']} calls)", p.name))
    return out


def ransom(processes, files):
    """Many files renamed to one new extension, and the same note dropped in many folders."""
    out, renamed, notes = [], defaultdict(list), defaultdict(set)
    for p in processes:
        for e in p.events:
            if e["api"] == "MoveFile" and e.get("source") and e.get("path"):
                new = extension(e["path"])
                if new and new != extension(e["source"]) and new not in P["ordinary_new_extensions"]:
                    renamed[new].append(f"{e['source']} -> {e['path']}")
            elif e["api"] in ("WriteFile", "CopyFile") and e.get("path") and RANSOM_NOTE.search(base(e["path"])):
                notes[base(e["path"])].add(e["path"].lower().rpartition("\\")[0])
    for path, actions in files.items():
        if "write" in actions and RANSOM_NOTE.search(base(path)):
            notes[base(path)].add(path.lower().rpartition("\\")[0])
    for ext, moves in renamed.items():
        if len(moves) >= LIMITS["mass_rename_files"]:
            out.append(found("Mass file rename", f"{len(moves)} files renamed to *{ext}, for example {moves[0]}"))
    for name, folders in notes.items():
        if len(folders) >= LIMITS["ransom_note_folders"]:
            out.append(found("Ransom note dropped", f"{name} written in {len(folders)} folders"))
    return out


def credential_stores(files, keys):
    """Paths of other programs' password, cookie and wallet stores, whether read or only looked for."""
    out = []
    for label in dict.fromkeys([*STORES, *STORE_KEYS]):
        hits = [f for f in files if label in STORES and STORES[label].search(f)]
        hits += [k for k in keys if label in STORE_KEYS and STORE_KEYS[label].search(k)]
        if hits:
            out.append(found(label + " accessed", f"{len(hits)} path(s): {examples(hits)}"))
    return out


def behaviours(processes, summary, files, keys, command_lines):
    out = (
        injection(processes)
        + files_and_processes(processes)
        + registry(processes, keys)
        + services(processes, summary)
        + commands(command_lines)
        + input_capture(processes)
        + analysis_checks(processes)
        + ransom(processes, files)
        + credential_stores(files, keys)
    )
    for path, actions in files.items():  # reports without call arguments
        if "write" in actions and STARTUP_FOLDER.search(path) and not any(path in f["detail"] for f in out):
            out.append(found("Startup folder entry", f"File written: {path}"))
        if "write" in actions and base(path) == "autorun.inf" and not any(f["name"] == "Autorun.inf written" for f in out):
            out.append(found("Autorun.inf written", f"File written: {path}"))
    # One line per behaviour and process keeps the summary short. The count says how often it was
    # seen, and up to three different examples are kept so that names are not lost in the merge.
    merged = {}
    for f in out:
        key = (f["name"], f["process"], f["detail"] if f["name"] in ("Startup registry entry", "Security settings changed") else "")
        if key in merged:
            merged[key]["count"] += 1
            merged[key]["examples"].setdefault(f["detail"])
        else:
            merged[key] = {**f, "count": 1, "examples": {f["detail"]: None}}
    result = []
    for f in merged.values():
        different = list(f.pop("examples"))
        if len(different) > 1:
            more = f" (and {len(different) - 3} more)" if len(different) > 3 else ""
            f["detail"] = ("; ".join(different[:3]) + more)[:500]
        result.append(f)
    return result
