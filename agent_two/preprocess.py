"""Agent 2: turn a CAPE report into a short evidence summary.

Steps, in order:
  1. leave out sandbox records, housekeeping calls and Windows background processes (filters.json);
  2. give every call one readable name (api_names.json) and count what is left;
  3. read the arguments of the security-relevant calls and look for behaviour patterns (behaviours.py);
  4. collect files, registry keys, commands, network destinations, signatures and YARA hits;
  5. record how much was removed at each step.
"""

import json
import re
from pathlib import Path

from app import config

from .behaviours import EXECUTABLE, STORE_KEYS, STORES, behaviours
from .calls import FILTERS, walk
from .names import canon  # noqa: F401  (kept importable from here for tools and tests)
from .network import network_behaviours, network_data
from .yara_scan import cape_yara, yara_matches

rx = lambda pattern: re.compile(pattern, re.I)
NOISE_FILES = [rx(p) for p in FILTERS["noise_files"]["patterns"]]
NOISE_KEYS = [rx(p) for p in FILTERS["noise_registry"]["patterns"]]
NOISE_MUTEX = [rx(p) for p in FILTERS["noise_mutexes"]["patterns"]]
SYSTEM_COMMANDS = [rx(p) for p in FILTERS["system_commands"]["patterns"]]

IXP_DIR = re.compile(r"\\IXP\d+\.TMP$", re.I)
RUNTIME = {"clr.dll", "clrjit.dll", "mscoree.dll", "mscorwks.dll", "coreclr.dll", "mscorlib.dll"}
NOTABLE_FILE = re.compile(
    r"\\(Temp|Startup|ProgramData)\\[^\\]+\.[A-Za-z0-9]{2,4}$|\.(exe|bat|ps1|vbs|scr|sys)$", re.I
)
NOTABLE_KEY = re.compile(
    r"\\Run(Once)?(\\|$)|\\Services\\|Winlogon\\(Userinit|Shell|Notify)|Image File Execution Options\\[^\\]+\\Debugger|\\Policies\\(Explorer|System)\\|AppInit|Schedule\\TaskCache|ShellServiceObjectDelayLoad",
    re.I,
)
HIVES = {
    "HKCU": "HKEY_CURRENT_USER",
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKU": "HKEY_USERS",
    "HKCC": "HKEY_CURRENT_CONFIG",
}
PATH_LISTS = (
    "files", "keys", "mutexes", "read_files", "write_files", "create_files", "delete_files",
    "read_keys", "write_keys", "create_keys", "delete_keys",
)  # fmt: skip
FAMILY_SIGNATURES = ("cape_detected_threat", "cape_extracted_content")


def findings(files, keys=()):
    """Notable behaviours that are hard to see in long lists."""
    where, out = {}, []
    for f in files:
        d, _, n = f.rpartition("\\")
        if n.lower().endswith((".ocx", ".dll", ".exe")):
            where.setdefault(n.lower(), set()).add(d.lower())
    out += [
        f"Looks for {n.upper()} in {len(d)} different folders"
        for n, d in where.items()
        if len(d) >= 4 and n not in RUNTIME
    ]
    both = [
        n for n, d in where.items() if n.endswith(".exe") and {r"c:\windows\system32", r"c:\windows\syswow64"} <= d
    ]
    if len(both) >= 3:
        out.append(
            f"Touches {len(both)} executables that exist in both System32 and SysWOW64 (copies with unusual names)"
        )
    ixp = [f for f in files if re.search(r"\\IXP\d+\.TMP\\[^\\]+\.exe$", f, re.I)]
    if len(ixp) >= 3:
        out.append(f"Self-extracting installer: unpacks {len(ixp)} executables into temporary IXP folders")
    sysdll = {"wininet.dll", "iphlpapi.dll", "ws2_32.dll", "winhttp.dll", "version.dll", "winmm.dll", "dwmapi.dll", "cryptsp.dll"}  # fmt: skip
    own = sorted(n.upper() for n, d in where.items() if n in sysdll and any("\\temp" in x for x in d))
    if own:
        out.append(
            f"System DLL names found in the sample's own folder ({', '.join(own)}): possible DLL search-order hijack"
        )
    if any("ShellServiceObjectDelayLoad" in k for k in keys):
        out.append("Uses the ShellServiceObjectDelayLoad registry key, a Windows startup location")
    return out


def registry_path(path):
    hive, sep, rest = path.partition("\\")
    return HIVES.get(hive.upper(), hive) + sep + rest


def paths(summary, group):
    """path -> the actions CAPE recorded for it (read, write, create, delete), or "observed"."""
    actions = {}
    normalize = registry_path if group == "keys" else str
    for action in ("read", "write", "create", "delete"):
        for path in summary.get(f"{action}_{group}", []):
            actions.setdefault(normalize(path), set()).add(action)
    for path in summary.get(group, []):
        actions.setdefault(normalize(path), set())
    return {p: sorted(a) or ["observed"] for p, a in actions.items()}


def add_events(processes, files, keys):
    """Files and registry values that the sample's own calls wrote, moved or deleted."""
    values = {}
    note = lambda table, path, action: table.__setitem__(path, sorted({*table.get(path, []), action} - {"observed"}))
    for p in processes:
        for e in p.events:
            api = e["api"]
            if api in ("WriteFile", "CopyFile", "MoveFile") and e.get("path"):
                note(files, e["path"], "write")
            elif api == "DeleteFile" and e.get("path"):
                note(files, e["path"], "delete")
            elif api == "RegSetValue" and e.get("key"):
                key = registry_path(e["key"])
                note(keys, key, "write")
                values.setdefault(key, e.get("data", ""))
            elif api in ("RegDeleteKey", "RegDeleteValue") and e.get("key"):
                note(keys, registry_path(e["key"]), "delete")
            elif api == "RegCreateKey" and e.get("created") and e.get("key"):
                note(keys, registry_path(e["key"]), "create")
    return values


def choose_files(files, limit):
    """Written executables first, then other changes, then credential stores, then notable reads."""
    changed = lambda f: {"write", "create", "delete"} & set(files[f])
    noise = lambda f: any(p.search(f) for p in NOISE_FILES)
    usable = [f for f in files if not IXP_DIR.search(f)]
    tiers = [
        [f for f in usable if "write" in files[f] and f.lower().endswith(EXECUTABLE)],
        [f for f in usable if changed(f) and not noise(f)],
        [f for f in usable if any(p.search(f) for p in STORES.values())],
        [f for f in usable if NOTABLE_FILE.search(f) and not noise(f)],
        [f for f in usable if files[f] != ["observed"] and not noise(f)],
    ]
    return list(dict.fromkeys(f for tier in tiers for f in tier))[:limit]


def choose_keys(keys, limit):
    """Written, created and deleted keys first, then startup and service keys that were only read."""
    changed = lambda k: {"write", "create", "delete"} & set(keys[k])
    noise = lambda k: any(p.search(k) for p in NOISE_KEYS) or "wextract_cleanup" in k.lower()
    tiers = [
        [k for k in keys if changed(k) and NOTABLE_KEY.search(k) and not noise(k)],
        [k for k in keys if changed(k) and not noise(k)],
        [k for k in keys if any(p.search(k) for p in STORE_KEYS.values())],
        [k for k in keys if NOTABLE_KEY.search(k) and not noise(k)],
    ]
    return list(dict.fromkeys(k for tier in tiers for k in tier))[:limit]


def command_lines(summary, processes):
    seen = [c for c in summary.get("executed_commands") or [] if isinstance(c, str)]
    for p in processes:
        seen += [e["command"] or e["path"] for e in p.events if e["api"] == "CreateProcess"]
    clean = dict.fromkeys(re.sub(r"\s+", " ", c).strip() for c in seen)
    return [c for c in clean if c and not any(p.search(c) for p in SYSTEM_COMMANDS)]


def service_names(summary, processes):
    """Services that were created, started, stopped or deleted, each with what was done to it."""
    actions = {}
    for field, action in (("created_services", "created"), ("started_services", "started")):
        for name in summary.get(field) or []:
            if isinstance(name, str) and name:
                actions.setdefault(name, []).append(action)
    done = {"CreateService": "created", "StartService": "started", "DeleteService": "deleted"}
    for p in processes:
        for e in p.events:
            action = done.get(e["api"]) or ("stopped" if e["api"] == "ControlService" and "STOP" in str(e.get("control")).upper() else None)
            if action and e.get("service"):
                actions.setdefault(e["service"], []).append(action)
    return [f"{name} ({', '.join(dict.fromkeys(a))})" for name, a in actions.items()]


def signatures(raw):
    out = []
    for g in raw.get("signatures") or []:
        if not isinstance(g, dict):
            continue
        marks = []
        for mark in g.get("data") or []:
            if isinstance(mark, dict) and mark.get("type") != "call":
                marks += [f"{k}: {v}"[:160] for k, v in mark.items() if isinstance(v, (str, int, float))]
        out.append(
            {
                "name": str(g.get("name") or ""),
                "description": str(g.get("description") or ""),
                "severity": g.get("severity") if isinstance(g.get("severity"), int) else None,
                "marks": list(dict.fromkeys(marks))[:3],
            }
        )
    return out


def family_names(raw, yara_hits):
    """Malware family names that the sandbox or antivirus engines attached to the report."""
    names = set()
    if isinstance(raw.get("avclass_detection"), str):
        names.add(raw["avclass_detection"])
    for d in raw.get("detections") if isinstance(raw.get("detections"), list) else []:
        if isinstance(d, dict) and isinstance(d.get("family"), str):
            names.add(d["family"])
    for g in raw.get("signatures") or []:
        if isinstance(g, dict) and g.get("name") in FAMILY_SIGNATURES:
            for mark in g.get("data") or []:
                if isinstance(mark, dict):
                    names.update(str(k) for k in mark if not str(k).lower().endswith(("_exe", "_dll")))
                    names.update(v.strip() for val in mark.values() if isinstance(val, str) and len(val) < 80 for v in val.split(",") if g["name"] == "cape_extracted_content")
    cape = raw.get("CAPE") if isinstance(raw.get("CAPE"), dict) else {}
    for c in cape.get("configs") or []:
        if isinstance(c, dict):
            names.update(str(k) for k in c if not str(k).startswith("_"))  # "_associated_..." keys are bookkeeping
    names.update(h["rule"] for h in yara_hits if h["family"])
    generic = {"(n/a)", "n/a", "", "unknown", "shellcode_patterns", "shellcode_get_eip", "embedded_pe", "embedded_win_api", "shellcode_stack_strings"}
    return sorted({n.strip() for n in names if n.strip().lower() not in generic and len(n.strip()) >= 3 and not n.startswith("_")}, key=str.lower)


def preprocess(raw):
    beh = raw["behavior"]
    if not isinstance(beh.get("processes", []), list) or not isinstance(beh.get("summary", {}), dict):
        raise ValueError("The CAPE report needs valid process and summary fields.")
    s = beh.get("summary") or {}
    for key in PATH_LISTS:
        if not isinstance(s.get(key, []), list) or not all(isinstance(x, str) for x in s.get(key, [])):
            raise ValueError("Expected a list of paths or names in the CAPE summary.")

    limit, top = config.get("MAX_LIST_ITEMS"), config.get("TOP_API_CALLS")
    processes, counts, watched, call_stats = walk(beh.get("processes", []))
    files, keys = paths(s, "files"), paths(s, "keys")
    values = add_events(processes, files, keys)
    chosen, registry = choose_files(files, limit), choose_keys(keys, limit)
    commands = command_lines(s, processes)
    net = network_data(raw, processes)
    hits = cape_yara(raw)
    target = (raw.get("target") or {}).get("file") or {}
    mutexes = [m for m in dict.fromkeys(s.get("mutexes", [])) if not any(p.search(m) for p in NOISE_MUTEX)]

    summary = {
        "api_calls": dict(counts.most_common(top)),
        "security_calls": dict(watched.most_common()),
        "behaviours": behaviours(processes, s, files, keys, commands) + network_behaviours(net),
        "commands": commands[:limit],
        "files": chosen,
        "file_actions": {f: files[f] for f in chosen},
        "deleted_files": [f for f in files if "delete" in files[f]][:limit],
        "findings": findings(files, keys),
        "registry_keys": registry,
        "registry_actions": {k: keys[k] for k in registry},
        "registry_values": {k: values[k] for k in registry if values.get(k)},
        "mutexes": mutexes[:10],
        "services": service_names(s, processes)[:limit],
        "hashes": [
            target[k].lower()
            for k, n in (("sha256", 64), ("sha1", 40), ("md5", 32))
            if re.fullmatch(r"[0-9A-Fa-f]+", str(target.get(k, ""))) and len(target[k]) == n
        ],
        **net,
        "signatures": signatures(raw),
        "cape_yara": hits,
        "family_names": family_names(raw, hits),
    }
    # Kept for the interface and older tools: the names of the patterns that depend on call order.
    ordered = ("Process injection", "Process hollowing", "Drop and execute")
    summary["suspicious_sequences"] = sorted({b["name"] for b in summary["behaviours"] if b["name"] in ordered})
    summary["yara_matches"] = yara_matches(summary)
    # Both sizes use the same compact JSON encoding, excluding the statistics themselves.
    size = lambda x: len(json.dumps(x, separators=(",", ":")).encode())
    before, after = size(raw), size(summary)
    summary["stats"] = {
        **call_stats,
        "calls_in_summary": sum(summary["api_calls"].values()),
        "security_calls_kept": sum(watched.values()),
        "files_seen": len(files),
        "files_kept": len(chosen),
        "registry_keys_seen": len(keys),
        "registry_keys_kept": len(registry),
        "commands_seen": len(commands),
        "raw_bytes": before,
        "summary_bytes": after,
        "reduction_percent": round(100 * (1 - after / before), 2),
    }
    return summary
