"""ATT&CK techniques the system can report, and the evidence each one needs.

The table is techniques.json. Names and tactics come from attack_v20_1.json, the pinned copy of
MITRE ATT&CK Enterprise, so a technique that MITRE has retired cannot be reported.
"""

import json
from fnmatch import fnmatchcase
from pathlib import Path

HERE = Path(__file__).parent
TABLE = json.loads((HERE / "techniques.json").read_text(encoding="utf-8"))
ATTACK = json.loads((HERE / "attack_v20_1.json").read_text(encoding="utf-8"))
ATTACK_VERSION = ATTACK["version"]
TECHNIQUES = TABLE["techniques"]
TACTIC_ORDER = TABLE["tactic_order"]
MITRE = {
    i: {
        "name": ATTACK["techniques"][i]["name"],
        "tactics": ATTACK["techniques"][i]["tactics"],
        "tactic": ", ".join(ATTACK["techniques"][i]["tactics"]),
        "plain": t["plain"],
        "actions": t["actions"],
        "url": "https://attack.mitre.org/techniques/" + i.replace(".", "/") + "/",
    }
    for i, t in TECHNIQUES.items()
}
FAMILY_SIGNATURES = ("cape_detected_threat", "cape_extracted_content")


def signature_strength(spec, signature):
    """How a signature counts for one technique: "strong", "weak" or None."""
    name = signature["name"]
    if name in spec.get("not_used", {}).get("signatures", []):
        return None
    marks = {m.split(":")[0] for m in signature.get("marks", [])}
    for level in ("strong", "weak"):  # name[mark] is the most specific form
        for pattern in spec.get(level, {}).get("signatures", []):
            if "[" in pattern and pattern.split("[")[0] == name and pattern[:-1].split("[")[1] in marks:
                return level
    for level in ("weak", "strong"):  # an exact name wins over a wildcard
        if name in spec.get(level, {}).get("signatures", []):
            return level
    for level in ("strong", "weak"):
        if any("*" in p and fnmatchcase(name, p) for p in spec.get(level, {}).get("signatures", [])):
            return level
    return None


def details(s):
    """technique id -> {"strong": [...], "weak": [...]} for every technique with any evidence."""
    out = {}
    for i, spec in TECHNIQUES.items():
        found = {"strong": [], "weak": [], "sources": set()}
        for level in ("strong", "weak"):
            names = spec.get(level, {}).get("behaviours", [])
            for b in s.get("behaviours", []):
                if b["name"] in names:
                    found[level].append(f"{b['name']}: {b['detail']}")
                    found["sources"].add("behaviour")
            for hit in s.get("cape_yara", []):
                if any(fnmatchcase(hit["rule"], p) for p in spec.get(level, {}).get("yara", [])):
                    found[level].append(f"YARA rule {hit['rule']} matched the {hit['where']}")
                    found["sources"].add("yara")
        for g in s.get("signatures", []):
            if g["name"] in FAMILY_SIGNATURES:
                continue
            level = signature_strength(spec, g)
            if level:
                text = f"CAPE signature {g['name']}" + (f": {g['description']}" if g.get("description") else "")
                found[level].append(text)
                found["sources"].add("signature")
        if found["strong"] or found["weak"]:
            out[i] = found
    return out


def evidence(s):
    """technique id -> evidence lines, for the techniques that pass the rule (one strong, or two weak
    pieces from different sources). Sorted by tactic, most serious first."""
    passed = {}
    for i, found in details(s).items():
        if found["strong"] or (len(found["weak"]) >= 2 and len(found["sources"]) >= 2):
            passed[i] = list(dict.fromkeys(found["strong"] + found["weak"]))[:4]
    rank = lambda i: min((TACTIC_ORDER.index(t) for t in MITRE[i]["tactics"] if t in TACTIC_ORDER), default=99)
    return dict(sorted(passed.items(), key=lambda item: (rank(item[0]), item[0])))


def weak_only(s):
    """Techniques that have some evidence but not enough to be reported."""
    ev = evidence(s)
    return {i: f["weak"] for i, f in details(s).items() if i not in ev}
