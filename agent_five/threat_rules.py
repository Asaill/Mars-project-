"""Threat types, the scored evidence table and the rule-based verdict (baseline and fallback)."""

import json
from fnmatch import fnmatchcase
from pathlib import Path

from .techniques import FAMILY_SIGNATURES, MITRE, evidence

TABLE = json.loads((Path(__file__).parent / "threat_rules.json").read_text(encoding="utf-8"))
TYPES = TABLE["types"]
PLAIN = TABLE["plain"]
# The one list of threat types: used by the prompt, the reply check, the rules and the evaluation.
THREAT_TYPES = [*TYPES, "Benign", "Unknown"]
# Names used by the sample plans, mapped to the list above.
LABELS = {"Info stealer": "InfoStealer"}
SEVERITY = {"Ransomware": "Critical", "InfoStealer": "High", "RAT": "High", "Worm/Botnet": "High", "Loader/Dropper": "High"}


def line_fires(line, s):
    """The evidence behind one line of the table, or an empty list."""
    hits = [b for b in s.get("behaviours", []) if b["name"] in line.get("behaviours", [])]
    if "times" in line:
        return [f"{b['name']} ({b['detail']})" for b in hits] if sum(b["count"] for b in hits) >= line["times"] else []
    found = [f"{b['name']} ({b['detail']})" for b in hits]
    for g in s.get("signatures", []):
        if g["name"] not in FAMILY_SIGNATURES and any(fnmatchcase(g["name"], p) for p in line.get("signatures", [])):
            found.append("CAPE signature " + g["name"])
    for word in line.get("findings", []):
        found += [f for f in s.get("findings", []) if word in f]
    return found


def scores(s):
    """threat type -> points, groups that fired, whether the type's requirement is met, and the reasons."""
    out = {}
    for kind, spec in TYPES.items():
        fired = [(line, hits) for line in spec["evidence"] if (hits := line_fires(line, s))]
        points = sum(line["points"] for line, _ in fired)
        groups = sorted({line["group"] for line, _ in fired})
        out[kind] = {
            "points": points,
            "groups": groups,
            "met": points >= spec["needs"]["points"] and len(groups) >= spec["needs"]["groups"],
            "needs": spec["needs"],
            "reasons": [{"points": line["points"], "why": line["why"], "evidence": hits[:2]} for line, hits in fired],
        }
    return out


def nothing_suspicious(s, ev, table):
    """No reported technique, no points in any type, no signature above the lowest severity, no findings."""
    serious = [g for g in s.get("signatures", []) if (g.get("severity") or 2) >= 2]
    return not (ev or serious or s.get("findings") or any(t["points"] for t in table.values()))


def decide(s, ev=None):
    ev = evidence(s) if ev is None else ev
    table = scores(s)
    specific = [k for k in TYPES if k != "Trojan" and table[k]["met"]]
    if specific:
        best = max(table[k]["points"] for k in specific)
        kind = next(k for k in specific if table[k]["points"] == best)
    elif table["Trojan"]["met"]:
        kind = "Trojan"
    elif nothing_suspicious(s, ev, table):
        kind = "Benign"
    else:
        kind = "Unknown"
    return kind, table


def confidence(kind, table, s):
    """How strongly the evidence supports the type, from 0 to 100.

    45 for a type that just meets its requirement, plus 10 for every evidence group beyond the first
    (up to three) and 5 for every point above the requirement (up to three). 15 is taken off when
    another specific type is within one point, because the evidence then fits both. A type whose
    requirement is not met gets 30 plus 5 per point, and never more than 45.
    """
    if kind == "Unknown":
        return 25
    if kind == "Benign":
        return 50 if s["stats"]["calls_before"] >= 1000 else 25
    t = table[kind]
    if not t["met"]:  # a type that an answer named with some, but not enough, evidence
        return min(45, 30 + 5 * t["points"])
    value = 45 + 10 * min(len(t["groups"]) - 1, 3) + 5 * min(max(t["points"] - t["needs"]["points"], 0), 3)
    others = [table[k]["points"] for k in TYPES if k not in (kind, "Trojan") and table[k]["met"]]
    if kind != "Trojan" and others and max(others) >= t["points"] - 1:
        value -= 15
    return max(30, min(value, 90))


def severity(kind, ev):
    if kind in SEVERITY:
        return SEVERITY[kind]
    if kind == "Benign":
        return "Low"
    return "High" if len(ev) >= 5 else "Medium" if ev else "Low"


def plain_summary(kind, table, ev, s):
    """A short explanation in plain English, built only from what was observed."""
    parts = [PLAIN[kind]]
    said = set()
    for i in ev:  # most serious tactic first
        sentence = MITRE[i]["plain"]
        if sentence not in said and len(said) < 4:
            said.add(sentence)
            parts.append(sentence)
    if kind in table and table[kind]["reasons"] and len(said) < 2:
        parts += [r["why"] + "." for r in table[kind]["reasons"][:2]]
    where = [c["to"] for c in s.get("connections", [])] or s.get("domains", []) or s.get("ips", [])
    if where:
        parts.append(f"It contacted {len(where)} destination(s) on the internet, for example {where[0]}.")
    elif not s.get("has_network_section"):
        parts.append("The report has no network capture, so destinations could only be read from API calls.")
    parts.append(f"The sandbox recorded {s['stats']['calls_before']} API calls and {len(s['signatures'])} signatures.")
    return " ".join(parts)


def rules(s):
    """The verdict of the rules alone. Used when no model is chosen, and when the model gives no valid answer."""
    ev = evidence(s)
    kind, table = decide(s, ev)
    return {
        "threat_type": kind,
        "confidence": confidence(kind, table, s),
        "severity": severity(kind, ev),
        "techniques": list(ev),
        "summary": plain_summary(kind, table, ev, s),
        "mitigations": [],
    }
