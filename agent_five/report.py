"""Agent 5: the final report. Checks the answer against the evidence, then builds what the analyst sees."""

from app import config

from .evidence_check import check, type_supported
from .techniques import ATTACK_VERSION, MITRE, evidence, weak_only
from .threat_rules import TYPES, confidence, decide, plain_summary, severity

__all__ = ["make_report", "to_markdown", "check"]


def actions(ev, limit=5):
    """The first action of each supported technique, most serious tactic first; then the second
    actions, until the list has `limit` entries."""
    out = []
    for depth in range(5):
        for i in ev:
            if depth < len(MITRE[i]["actions"]) and len(out) < limit:
                out.append(MITRE[i]["actions"][depth])
    return out


def entry(i, ev):
    m = MITRE[i]
    return {"id": i, "name": m["name"], "tactic": m["tactic"], "evidence": ev[i], "plain": m["plain"], "url": m["url"]}


def make_report(s, out):
    """Return the report and the list of unsupported statements (flags)."""
    ev = evidence(s)
    rules_type, table = decide(s, ev)
    flags = check(s, out, families_shown=not config.get("HIDE_FAMILY_NAMES"))
    # The rules decide the threat type. The type that the answer names is kept beside it, so a model
    # can neither hide a verdict that the evidence has earned nor put its own in its place.
    model_type = out["threat_type"]
    supported = type_supported(model_type, s, ev, table)
    kind = rules_type
    ok = list(dict.fromkeys(t for t in out["techniques"] if t in ev))

    why = []
    if not supported:
        why.append(f"the classification '{model_type}' is not supported by the evidence found")
    elif model_type != rules_type:
        why.append(f"the answer named '{model_type}'; the threat type shown is decided by the rules")
    if kind in TYPES and not table[kind]["met"]:
        why.append(f"the evidence for '{kind}' is below the level the rules require")
    if len(ev) < 2:
        why.append("fewer than two techniques are supported")
    if not (s["urls"] or s["ips"] or s["domains"]):
        why.append("no contacted network destination was found")
    if not s["has_network_section"]:
        why.append("the report has no network capture")

    conf = confidence(kind, table, s)
    if flags:
        conf = min(conf, 50)
    mitigations = actions(ev)
    return {
        "threat_type": kind,
        "threat_type_source": "answer" if model_type == rules_type else "rules",
        "model_threat_type": model_type,
        "rules_threat_type": rules_type,
        "severity": severity(kind, ev),
        "confidence": conf,
        "model_confidence": out.get("confidence"),
        "summary": plain_summary(kind, table, ev, s) if flags else out["summary"],
        "review_needed": bool(flags),
        "mitigations": mitigations or ["Collect more evidence before taking action."],
        "actions_by_technique": {i: MITRE[i]["actions"] for i in ev},
        "model_advice": [] if flags else [m for m in out.get("mitigations", []) if m not in mitigations],
        "limited": "; ".join(why),
        # Techniques the answer named and the evidence supports; then the supported ones it left out.
        "techniques": [entry(t, ev) for t in ok],
        "other_techniques": [entry(t, ev) for t in ev if t not in ok],
        "hints": {t: lines[:2] for t, lines in weak_only(s).items()},
        "attack_version": ATTACK_VERSION,
        "category_scores": {
            k: {"points": v["points"], "needed": v["needs"]["points"], "met": v["met"], "reasons": [r["why"] for r in v["reasons"]]}
            for k, v in table.items()
        },
        "behaviours": s["behaviours"],
        "findings": s["findings"],
        "iocs": {
            k: s[k]
            for k in ("hashes", "urls", "url_strings", "domains", "ips", "mutexes", "files", "registry_keys", "commands")
        },
    }, flags


def to_markdown(r):
    p = r["report"]
    e = r["evaluation"]

    # Indent untrusted text so Markdown viewers render it literally, including HTML.
    def literal(text):
        return "\n".join("    " + line for line in str(text).splitlines())

    lines = [
        "# MARS report",
        "",
        f"Run {r['id']} · {r.get('at', '')} UTC · {r['source']}",
        "",
        literal(r.get("filename", "Unknown file")),
        literal("SHA-256 (" + r.get("hash_source", "sample") + "): " + r["sha256"]),
        literal("Method: " + e["model"]),
        literal(e["note"]),
        "",
        f"## {p['threat_type']} ({p['confidence']}% confidence, {p['severity']})",
        "",
        literal(p["summary"]),
    ]
    if p.get("synthetic"):
        lines.insert(2, "**Synthetic demonstration. Exclude from real-sample evaluation.**\n")
    label = p.get("family_label")
    if label and label["category"]:
        lines += [
            "",
            "## Family category (provisional)",
            "",
            literal(f"{label['category']} via {label['source']} family {label['family']}"),
            "",
            "This category comes from report metadata. Confidence applies only to the behaviour verdict.",
        ]
    elif label:
        lines += ["", "Family sources disagree. Review required."]
    if p.get("review_needed"):
        lines += ["", "Review required. Unsupported text in the answer was replaced with a summary built from the evidence."]
    if p["limited"]:
        lines += ["", "Evidence is limited.", "", literal(p["limited"])]
    behaviours = [f"{b['name']}: {b['detail']}" for b in p.get("behaviours", [])]
    for title, items in [
        ("Observed behaviour", behaviours),
        ("Findings", p["findings"]),
        ("Recommended actions", p["mitigations"]),
        ("Model suggestions (unverified)", p.get("model_advice", [])),
        *p["iocs"].items(),
    ]:
        if items:
            lines += ["", "## " + title.replace("_", " ").capitalize(), "", *map(literal, items)]
    lines += ["", f"## MITRE ATT&CK (version {p.get('attack_version', '')})"]
    for t in p["techniques"]:
        lines += [
            "",
            f"[{t['id']}]({t['url']}) {t['name']} ({t['tactic']})",
            "",
            literal(" | ".join(t["evidence"])),
        ]
        for action in p.get("actions_by_technique", {}).get(t["id"], []):
            lines.append(literal("- " + action))
    return "\n".join(lines)
