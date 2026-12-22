"""YARA evidence: the hits CAPE already recorded, and a small rule set of our own.

CAPE scans the sample, its memory dumps, its extracted payloads and its dropped files. Those hits are
read from the report. Our own rules (rules.yar) scan the text of the summary and need yara-python.
Their matches are supporting information for the analyst; they do not decide techniques.
"""

from pathlib import Path

# CAPE rule names that describe a technique. Every other CAPE rule name is a malware family.
GENERIC = {
    "shellcode_patterns", "shellcode_get_eip", "shellcode_stack_strings", "embedded_pe", "embedded_win_api",
    "upx", "enigmastub", "heavensgate", "vmdetect", "xorstringsnet", "confuserex", "themida", "vmprotect",
}  # fmt: skip


def cape_yara(raw):
    """Rules that CAPE matched, with the place where each one matched."""
    places = [("sample", [(raw.get("target") or {}).get("file") or {}])]
    cape = raw.get("CAPE") if isinstance(raw.get("CAPE"), dict) else {}
    places += [("extracted payload", cape.get("payloads") or []), ("process memory", raw.get("procdump") or [])]
    places += [("dropped file", raw.get("dropped") or [])]
    hits = {}
    for where, items in places:
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            for field in ("cape_yara", "yara"):
                for rule in item.get(field) or []:
                    name = str(rule.get("name") or "") if isinstance(rule, dict) else ""
                    if name:
                        family = field == "cape_yara" and name.lower() not in GENERIC
                        hits.setdefault((name, where), {"rule": name, "where": where, "family": family})
    return sorted(hits.values(), key=lambda h: (h["where"], h["rule"]))


def summary_text(summary):
    """The summary as text for our rules: one line per item, the kind and the actions in front."""
    lines = [f"file {','.join(summary['file_actions'].get(f, ['observed']))}: {f}" for f in summary["files"]]
    lines += [f"registry {','.join(summary['registry_actions'].get(k, ['observed']))}: {k}" for k in summary["registry_keys"]]
    lines += ["command: " + c for c in summary["commands"]]
    lines += ["signature: " + g["name"] for g in summary["signatures"]]
    return "\n".join(lines) + "\n"


_rules = None


def yara_matches(summary):
    """Names of our own rules that match the summary text. Without yara-python the list is empty."""
    global _rules
    try:
        import yara
    except ImportError:
        return []
    if _rules is None:
        _rules = yara.compile(filepath=str(Path(__file__).parent / "rules.yar"))
    return sorted(m.rule for m in _rules.match(data=summary_text(summary)))
