"""Tables for the report, made from saved results and from the tables in the code.

    python tools/make_tables.py results/<folder>     writes tables.md into that folder
    python tools/make_tables.py --docs               writes the reference tables in docs/ again

The reference tables are generated, never typed by hand, so that the documents cannot drift away
from the code: docs/configuration.md, docs/technique_mapping.md, docs/threat_type_rules.md,
docs/noise_filter.md and docs/claim_rules.md. tools/check_consistency.py fails when one of them is out of date.
"""

import json
import statistics
import sys
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, mcnemar, read_csv, wilson  # noqa: E402

GENERIC = ("Trojan", "Unknown", "Benign")
LABELLED = ("Ransomware", "InfoStealer", "RAT", "Loader/Dropper", "Worm/Botnet")


def table(head, rows, align=None):
    align = align or ["---"] + ["---:"] * (len(head) - 1)
    lines = ["| " + " | ".join(head) + " |", "|" + "|".join(align) + "|"]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in row) + " |" for row in rows]
    return "\n".join(lines)


# Results


def number(row, key):
    try:
        return float(row.get(key) or 0)
    except ValueError:
        return 0.0


def result_tables(folder):
    from agent_five.threat_rules import THREAT_TYPES

    folder = Path(folder)
    rows = [r for r in read_csv(folder / "evaluation.csv") if not r.get("error")]
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    methods = list(dict.fromkeys(r["method"] for r in rows))
    out = [
        f"# Result tables: {folder.name}",
        "",
        f"Set: {manifest['set']} ({manifest['reports']} reports). Run on {manifest['created_utc']} UTC. Code {manifest['code_sha256'][:12]}"
        + (f", commit {manifest['git_commit'][:10]}" if manifest.get("git_commit") else "") + ".",
        "",
        "## Threat type",
        "",
    ]  # fmt: skip
    overall, scored = [], {}
    for m in methods:
        group = [r for r in rows if r["method"] == m and r["label"]]
        hits = sum(r["match"] == "1" for r in group)
        generic = sum(r["threat_type"] in GENERIC for r in group)
        low, high = wilson(hits, len(group))
        scored[m] = {r["sha256"]: r["match"] == "1" for r in group}
        overall.append([m, len(group), hits, f"{100 * hits / len(group):.1f}" if group else "-", f"{low}-{high}", generic, len(group) - hits - generic])
    out += [table(["Method", "Labelled reports", "Correct", "Correct %", "95% CI", "No specific type", "Wrong specific type"], overall), ""]
    out += ["The confidence interval is the Wilson score interval. 'No specific type' counts the answers Trojan, Unknown and Benign.", ""]

    for m in methods:
        group = [r for r in rows if r["method"] == m and r["label"]]
        if not group:
            continue
        per_type = []
        for kind in LABELLED:
            tp = sum(r["label"] == kind and r["threat_type"] == kind for r in group)
            fp = sum(r["label"] != kind and r["threat_type"] == kind for r in group)
            fn = sum(r["label"] == kind and r["threat_type"] != kind for r in group)
            precision = tp / (tp + fp) if tp + fp else None
            recall = tp / (tp + fn) if tp + fn else None
            f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
            show = lambda v: "-" if v is None else f"{v:.2f}"
            per_type.append([kind, tp + fn, tp, fp, fn, show(precision), show(recall), show(f1)])
        out += [f"### {m}: by type", "", table(["Type", "Reports", "Correct", "Wrongly given", "Missed", "Precision", "Recall", "F1"], per_type), ""]
        matrix = {}
        for r in group:
            matrix.setdefault(r["label"], Counter())[r["threat_type"]] += 1
        out += [f"### {m}: confusion matrix (rows: label, columns: answer)", "", table(["Label", *THREAT_TYPES], [[k, *[matrix.get(k, Counter())[t] for t in THREAT_TYPES]] for k in LABELLED]), ""]

    for i, a in enumerate(methods):
        for b in methods[i + 1 :]:
            both = set(scored[a]) & set(scored[b])
            only_a = sum(scored[a][s] and not scored[b][s] for s in both)
            only_b = sum(scored[b][s] and not scored[a][s] for s in both)
            out.append(f"{a} against {b}: {only_a} report(s) only {a} got right, {only_b} only {b}; exact McNemar test p = {mcnemar(only_a, only_b):.4f} (n = {len(both)}).")
    out.append("")

    measured = [m for m in methods if any("seconds" in r and r["seconds"] != "" for r in rows if r["method"] == m)]
    if measured:
        cost = []
        for m in measured:
            group = [r for r in rows if r["method"] == m]
            seconds = [number(r, "seconds") for r in group]
            cost.append([
                m, len(group), f"{statistics.mean(seconds):.3f}", f"{statistics.median(seconds):.3f}", f"{max(seconds):.3f}",
                f"{statistics.mean(number(r, 'total_tokens') for r in group):.0f}", f"{sum(number(r, 'cost') for r in group):.4f}",
                sum(number(r, "unsupported") > 0 for r in group), int(sum(number(r, "fell_back") for r in group)), int(sum(number(r, "repaired") for r in group)),
            ])  # fmt: skip
        out += ["## Time, tokens and checks", "", table(["Method", "Reports", "Mean s", "Median s", "Longest s", "Mean tokens", "Total cost USD", "Reports with a flag", "Fell back", "Repair rounds"], cost), ""]
        stages = []
        for m in measured:
            group = [r for r in rows if r["method"] == m]
            stages.append([m, *[f"{statistics.mean(number(r, f'agent_{i}') for r in group):.4f}" for i in range(1, 7)]])
        out += ["Mean seconds per stage", "", table(["Method", "1 Intake", "2 Preprocessor", "3 Prompt", "4 Model", "5 Report", "6 Evaluation"], stages), ""]
        first = [r for r in rows if r["method"] == measured[0]]
        before, after = [number(r, "calls_before") for r in first], [number(r, "calls_after_noise") for r in first]
        reduction = [number(r, "reduction_percent") for r in first]
        out += [
            "## Preprocessing",
            "",
            table(
                ["Measure", "Total", "Median per report", "Smallest", "Largest"],
                [
                    ["API calls in the report", f"{sum(before):.0f}", f"{statistics.median(before):.0f}", f"{min(before):.0f}", f"{max(before):.0f}"],
                    ["API calls after the noise filter", f"{sum(after):.0f}", f"{statistics.median(after):.0f}", f"{min(after):.0f}", f"{max(after):.0f}"],
                    ["Size reduction %", "-", f"{statistics.median(reduction):.2f}", f"{min(reduction):.2f}", f"{max(reduction):.2f}"],
                    ["Behaviour patterns found", f"{sum(number(r, 'behaviours') for r in first):.0f}", f"{statistics.median(number(r, 'behaviours') for r in first):.0f}", f"{min(number(r, 'behaviours') for r in first):.0f}", f"{max(number(r, 'behaviours') for r in first):.0f}"],
                ],
            ),
            "",
        ]
    return "\n".join(out) + "\n"


# Reference tables made from the code


def configuration():
    from app import config

    rows = [[f"`{r['name']}`", f"`{r['default']}`" if r["default"] != "" else "(empty)", r["meaning"]] for r in config.describe()]
    return "\n".join([
        "# Settings",
        "",
        "Generated by `python tools/make_tables.py --docs` from `app/config.py`. Do not edit by hand.",
        "",
        f"MARS reads {len(rows)} settings from the environment (or from `.env`). Every one has a default, so the system starts without a `.env` file.",
        "",
        table(["Setting", "Default", "Meaning"], rows, ["---", "---", "---"]),
        "",
    ])  # fmt: skip


def cape_names():
    data = json.loads((ROOT / "agent_five" / "cape_signatures.json").read_text(encoding="utf-8"))
    return data["signatures"], data["commit"]


def expand(pattern, names):
    """The CAPE signatures that a pattern of the table stands for."""
    base = pattern.split("[")[0]
    return sorted(n for n in names if fnmatchcase(n, base))


def technique_mapping():
    from agent_five.techniques import ATTACK, ATTACK_VERSION, MITRE, TABLE, TECHNIQUES

    names, commit = cape_names()
    retired = ATTACK["retired"]
    current = lambda t: retired.get(t, t) if t in retired else t
    parent = lambda t: t.split(".")[0] if t else t
    lines = [
        "# ATT&CK technique mapping",
        "",
        "Generated by `python tools/make_tables.py --docs` from `agent_five/techniques.json`. Do not edit by hand.",
        "",
        f"- ATT&CK version: Enterprise {ATTACK_VERSION} (`agent_five/attack_v20_1.json`, the pinned copy).",
        f"- CAPE signature names: community repository, commit `{commit}` ({len(names)} signatures, `agent_five/cape_signatures.json`).",
        f"- Rule: {TABLE['rule']}",
        f"- MARS can report {len(TECHNIQUES)} techniques. A technique that is not in this table is never reported, whatever the model answers.",
        "",
        "## Evidence for each technique",
        "",
    ]
    show = lambda spec, level: "; ".join(
        [*(f"behaviour: {b}" for b in spec.get(level, {}).get("behaviours", [])), *(f"signature: `{g}`" for g in spec.get(level, {}).get("signatures", [])), *(f"YARA: `{y}`" for y in spec.get(level, {}).get("yara", []))]
    ) or "-"
    rows = [[i, MITRE[i]["name"], MITRE[i]["tactic"], show(spec, "strong"), show(spec, "weak")] for i, spec in TECHNIQUES.items()]
    lines += [table(["ID", "Technique", "Tactic", "Strong evidence (one is enough)", "Weak evidence (two from different sources)"], rows, ["---"] * 5), ""]
    lines += ["A signature written as `name[mark]` counts as strong only when CAPE attached a mark of that kind (for example the registry key).", ""]

    lines += ["## Signatures that are deliberately not used", ""]
    unused = [[i, ", ".join(f"`{g}`" for g in spec["not_used"]["signatures"]) or "-", spec["not_used"]["why"]] for i, spec in TECHNIQUES.items() if spec.get("not_used")]
    lines += [table(["Technique", "Signature", "Reason"], unused, ["---"] * 3), ""]

    # Comparison with the ATT&CK ids that CAPE itself declares for each signature.
    same, differ, undeclared, unknown = [], [], [], []
    for i, spec in TECHNIQUES.items():
        for level in ("strong", "weak"):
            for pattern in spec.get(level, {}).get("signatures", []):
                matched = expand(pattern, names)
                if not matched:
                    unknown.append(pattern)
                for name in matched:
                    declared = names[name]["ttps"]
                    updated = [current(t) for t in declared if current(t)]
                    row = [f"`{name}`", ", ".join(declared) or "-", i, level]
                    if not declared:
                        undeclared.append(row)
                    elif i in updated or parent(i) in {parent(t) for t in updated}:
                        same.append(row)
                    else:
                        differ.append(row)
    total = len(same) + len(differ) + len(undeclared)
    lines += [
        "## Comparison with the ATT&CK ids that CAPE declares",
        "",
        f"The table above uses {total} signature-to-technique pairs. CAPE's community signatures carry their own ATT&CK ids (`ttps`), many of them from older ATT&CK versions. After replacing retired ids by their current ones:",
        "",
        f"- {len(same)} pairs agree with CAPE (same technique, or the same parent technique);",
        f"- {len(differ)} pairs differ: MARS maps the signature to another technique than CAPE declares;",
        f"- {len(undeclared)} pairs have no ATT&CK id in CAPE at all.",
        "",
        "Pairs that differ. MARS follows what the signature observes, which its description states; CAPE's id is often a broader or an older one.",
        "",
        table(["Signature", "CAPE declares", "MARS maps to", "Strength"], differ, ["---"] * 4),
        "",
        "Pairs without an id in CAPE",
        "",
        table(["Signature", "CAPE declares", "MARS maps to", "Strength"], undeclared, ["---"] * 4),
        "",
    ]
    older = TABLE["older_cape_signatures"]
    lines += ["Names from an older CAPE build: " + ", ".join(f"`{n}`" for n in older["names"]) + ". " + older["why"], ""]
    unknown = sorted(set(unknown) - set(older["names"]))
    if unknown:
        lines += ["Patterns that match no known signature: " + ", ".join(f"`{p}`" for p in unknown), ""]
    return "\n".join(lines)


def threat_type_rules():
    from agent_five.threat_rules import TYPES

    lines = [
        "# Threat-type rules",
        "",
        "Generated by `python tools/make_tables.py --docs` from `agent_five/threat_rules.json`. Do not edit by hand.",
        "",
        "Each threat type has lines of evidence. A line that fires adds its points. A type is met when it has the points it needs, from at least the number of different evidence groups it needs. Among the specific types that are met, the one with the most points is chosen; Trojan is used when only its own requirement is met; Benign needs a trace with nothing suspicious; everything else is Unknown.",
        "Malware family names are not evidence: the family signatures of CAPE and family YARA rules are ignored here.",
        "",
    ]
    for kind, spec in TYPES.items():
        rows = [
            [line["points"], line["group"], "; ".join(line.get("behaviours", [])) + (f" (at least {line['times']} times)" if "times" in line else "") or "-",
             ", ".join(f"`{g}`" for g in line.get("signatures", [])) or "-", line["why"]]
            for line in spec["evidence"]
        ]  # fmt: skip
        lines += [f"## {kind}", "", f"Needs {spec['needs']['points']} points from at least {spec['needs']['groups']} groups.", "", table(["Points", "Group", "Behaviour patterns", "CAPE signatures", "Meaning"], rows, ["---:", "---", "---", "---", "---"]), ""]
    return "\n".join(lines)


def noise_filter():
    f = json.loads((ROOT / "agent_two" / "filters.json").read_text(encoding="utf-8"))
    lines = [
        "# Noise filter",
        "",
        "Generated by `python tools/make_tables.py --docs` from `agent_two/filters.json`. Do not edit by hand.",
        "",
        f["description"],
        "",
        "## API calls that are removed",
        "",
        table(["Group", "Calls", "API names"], [[g, len(a), ", ".join(f"`{x}`" for x in a)] for g, a in f["noise_calls"].items()], ["---", "---:", "---"]),
        "",
    ]
    for key, title in (("sandbox_events", "Sandbox events"), ("system_processes", "Windows background processes"), ("system_commands", "Commands of Windows itself"),
                       ("noise_files", "File paths"), ("noise_registry", "Registry keys"), ("noise_mutexes", "Mutexes"), ("trusted_domains", "Trusted domains")):  # fmt: skip
        block = f[key]
        items = next(v for k, v in block.items() if k != "why")
        lines += [f"## {title}", "", block["why"], "", ", ".join(f"`{x}`" for x in items), ""]
    return "\n".join(lines)


def claim_rules():
    c = json.loads((ROOT / "agent_five" / "claims.json").read_text(encoding="utf-8"))
    code = lambda items: ", ".join(f"`{x}`" for x in items)
    rows = []
    for claim in c["claims"]:
        support = [code(claim.get("techniques", [])), "; ".join(claim.get("behaviours", [])), code(claim.get("signatures", [])),
                   ("type " + ", ".join(claim["types"])) if claim.get("types") else "", ("summary has " + ", ".join(claim["lists"])) if claim.get("lists") else ""]  # fmt: skip
        rows.append([claim["name"], " / ".join(x for x in support if x) or "nothing: MARS has no rule that could confirm it", f"`{claim['words']}`"])
    return "\n".join([
        "# Claim rules of the evidence check",
        "",
        "Generated by `python tools/make_tables.py --docs` from `agent_five/claims.json`. Do not edit by hand.",
        "",
        c["description"],
        "",
        table(["Behaviour named in the text", "Evidence that supports it", "Words (regular expression)"], rows, ["---", "---", "---"]),
        "",
        "## Programs",
        "",
        c["utilities_description"],
        "",
        code(c["utilities"]),
        "",
    ])  # fmt: skip


DOCS = {
    "claim_rules.md": claim_rules,
    "configuration.md": configuration,
    "technique_mapping.md": technique_mapping,
    "threat_type_rules.md": threat_type_rules,
    "noise_filter.md": noise_filter,
}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--docs"]:
        (ROOT / "docs").mkdir(exist_ok=True)
        for name, make in DOCS.items():
            (ROOT / "docs" / name).write_text(make(), encoding="utf-8")
            print("wrote docs/" + name)
    elif len(argv) == 1 and (Path(argv[0]) / "evaluation.csv").exists():
        text = result_tables(argv[0])
        (Path(argv[0]) / "tables.md").write_text(text, encoding="utf-8")
        print(text)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
