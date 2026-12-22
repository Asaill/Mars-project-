"""How much do the results depend on the chosen parameter values?

    python tools/sensitivity.py --set dev

Each parameter is changed on its own while the others keep their defaults, and the whole set is
run again with the rules (no model is needed). For every value the tool records:

  - how many labelled reports get the right threat type, how many a wrong specific type;
  - the size of the summary and of the evidence block, and how many reports had to be trimmed;
  - how many signature marks are still found in the summary ("evidence kept", see spot_check.py);
  - for a pattern threshold: in how many reports the pattern fires.

Output: results/sensitivity-<set>-<time>/ with sensitivity.csv, summary.md and manifest.json.
"""

import argparse
import os
import statistics
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, write_csv, write_json  # noqa: E402
from tools.run_evaluation import load, samples  # noqa: E402
from tools.spot_check import MARK_KINDS, marks, squeeze  # noqa: E402

SETTINGS = {
    "TOP_API_CALLS": [10, 20, 30, 50, 100],
    "MAX_LIST_ITEMS": [10, 20, 30, 50, 100],
    "PROMPT_TOKEN_BUDGET": [1000, 2000, 3000, 4000, 6000],
}
THRESHOLDS = {  # name in patterns.json -> (values, the behaviour it controls)
    "mass_rename_files": ([5, 10, 20, 50], "Mass file rename"),
    "ransom_note_folders": ([2, 3, 5], "Ransom note dropped"),
    "key_state_polls": ([10, 30, 100], "Key state polling"),
    "process_listing_calls": ([3, 10, 30], "Process listing"),
    "long_sleep_seconds": ([30, 120, 600], "Long sleep"),
    "many_destinations": ([5, 20, 50], "Many destinations"),
    "repeated_self_copies": ([2, 3, 5], "Repeated self-copy"),
}
POINTS = [3, 4, 5]  # points a specific threat type needs


def one_pass(chosen, behaviour=None):
    """Run every report with the settings as they are now and return the measurements."""
    from agent_five.evidence_check import corpus
    from agent_five.techniques import FAMILY_SIGNATURES
    from agent_five.threat_rules import LABELS, rules
    from agent_three import prompt
    from agent_two.preprocess import preprocess

    right = wrong = labelled = fires = trimmed_reports = behaviours_cut = 0
    sizes, tokens, covered, kept, trimmed_items = [], [], [], [], []
    for sha, path, plan in chosen:
        raw = load(path)
        s = preprocess(raw)
        label = LABELS.get(plan.get("category", ""), plan.get("category", ""))
        answer = rules(s)["threat_type"]
        if label:
            labelled += 1
            right += answer == label
            wrong += answer != label and answer not in ("Trojan", "Unknown", "Benign")
        _, info = prompt.build(s)
        sizes.append(s["stats"]["summary_bytes"])
        tokens.append(info["data_tokens"])
        trimmed_reports += bool(info["trimmed"])
        trimmed_items.append(sum(info["trimmed"].values()))
        behaviours_cut += "behaviours" in info["trimmed"] or "everything" in info["trimmed"]
        if s["stats"]["calls_after_noise"]:
            covered.append(100 * s["stats"]["calls_in_summary"] / s["stats"]["calls_after_noise"])
        found = [m for m in marks(raw, FAMILY_SIGNATURES) if m[1] in MARK_KINDS]
        if found:
            text = squeeze(corpus(s))
            kept.append(100 * sum(squeeze(m[2]) in text for m in found) / len(found))
        fires += behaviour is not None and any(b["name"] == behaviour for b in s["behaviours"])
    return {
        "labelled": labelled,
        "correct": right,
        "wrong_specific_type": wrong,
        "mean_summary_bytes": round(statistics.mean(sizes)),
        "largest_summary_bytes": max(sizes),
        "mean_evidence_tokens": round(statistics.mean(tokens)),
        "reports_trimmed": trimmed_reports,
        "mean_items_trimmed": round(statistics.mean(trimmed_items), 1),
        "reports_with_behaviours_trimmed": behaviours_cut,
        "calls_covered_by_top_names_percent": round(statistics.mean(covered), 1),
        "marks_kept_median_percent": round(statistics.median(kept), 1),
        "marks_kept_mean_percent": round(statistics.mean(kept), 1),
        "reports_where_pattern_fires": fires if behaviour else "",
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--set", choices=("dev", "final", "stored", "demo"), default="dev")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    load_env()
    from agent_five import threat_rules
    from agent_two import behaviours, network
    from app import config

    chosen = samples(args.set)
    rows = []

    def record(parameter, value, default, behaviour=None):
        row = {"parameter": parameter, "value": value, "is_default": int(value == default), **one_pass(chosen, behaviour)}
        rows.append(row)
        print(f"{parameter}={value}: {row['correct']}/{row['labelled']} correct, {row['mean_evidence_tokens']} tokens, marks kept {row['marks_kept_mean_percent']}%" + (f", fires in {row['reports_where_pattern_fires']}" if behaviour else ""), flush=True)

    for name, values in SETTINGS.items():
        for value in values:
            os.environ[name] = str(value)
            record(name, value, config.SETTINGS[name][0])
        os.environ.pop(name)

    for name, (values, behaviour) in THRESHOLDS.items():
        default = behaviours.LIMITS[name]
        for value in values:
            behaviours.LIMITS[name] = network.P["limits"][name] = value
            record(name, value, default, behaviour)
        behaviours.LIMITS[name] = network.P["limits"][name] = default

    specific = [k for k in threat_rules.TYPES if k != "Trojan"]
    defaults = {k: threat_rules.TYPES[k]["needs"]["points"] for k in specific}
    for value in POINTS:
        for k in specific:
            threat_rules.TYPES[k]["needs"]["points"] = value
        record("points_needed_by_a_specific_type", value, 4)
    for k in specific:
        threat_rules.TYPES[k]["needs"]["points"] = defaults[k]

    out = Path(args.out) / f"sensitivity-{args.set}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    out.mkdir(parents=True)
    write_csv(out / "sensitivity.csv", rows)
    lines = [f"# Parameter sensitivity: set '{args.set}' ({len(chosen)} reports, rules only)", "", "One parameter is changed at a time; * marks the default.", ""]
    head = ["Value", "Correct", "Wrong specific type", "Mean summary bytes", "Mean evidence tokens", "Reports trimmed", "Behaviours trimmed", "Top names cover %", "Marks kept (mean %)", "Pattern fires in"]
    for parameter in dict.fromkeys(r["parameter"] for r in rows):
        lines += [f"## {parameter}", "", "| " + " | ".join(head) + " |", "|" + "---:|" * len(head)]
        for r in (r for r in rows if r["parameter"] == parameter):
            lines.append(
                f"| {r['value']}{'*' if r['is_default'] else ''} | {r['correct']}/{r['labelled']} | {r['wrong_specific_type']} | {r['mean_summary_bytes']} | {r['mean_evidence_tokens']} | "
                f"{r['reports_trimmed']} | {r['reports_with_behaviours_trimmed']} | {r['calls_covered_by_top_names_percent']} | {r['marks_kept_mean_percent']} | {r['reports_where_pattern_fires']} |"
            )
        lines.append("")
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    write_json(out / "manifest.json", manifest(set=args.set, reports=len(chosen)))
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
