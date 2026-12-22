"""Check the labels of a set against what the reports themselves say.

    python tools/label_audit.py --set dev

The label of a report in the sample plan is a threat type derived from one family name. This tool
compares that label with the other family names in the same report (the AVClass label, CAPE's
detection, and the family YARA rules that matched the sample, its memory or its payloads), and
with the behaviour that MARS found. It answers two questions about every miss of the evaluation:

  - Do the sources of the label agree with each other?  If the YARA rules name a family of another
    type than the plan does, the label itself is doubtful.
  - Does the trace contain any behaviour of the labelled type?  If the scored table gives the
    labelled type no point at all, no analysis of this trace could have found it.

Output: results/label-audit-<set>-<time>/ with label_audit.csv, summary.md and manifest.json.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, write_csv, write_json  # noqa: E402
from tools.run_evaluation import load, samples  # noqa: E402


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--set", choices=("dev", "final", "stored"), default="dev")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    load_env()
    from agent_five.categories import FAM
    from agent_five.threat_rules import LABELS, rules, scores
    from agent_two.preprocess import preprocess

    kind_of = lambda family: LABELS.get(FAM.get(str(family).strip().lower(), ""), FAM.get(str(family).strip().lower(), ""))
    rows = []
    chosen = [c for c in samples(args.set) if c[2].get("category")]
    for n, (sha, path, plan) in enumerate(chosen, 1):
        raw = load(path)
        s = preprocess(raw)
        label = LABELS.get(plan["category"], plan["category"])
        table = scores(s)
        answer = rules(s)["threat_type"]
        avclass = raw.get("avclass_detection") if isinstance(raw.get("avclass_detection"), str) else ""
        detections = sorted({d.get("family") for d in raw.get("detections") or [] if isinstance(d, dict) and isinstance(d.get("family"), str)})
        yara = sorted({h["rule"] for h in s["cape_yara"] if h["family"]})
        other_types = sorted({kind_of(f) for f in [avclass, *detections, *yara]} - {"", label})
        rows.append(dict(
            sha256=sha, label=label, plan_family=plan.get("family", ""), avclass=avclass, cape_detection=", ".join(detections), yara_families=", ".join(yara),
            sources_name_another_type=", ".join(other_types), rules_answer=answer, correct=int(answer == label),
            points_for_label=table[label]["points"], points_needed=table[label]["needs"]["points"],
            evidence_for_label="; ".join(r["why"] for r in table[label]["reasons"]),
            calls_after_noise=s["stats"]["calls_after_noise"], behaviours=len(s["behaviours"]),
        ))  # fmt: skip
        print(f"\r{n}/{len(chosen)}", end="", flush=True)
    print()

    missed = [r for r in rows if not r["correct"]]
    doubtful = [r for r in missed if r["sources_name_another_type"]]
    silent = [r for r in missed if r["points_for_label"] == 0]
    partial = [r for r in missed if 0 < r["points_for_label"] and not r["sources_name_another_type"]]
    both = [r for r in missed if r["sources_name_another_type"] and r["points_for_label"] == 0]
    lines = [
        f"# Label audit: set '{args.set}' ({len(rows)} labelled reports)",
        "",
        f"The rules give the labelled type for {len(rows) - len(missed)} reports and another answer for {len(missed)}. Of those {len(missed)}:",
        "",
        f"- {len(doubtful)}: another source in the same report (AVClass, CAPE detection or a family YARA rule) names a family of a different type than the label;",
        f"- {len(silent)}: the trace gives the labelled type no point at all, so it contains none of the behaviour the rules look for ({len(both)} of them are also in the group above);",
        f"- {len(partial)}: the trace has some evidence for the labelled type but less than the rules require, and no source contradicts the label.",
        "",
        "| Label | Reports | Correct | Label doubtful | No behaviour of the type | Some evidence, not enough |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for label in dict.fromkeys(r["label"] for r in rows):
        group = [r for r in rows if r["label"] == label]
        lines.append(f"| {label} | {len(group)} | {sum(r['correct'] for r in group)} | {sum(r in doubtful for r in group)} | {sum(r in silent for r in group)} | {sum(r in partial for r in group)} |")
    lines += ["", "Reports that were missed", "", "| Report | Label (plan family) | Rules answer | Points for the label | Other sources name | YARA families |", "|---|---|---|---:|---|---|"]
    for r in missed:
        lines.append(f"| {r['sha256'][:10]} | {r['label']} ({r['plan_family']}) | {r['rules_answer']} | {r['points_for_label']}/{r['points_needed']} | {r['sources_name_another_type'] or '-'} | {r['yara_families'] or '-'} |")
    lines += ["", "A doubtful label does not prove that the rules are right; it shows that the 'ground truth' of this set is one family name and not a reviewed analysis."]
    text = "\n".join(lines) + "\n"
    out = Path(args.out) / f"label-audit-{args.set}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    out.mkdir(parents=True)
    write_csv(out / "label_audit.csv", rows)
    (out / "summary.md").write_text(text, encoding="utf-8")
    write_json(out / "manifest.json", manifest(set=args.set, reports=len(rows), answers=dict(Counter(r["rules_answer"] for r in rows))))
    print(text)
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
