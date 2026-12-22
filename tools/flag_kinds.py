"""The unsupported statements in the first answers of a model, sorted by kind.

    python tools/flag_kinds.py results/<folder> [results/<folder> ...] [--name label]

Each folder is the output of tools/run_evaluation.py. For every model method the tool takes the first
answer of each report (before the repair round), runs the evidence check on it and sorts the flags:

    technique ID outside the list    an ID that the prompt did not offer, also one in a form that ATT&CK does not use ("T1056.1")
    technique ID, unsupported        an offered ID that the evidence does not support (cannot occur by design)
    offered technique with its name  an offered ID followed by the name of the technique ("T1486 - Data Encrypted for Impact");
                                     the check compares the whole text with the list, so this flag is a false alarm of the form
    behaviour in words               a behaviour named in the text without its evidence
    threat type                      a type without two points of evidence
    family name                      a family that the report does not name
    copied with our note             a line of the prompt copied with the note that Agent 3 adds, e.g. "[read, write]"
    other text from the prompt       other text copied from the prompt that is no indicator, such as the name of a technique
    indicator not in the evidence    everything else: an address, path or key that is not in the evidence as written

The check is run a second time after the notes of the prompt have been removed from the indicators
of the saved answer. For a run made before the parser removed these notes (20 December 2026) the two
counts differ, and the difference is what the removal avoids; for later runs they are equal.

Output: results/flag-kinds-<time>[-name]/ with manifest.json, kinds.csv, flags.csv (one line for every flag, for reading
by hand) and summary.md.
"""

import argparse
import glob
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, manifest, write_csv, write_json  # noqa: E402

KINDS = (
    "technique ID outside the list", "technique ID, unsupported", "offered technique with its name", "behaviour in words", "threat type",
    "family name", "copied with our note", "other text from the prompt", "indicator not in the evidence",
)  # fmt: skip


def kind_of(flag, prompt, allowed):
    from agent_four.parse import indicator

    if re.fullmatch(r"T\d{4}(?:\.\d+)?", flag):
        return "technique ID, unsupported" if flag in allowed else "technique ID outside the list"
    named = re.match(r"(T\d{4}(?:\.\d{3})?)\s*[-:\u2013(]\s*\S", flag)
    if named:
        return "offered technique with its name" if named.group(1) in allowed else "technique ID outside the list"
    if flag.startswith("unsupported claim"):
        return "behaviour in words"
    if flag.startswith("unsupported classification"):
        return "threat type"
    if flag.startswith("unsupported family"):
        return "family name"
    if flag in prompt:
        return "copied with our note" if indicator(flag) != flag else "other text from the prompt"
    return "indicator not in the evidence"


def first_answers(folder):
    """[(run, first answer as saved, the same without the notes of the prompt)] for the answers of a model."""
    from agent_four.parse import indicator

    out = []
    for path in sorted(glob.glob(glob.escape(str(folder)) + "/*.json")):
        run = json.loads(Path(path).read_text())
        e = run["evaluation"]
        if e["fell_back"]:
            continue
        first = (e.get("repair") or {}).get("first_answer") or run["model_output"]
        clean = dict(first, iocs=list(dict.fromkeys(indicator(str(x)) for x in first.get("iocs", []))))
        out.append((run, first, clean))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folders", nargs="+")
    p.add_argument("--name", default="")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    from agent_five.evidence_check import check

    rows, every, examples = [], [], defaultdict(list)
    for name in args.folders:
        folder = Path(name)
        for method in sorted(x for x in (folder / "runs").iterdir() if x.is_dir() and x.name not in ("rules", "family")):
            answers = first_answers(method)
            if not answers:
                continue
            flags, reports, flagged, clean_flags, clean_flagged = Counter(), Counter(), 0, 0, 0
            for run, first, clean in answers:
                hidden = run["prompt_info"].get("family_names_hidden", True)
                prompt = run["prompt"].replace("\\\\", "\\").replace('\\"', '"').replace("\\u003c", "<")
                allowed = set(re.findall(r'"(T\d{4}(?:\.\d{3})?)"', run["prompt"].split("<data>")[0]))
                found = check(run["summary"], first, families_shown=not hidden)
                seen = set()
                for flag in found:
                    kind = kind_of(flag, prompt, allowed)
                    flags[kind] += 1
                    seen.add(kind)
                    examples[kind].append(flag[:120])
                    every.append(dict(folder=folder.name, method=method.name, sha256=run["sha256"], kind=kind, flag=flag))
                for kind in seen:
                    reports[kind] += 1
                flagged += bool(found)
                without = check(run["summary"], clean, families_shown=not hidden)
                clean_flags += len(without)
                clean_flagged += bool(without)
            row = dict(folder=folder.name, method=method.name, answers=len(answers), flagged_answers=flagged, flags=sum(flags.values()), flagged_without_notes=clean_flagged, flags_without_notes=clean_flags)
            for kind in KINDS:
                row[kind + ": flags"] = flags[kind]
                row[kind + ": answers"] = reports[kind]
            rows.append(row)
    if not rows:
        sys.exit("No model answers found in these folders.")
    out = Path(args.out) / "-".join(x for x in ("flag-kinds", datetime.now().strftime("%Y%m%d-%H%M%S"), args.name) if x)
    out.mkdir(parents=True)
    text = ["# Unsupported statements in the first answers of the model, by kind", "", "Flags (answers with at least one such flag).", "", "| Run | Method | Answers | Flagged answers | Flags | Without our notes: flagged answers | flags | " + " | ".join(KINDS) + " |", "|---|---|---:|---:|---:|---:|---:|" + "---:|" * len(KINDS)]
    for r in rows:
        text.append(f"| {r['folder']} | {r['method']} | {r['answers']} | {r['flagged_answers']} | {r['flags']} | {r['flagged_without_notes']} | {r['flags_without_notes']} | " + " | ".join(f"{r[k + ': flags']} ({r[k + ': answers']})" for k in KINDS) + " |")
    text += ["", "The first answer of each report is used, before the repair round. The kinds are explained at the top of tools/flag_kinds.py.", "", "## Examples", ""]
    text += [f"- {kind}: " + "; ".join(f"`{x}`" for x in list(dict.fromkeys(examples[kind]))[:4]) for kind in KINDS if examples[kind]]
    write_csv(out / "kinds.csv", rows)
    write_csv(out / "flags.csv", every)
    write_json(out / "manifest.json", manifest(folders=[Path(f).name for f in args.folders]))
    (out / "summary.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    print("\n".join(text))
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
