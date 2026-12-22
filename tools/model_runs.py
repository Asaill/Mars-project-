"""One table over several evaluation runs with a model: answers, flags, threat type, time and tokens.

    python tools/model_runs.py results/<folder> results/<folder> ... [--name label]

Each folder is the output of tools/run_evaluation.py. Every model method of every folder becomes one
line. Runs of the same method with the same settings and the same code (the fingerprint in the manifest)
are also compared report by report (repeats).

Output: results/model-runs-<time>[-name]/ with manifest.json, runs.csv and summary.md.
"""

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, manifest, read_csv, wilson, write_csv, write_json  # noqa: E402

GENERIC = ("Trojan", "Unknown", "Benign")
SHOWN = ("PROMPT_VERSION", "LLM_REPAIR", "HIDE_FAMILY_NAMES", "LLM_TEMPERATURE", "PROMPT_TOKEN_BUDGET", "LLM_MAX_TOKENS", "LLM_ATTEMPTS")


def number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def line(folder, method, rows, settings):
    ok = [r for r in rows if not r["error"]]
    labelled = [r for r in ok if r["label"]]
    answered = [r for r in ok if r["fell_back"] == "0"]
    first_flags = lambda r: number(r["flags_before_repair"]) if r["repaired"] == "1" else number(r["unsupported"])
    own = [r for r in labelled if r["fell_back"] == "0"]
    hits = sum(r["match"] == "1" for r in labelled)
    generic = sum(r["threat_type"] in GENERIC for r in labelled)
    seconds = [number(r["seconds"]) for r in ok]
    low, high = wilson(hits, len(labelled)) if labelled else (0, 0)
    return dict(
        folder=folder.name,
        method=method,
        prompt_version=rows[0]["prompt_version"] or settings.get("PROMPT_VERSION", ""),
        repair=settings.get("LLM_REPAIR", ""),
        family_names_hidden=settings.get("HIDE_FAMILY_NAMES", ""),
        reports=len(ok),
        answered_by_model=len(answered),
        rules_used_instead=len(ok) - len(answered),
        reports_with_failed_attempt=sum(number(r["retries"]) > 0 for r in ok),
        failed_attempts=int(sum(number(r["retries"]) for r in answered) + sum(number(r["retries"]) + 1 for r in ok if r["fell_back"] == "1")),
        flagged_first_answer=sum(first_flags(r) > 0 for r in answered),
        flagged_after_repair=sum(number(r["unsupported"]) > 0 for r in answered),
        repair_rounds=sum(r["repaired"] == "1" for r in answered),
        labelled=len(labelled),
        model_type_correct=sum(r["model_threat_type"] == r["label"] for r in own),
        model_type_generic=sum(r["model_threat_type"] in GENERIC for r in own),
        model_answers_labelled=len(own),
        shown_correct=hits,
        shown_correct_low=low,
        shown_correct_high=high,
        shown_generic=generic,
        shown_wrong=len(labelled) - hits - generic,
        mean_seconds=round(statistics.mean(seconds), 2) if seconds else "",
        median_seconds=round(statistics.median(seconds), 2) if seconds else "",
        longest_seconds=round(max(seconds), 2) if seconds else "",
        model_share_of_time=round(100 * sum(number(r["model_seconds"]) for r in ok) / sum(seconds), 1) if seconds and sum(seconds) else "",
        mean_prompt_tokens=round(statistics.mean(number(r["prompt_tokens"]) for r in ok)) if ok else "",
        mean_reply_tokens=round(statistics.mean(number(r["response_tokens"]) for r in ok)) if ok else "",
        evidence_tokens_mean=round(statistics.mean(number(r["evidence_tokens"]) for r in ok)) if ok else "",
        evidence_tokens_max=round(max(number(r["evidence_tokens"]) for r in ok)) if ok else "",
        reports_trimmed=sum(number(r["items_trimmed"]) > 0 for r in ok),
    )


def repeats(groups):
    """For runs with the same method, settings and code: how often the answers to one report agree."""
    out = []
    for key, runs in groups.items():
        if len(runs) < 2:
            continue
        shown, own, hits = defaultdict(list), defaultdict(list), []
        for folder, rows in runs:
            labelled = [r for r in rows if r["label"] and not r["error"]]
            hits.append(sum(r["match"] == "1" for r in labelled))
            for r in labelled:
                shown[r["sha256"]].append(r["threat_type"])
                own[r["sha256"]].append(r["model_threat_type"] if r["fell_back"] == "0" else "(rules)")
        full = [s for s in shown if len(shown[s]) == len(runs)]
        out.append(dict(
            method=key[0], settings=key[1], runs=len(runs), reports=len(full),
            correct_per_run=" ".join(map(str, hits)),
            same_shown_type_in_all_runs=sum(len(set(shown[s])) == 1 for s in full),
            same_model_type_in_all_runs=sum(len(set(own[s])) == 1 for s in full),
            most_types_for_one_report=max((len(set(own[s])) for s in full), default=0),
            folders=" ".join(f.name for f, _ in runs),
        ))  # fmt: skip
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folders", nargs="+")
    p.add_argument("--name", default="")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    lines, groups = [], defaultdict(list)
    for name in args.folders:
        folder = Path(name)
        record = json.loads((folder / "manifest.json").read_text())
        settings = record["settings"]
        by_method = defaultdict(list)
        for r in read_csv(folder / "evaluation.csv"):
            by_method[r["method"]].append(r)
        for method, rows in by_method.items():
            if method in ("rules", "family"):
                continue
            lines.append(line(folder, method, rows, settings))
            shown = {k: settings.get(k) for k in SHOWN}
            shown["PROMPT_VERSION"] = rows[0]["prompt_version"] or shown["PROMPT_VERSION"]
            shown["code"] = record.get("code_sha256", "")[:12]  # a run made with other code is no repeat
            groups[(method.split(" [")[0], json.dumps(shown, sort_keys=True))].append((folder, rows))
    if not lines:
        sys.exit("No model method found in these folders.")
    out = Path(args.out) / "-".join(x for x in ("model-runs", datetime.now().strftime("%Y%m%d-%H%M%S"), args.name) if x)
    out.mkdir(parents=True)
    again = repeats(groups)
    text = [
        "# Model runs",
        "",
        "| Run | Method | Prompt | Repair | Names hidden | Reports | Model answered | Rules instead | Failed attempts | Flagged: first answer | Flagged: after repair | Model's own type correct | Shown type correct | No specific type | Wrong type | Mean s | Longest s | Model share of time | Prompt tokens | Reply tokens |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in lines:
        text.append(
            f"| {r['folder']} | {r['method']} | {r['prompt_version']} | {r['repair']} | {r['family_names_hidden']} | {r['reports']} | {r['answered_by_model']} | {r['rules_used_instead']} | {r['failed_attempts']} "
            f"| {r['flagged_first_answer']} | {r['flagged_after_repair']} | {r['model_type_correct']}/{r['model_answers_labelled']} | {r['shown_correct']}/{r['labelled']} ({r['shown_correct_low']}-{r['shown_correct_high']}%) "
            f"| {r['shown_generic']} | {r['shown_wrong']} | {r['mean_seconds']} | {r['longest_seconds']} | {r['model_share_of_time']}% | {r['mean_prompt_tokens']} | {r['mean_reply_tokens']} |"
        )
    text += [
        "",
        "Failed attempts: replies that were not valid JSON with the six keys; the call is repeated, and after the last attempt the rules answer.",
        "Flagged: reports whose model answer holds at least one statement that the evidence check does not find in the evidence, before and after the repair round.",
        "Model's own type: the threat type in the model's answer. Shown type: the type in the report after Agent 5. Both are compared with the label of the development plan; reports without a label are left out.",
        "Tokens are the sums over all calls of a report (failed attempts and the repair round included), as returned by the model server; the mean is taken over all reports, also those that ended with the rules.",
    ]
    if again:
        text += ["", "## Repeated runs", "", "| Method | Runs | Reports | Correct in each run | Same shown type in all runs | Same model type in all runs | Most different model types for one report |", "|---|---:|---:|---|---:|---:|---:|"]
        text += [f"| {r['method']} | {r['runs']} | {r['reports']} | {r['correct_per_run']} | {r['same_shown_type_in_all_runs']} | {r['same_model_type_in_all_runs']} | {r['most_types_for_one_report']} |" for r in again]
    write_csv(out / "runs.csv", lines)
    if again:
        write_csv(out / "repeats.csv", again)
    write_json(out / "manifest.json", manifest(folders=[Path(f).name for f in args.folders]))
    (out / "summary.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    print("\n".join(text))
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
