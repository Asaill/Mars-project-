"""How much evidence survives the preprocessing? ("evidence kept")

    python tools/spot_check.py --set dev            every development report
    python tools/spot_check.py --set stored --sample 20

Agent 2 turns a report of several megabytes into a summary of a few kilobytes. This tool measures
what is lost on the way, with two checks that need no human judgement:

  1. Signature marks. CAPE attaches the file, registry key, address, command and so on that made a
     signature fire. Each such value is looked up in the summary. A mark that is missing means the
     analyst and the model cannot see what the signature was about.
  2. Watched calls. Each security-relevant API call that Agent 2 reads carries a value (a path, a
     key, a host, a command line). Each value is looked up in the summary in the same way.

With --sample N it also writes N removed calls per report, chosen at random with a fixed seed, to
removed_calls_sample.csv. A person can read that file to confirm that the noise filter removes
nothing that matters; the last column is left empty for their verdict.

Output: results/evidence-kept-<set>-<time>/ with evidence_kept.csv, lost_marks.csv, summary.md, manifest.json.
"""

import argparse
import random
import re
import statistics
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, share, write_csv, write_json  # noqa: E402
from tools.run_evaluation import load, samples  # noqa: E402

# Marks that name something an analyst can act on. CAPE also attaches "process" marks (the name
# and number of a running process); they identify a moment of the run, not an object, and are
# counted apart.
MARK_KINDS = ("file", "regkey", "url", "domain", "ip", "command", "service", "mutex", "binary", "service_path", "task")
OTHER_KINDS = ("process",)
EVENT_VALUES = ("path", "key", "host", "ip", "url", "command", "service")
squeeze = lambda text: re.sub(r"\s+", " ", str(text)).strip().lower()


def marks(raw, skip):
    """(signature, kind, value) for every mark of a kind that names a concrete object."""
    out = []
    for g in raw.get("signatures") or []:
        if not isinstance(g, dict) or g.get("name") in skip:
            continue
        for item in g.get("data") or []:
            if isinstance(item, dict):
                out += [(g["name"], kind, value.strip()) for kind, value in item.items() if kind in MARK_KINDS + OTHER_KINDS and isinstance(value, str) and len(value.strip()) >= 4]
    return list(dict.fromkeys(out))


def check_report(raw, sample, rng):
    from agent_five.evidence_check import corpus
    from agent_five.techniques import FAMILY_SIGNATURES
    from agent_two.calls import NOISE, SANDBOX_EVENTS, arguments, walk
    from agent_two.preprocess import preprocess

    summary = preprocess(raw)
    text = squeeze(corpus(summary))
    present = lambda value: squeeze(value) in text

    found = marks(raw, FAMILY_SIGNATURES)
    lost_marks = [m for m in found if not present(m[2])]
    indicators = [m for m in found if m[1] in MARK_KINDS]

    kept, _, _, _ = walk(raw["behavior"].get("processes") or [])
    values = list(dict.fromkeys((e["api"], field, str(e[field])) for p in kept for e in p.events for field in EVENT_VALUES if e.get(field) and len(str(e[field])) >= 4))
    lost_values = [v for v in values if not present(v[2])]

    removed = []
    if sample:
        pool = [
            (p.get("process_name", ""), c.get("api", ""), NOISE.get(c.get("api"), "sandbox events"), next(iter(arguments(c).items()), ("", "")))
            for p in raw["behavior"].get("processes") or []
            if isinstance(p, dict)
            for c in p.get("calls") or []
            if c.get("api") in NOISE or c.get("api") in SANDBOX_EVENTS
        ]
        removed = rng.sample(pool, min(sample, len(pool)))
    return summary, found, lost_marks, values, lost_values, removed, indicators


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--set", choices=("dev", "final", "stored", "demo"), default="dev")
    p.add_argument("--sample", type=int, default=0, help="removed calls to list per report")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    load_env()
    rng = random.Random(args.seed)
    rows, lost, sampled = [], [], []
    by_kind, lost_by_kind = Counter(), Counter()
    chosen = samples(args.set)
    for n, (sha, path, plan) in enumerate(chosen, 1):
        summary, found, lost_marks, values, lost_values, removed, indicators = check_report(load(path), args.sample, rng)
        lost_indicators = [m for m in lost_marks if m[1] in MARK_KINDS]
        by_kind.update(kind for _, kind, _ in found)
        lost_by_kind.update(kind for _, kind, _ in lost_marks)
        rows.append(dict(
            sha256=sha, label=plan.get("category", ""), marks=len(indicators), marks_kept=len(indicators) - len(lost_indicators),
            call_values=len(values), call_values_kept=len(values) - len(lost_values),
            files_seen=summary["stats"]["files_seen"], files_kept=summary["stats"]["files_kept"],
            registry_keys_seen=summary["stats"]["registry_keys_seen"], registry_keys_kept=summary["stats"]["registry_keys_kept"],
            reduction_percent=summary["stats"]["reduction_percent"],
        ))  # fmt: skip
        lost += [dict(sha256=sha, source="signature mark", signature=name, kind=kind, value=value[:300]) for name, kind, value in lost_marks]
        lost += [dict(sha256=sha, source="watched call", signature=api, kind=field, value=value[:300]) for api, field, value in lost_values]
        sampled += [dict(sha256=sha, process=proc, api=api, removed_by=group, first_argument=f"{arg[0]}={arg[1]}"[:200], security_relevant="") for proc, api, group, arg in removed]
        print(f"\r{n}/{len(chosen)}", end="", flush=True)
    print()

    total = lambda key: sum(r[key] for r in rows)
    percent = lambda r, a, b: 100 * r[a] / r[b]
    with_marks = [r for r in rows if r["marks"]]
    with_values = [r for r in rows if r["call_values"]]

    def per_report(group, kept, total):
        if not group:
            return "no report has such values"
        values = [percent(r, kept, total) for r in group]
        return f"median {statistics.median(values):.1f}%, lowest {min(values):.1f}% ({len(group)} reports have such values)"

    lines = [
        f"# Evidence kept by the preprocessing: set '{args.set}' ({len(rows)} reports)",
        "",
        "Signature marks (files, registry keys, addresses, URLs, domains, commands, services, tasks)",
        "",
        f"- All reports together: {share(total('marks_kept'), total('marks'))}",
        f"- Per report: {per_report(with_marks, 'marks_kept', 'marks')}",
        f"- Reports in which every mark was kept: {sum(r['marks'] == r['marks_kept'] for r in with_marks)} of {len(with_marks)}",
        "",
        "Values of watched API calls (paths, keys, hosts, commands, services)",
        "",
        f"- All reports together: {share(total('call_values_kept'), total('call_values'))}",
        f"- Per report: {per_report(with_values, 'call_values_kept', 'call_values')}",
        f"- Reports in which every value was kept: {sum(r['call_values'] == r['call_values_kept'] for r in with_values)} of {len(with_values)}",
        "",
        f"Lists: {total('files_kept')} of {total('files_seen')} file paths and {total('registry_keys_kept')} of {total('registry_keys_seen')} registry keys are listed.",
        "",
        "| Kind of mark | Marks | Kept | Kept % |",
        "|---|---:|---:|---:|",
    ]
    for kind, count in by_kind.most_common():
        kept = count - lost_by_kind[kind]
        lines.append(f"| {kind} | {count} | {kept} | {100 * kept / count:.1f} |")
    lines += [
        "",
        "A value counts as kept when it occurs anywhere in the summary (a list, a behaviour, a signature mark or a command line); spacing and letter case are ignored.",
        "The totals over all reports are dominated by the few reports that touch thousands of objects (a scan of many addresses, a mass rename): the summary keeps the count and a few examples of those, not every item. The per-report figures show the usual case.",
        "'process' marks name a running process and its number; they are shown in the table but are not part of the figures above.",
        "The lost values are listed in lost_marks.csv.",
    ]
    if args.sample:
        lines += ["", f"{len(sampled)} removed calls were sampled at random (seed {args.seed}) into removed_calls_sample.csv for a manual check."]
    text = "\n".join(lines) + "\n"

    out = Path(args.out) / f"evidence-kept-{args.set}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    out.mkdir(parents=True)
    write_csv(out / "evidence_kept.csv", rows)
    if lost:
        write_csv(out / "lost_marks.csv", lost)
    if sampled:
        write_csv(out / "removed_calls_sample.csv", sampled)
    (out / "summary.md").write_text(text, encoding="utf-8")
    write_json(out / "manifest.json", manifest(set=args.set, reports=len(rows), seed=args.seed, sample_per_report=args.sample))
    print(text)
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
