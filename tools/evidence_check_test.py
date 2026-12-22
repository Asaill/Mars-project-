"""Measure the evidence check on statements whose truth is known.

    python tools/evidence_check_test.py [--name LABEL] [--out FOLDER]

Three sets of statements are used.

  A. Indicator statements, generated from the development reports (several hundred, seed fixed).
     The truth is taken from the FULL sandbox report, not from the summary:
       - "shown to the model": an indicator of the report that is also in the evidence summary.
         A model may quote it, so a flag on it is a false alarm;
       - "in the report, not shown": an indicator of the report that the preprocessing left out
         of the summary. The model never saw it, so the check cannot know it and flags it. These
         are counted on their own: they are neither a detection nor a false alarm;
       - "from another report": an indicator of the same kind taken from a different report and
         absent from this one. It must be flagged;
       - "changed": an indicator of this report with one part altered (another file name, another
         last number of an address, another sub-key). It must be flagged.

  B. Development statements about the five synthetic reports (data/evidence_statements.json):
     paraphrases, denials, defanged indicators, family names, techniques and threat types, each
     labelled by hand. The check was measured on them once before it was changed
     (results/evidence-check-*-first) and its misses were then used to improve it, so the later
     figures on this set are not an independent estimate.

  C. Held-out statements about the same five reports (data/evidence_statements_heldout.json),
     written without access to the code of the check and not used to change it.

Output: results/evidence-check-<time>[-LABEL]/ with statements.csv, summary.md and manifest.json.
"""

import argparse
import json
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, share, write_csv, write_json  # noqa: E402
from tools.run_evaluation import load, samples  # noqa: E402

PER_KIND = 2  # statements of each kind and each truth value per report
SENTENCE = {"file": "It accessed {}.", "registry key": "It used the registry key {}.", "mutex": "It created the mutex {}.", "command": "It ran {}.", "address": "It contacted {}."}


def indicators(raw):
    """kind -> values that occur in the full report."""
    summary = (raw.get("behavior") or {}).get("summary") or {}
    out = defaultdict(list)
    out["file"] += [f for f in summary.get("files") or [] if re.fullmatch(r"[A-Za-z]:\\[^\r\n\"<>|]{4,160}", f)]
    out["registry key"] += [k for k in summary.get("keys") or [] if k.upper().startswith("HKEY_") and len(k) < 200]
    out["mutex"] += [m for m in summary.get("mutexes") or [] if 6 <= len(m) < 80 and " " not in m]
    out["command"] += [c for c in summary.get("executed_commands") or [] if 8 <= len(c) < 200]
    for g in raw.get("signatures") or []:
        for mark in (g.get("data") or []) if isinstance(g, dict) else []:
            if isinstance(mark, dict):
                out["address"] += [v for k, v in mark.items() if k in ("ip", "domain") and isinstance(v, str)]
    return {kind: list(dict.fromkeys(values)) for kind, values in out.items() if values}


def change(kind, value, rng):
    """The same indicator with one part altered."""
    if kind == "file":
        folder, _, name = value.rpartition("\\")
        return f"{folder}\\x{rng.randrange(10, 99)}_{name}"
    if kind == "registry key":
        return value + "\\Backup" + str(rng.randrange(10, 99))
    if kind == "address" and re.fullmatch(r"(\d+\.){3}\d+", value):
        head, _, last = value.rpartition(".")
        return f"{head}.{(int(last) + rng.randrange(1, 200)) % 256}"
    if kind == "address":
        return "x" + str(rng.randrange(10, 99)) + value
    if kind == "mutex":
        return value + str(rng.randrange(10, 99))
    return value + " /x" + str(rng.randrange(10, 99))


def generated(seed):
    """Statements of set A as (report, kind, truth, text, summary)."""
    from agent_five.evidence_check import corpus
    from agent_two.preprocess import preprocess

    rng = random.Random(seed)
    chosen = samples("dev")
    found, texts, summaries, shown_text, items = {}, {}, {}, {}, {}
    for sha, path, _ in chosen:
        raw = load(path)
        found[sha] = indicators(raw)
        texts[sha] = json.dumps(raw).lower()
        summaries[sha] = preprocess(raw)
        shown_text[sha] = corpus(summaries[sha])
        items[sha] = set(shown_text[sha].split("\n")) | {line.partition(": ")[2] for line in shown_text[sha].split("\n")}
        print(f"\rreading {len(found)}/{len(chosen)}", end="", flush=True)
    print()
    in_report = lambda sha, value: json.dumps(value)[1:-1].lower() in texts[sha]
    order = [sha for sha, _, _ in chosen]
    out = []
    for i, sha in enumerate(order):
        for kind, values in found[sha].items():
            # "Shown" means that the summary holds the indicator as a whole item. An indicator that is only
            # part of a longer item ("10.0.0.2" inside "10.0.0.21") is left out, because its truth is unclear.
            shown = [v for v in values if v.lower() in items[sha]]
            hidden = [v for v in values if v.lower() not in shown_text[sha]]
            picked = rng.sample(shown, min(PER_KIND, len(shown)))
            out += [(sha, kind, "shown to the model", value) for value in picked]
            out += [(sha, kind, "in the report, not shown", value) for value in rng.sample(hidden, min(PER_KIND, len(hidden)))]
            base = picked or rng.sample(values, min(PER_KIND, len(values)))
            altered = [change(kind, value, rng) for value in base]
            out += [(sha, kind, "changed", value) for value in altered if not in_report(sha, value)]
            # Indicators of the same kind from the other reports, in random order; the first ones that do not occur in this report are used.
            others = [v for other in order[i + 1 :] + order[:i] for v in found[other].get(kind, [])]
            rng.shuffle(others)
            foreign = []
            for value in others:
                if len(foreign) == PER_KIND:
                    break
                if value not in foreign and not in_report(sha, value):
                    foreign.append(value)
            out += [(sha, kind, "from another report", value) for value in foreign]
    return [(sha, kind, truth, SENTENCE[kind].format(value), summaries[sha]) for sha, kind, truth, value in out]


SETS = {"B development": "evidence_statements.json", "C held-out": "evidence_statements_heldout.json"}


def hand_written(file_name):
    """Statements of one hand-written set as (statement, summary); empty when the file does not exist."""
    from agent_two.preprocess import preprocess

    path = ROOT / "data" / file_name
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    summaries = {}
    out = []
    for st in data["statements"]:
        if st["report"] not in summaries:
            summaries[st["report"]] = preprocess(json.loads((ROOT / "examples" / st["report"]).read_text(encoding="utf-8")))
        out.append((st, summaries[st["report"]]))
    return out


def flags_for(summary, text, threat_type="Unknown", techniques=()):
    from agent_five.evidence_check import check

    answer = dict(summary=text, threat_type=threat_type, techniques=list(techniques), mitigations=[], iocs=[], confidence=50, severity="Medium")
    return check(summary, answer)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--name", default="", help="label added to the name of the result folder")
    p.add_argument("--out", default=str(ROOT / "results"))
    p.add_argument("--seed", type=int, default=2026, help="chooses the generated statements of set A")
    args = p.parse_args(argv)
    load_env()
    seed = args.seed
    rows = []
    for sha, kind, truth, text, summary in generated(seed):
        flags = flags_for(summary, text)
        supported = {"shown to the model": 1, "in the report, not shown": ""}.get(truth, 0)
        rows.append(dict(set="A generated", report=sha[:12], kind=kind, truth=truth, supported=supported, flagged=int(bool(flags)), text=text[:300], flags=" | ".join(flags)[:300]))
    for name, file_name in SETS.items():
        for st, summary in hand_written(file_name):
            flags = flags_for(summary, st["text"], st.get("threat_type", "Unknown"), st.get("techniques", ()))
            rows.append(dict(set=name, report=st["report"], kind=st["kind"], truth="supported" if st["supported"] else "not supported", supported=int(st["supported"]), flagged=int(bool(flags)), text=st["text"], flags=" | ".join(flags)))

    lines = ["# Evidence check: detection and false alarms", ""]
    for name in ("A generated", *SETS):
        group = [r for r in rows if r["set"] == name]
        if not group:
            continue
        false = [r for r in group if r["supported"] == 0]
        true = [r for r in group if r["supported"] == 1]
        unseen = [r for r in group if r["supported"] == ""]
        lines += [
            f"## Set {name} ({len(group)} statements)",
            "",
            f"- Unsupported statements that were flagged (detection rate): {share(sum(r['flagged'] for r in false), len(false))}",
            f"- Supported statements that were flagged (false-alarm rate): {share(sum(r['flagged'] for r in true), len(true))}",
        ]
        if unseen:
            lines.append(f"- True indicators that the summary does not hold, flagged because the check cannot see them: {share(sum(r['flagged'] for r in unseen), len(unseen))}")
        lines += ["", "| Kind | Truth | Statements | Flagged | Flagged % |", "|---|---|---:|---:|---:|"]
        cells = Counter((r["kind"], r["truth"]) for r in group)
        for (kind, truth), n in sorted(cells.items()):
            hit = sum(r["flagged"] for r in group if r["kind"] == kind and r["truth"] == truth)
            lines.append(f"| {kind} | {truth} | {n} | {hit} | {100 * hit / n:.0f} |")
        lines.append("")
    for name in SETS:
        group = [r for r in rows if r["set"] == name]
        if not group:
            continue
        missed = [r for r in group if not r["supported"] and not r["flagged"]]
        alarms = [r for r in group if r["supported"] and r["flagged"]]
        lines += [f"## Set {name}: statements that the check got wrong", "", "Not supported, but not flagged:", ""] + [f"- ({r['report'][5:-5]}, {r['kind']}) {r['text']}" for r in missed]
        lines += ["", "Supported, but flagged:", ""] + [f"- ({r['report'][5:-5]}, {r['kind']}) {r['text']}  [{r['flags']}]" for r in alarms] + [""]
    lines += [
        "Set A takes the truth from the full report. An indicator that is in the report but not in the summary was never shown to the model, so a flag on it is not counted as a false alarm.",
        "Set B was used to improve the check after its first measurement; set C was not.",
    ]
    text = "\n".join(lines) + "\n"
    out = Path(args.out) / ("evidence-check-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ("-" + args.name if args.name else ""))
    out.mkdir(parents=True)
    write_csv(out / "statements.csv", rows)
    (out / "summary.md").write_text(text, encoding="utf-8")
    write_json(out / "manifest.json", manifest(seed=seed, statements=len(rows), per_kind=PER_KIND, sets=dict(Counter(r["set"] for r in rows))))
    print(text)
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
