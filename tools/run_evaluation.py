"""Run a set of reports through MARS and save every result with a record of how it was made.

    python tools/run_evaluation.py --set dev                         the 51 development reports, rules only
    python tools/run_evaluation.py --set dev --methods rules,family,ollama/qwen2.5:3b
    python tools/run_evaluation.py --set final --methods rules,ollama/qwen2.5:3b --prompt-versions v1,v2,v3
    python tools/run_evaluation.py --set stored                      the six reports in data/reports
    python tools/run_evaluation.py --set demo                        the five synthetic reports in examples/

Methods:  rules   the rule-based verdict, no model
          family  baseline: the family name in the sandbox report, looked up in the family dictionary
          other   a LiteLLM model id, for example ollama/qwen2.5:3b (repeated for each prompt version)

Sets:     dev     data/dev_plan.csv  + data/dev_reports/<sha256>.json.gz   (tuning; never used for the final figures)
          final   data/sample_plan.csv + data/final_reports/<sha256>.json(.gz)
          stored  data/reports/*.json
          demo    examples/demo_*.json (synthetic; for a smoke test only)

Output: results/<set>-<time>[-name]/ with manifest.json, evaluation.csv, summary.md and runs/<method>/<sha256>.json.
The analyses run in a temporary database with the cache off, so nothing is reused between runs.
"""

import argparse
import gzip
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, mcnemar, read_csv, share, write_csv, write_json  # noqa: E402

GENERIC = ("Trojan", "Unknown", "Benign")  # answers that name none of the five labelled types


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--set", choices=("dev", "final", "stored", "demo"), default="dev")
    p.add_argument("--methods", default="rules")
    p.add_argument("--prompt-versions", default="", help="for model methods; default is the configured version")
    p.add_argument("--limit", type=int, default=0, help="use only the first N reports (0 = all)")
    p.add_argument("--name", default="", help="short label added to the folder name")
    p.add_argument("--out", default=str(ROOT / "results"))
    return p.parse_args(argv)


def load(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as f:
        return json.loads(f.read())


def samples(which):
    """[(sha256, path, label row)] for a set, in the order of its plan."""
    if which == "stored":
        plan = {r["sha256"]: r for r in read_csv(ROOT / "data/dev_plan.csv")}
        return [(p.stem, p, plan.get(p.stem, {})) for p in sorted((ROOT / "data/reports").glob("*.json"))]
    if which == "demo":
        labels = {"ransomware": "Ransomware", "info_stealer": "Info stealer", "rat": "RAT", "loader_dropper": "Loader/Dropper", "worm_botnet": "Worm/Botnet"}
        return [(p.stem, p, {"category": labels[p.stem[5:]], "family": "synthetic"}) for p in sorted((ROOT / "examples").glob("demo_*.json"))]
    plan, folder = ("dev_plan.csv", "dev_reports") if which == "dev" else ("sample_plan.csv", "final_reports")
    out, missing = [], 0
    for row in read_csv(ROOT / "data" / plan):
        found = [p for p in (ROOT / "data" / folder / f"{row['sha256']}.json.gz", ROOT / "data" / folder / f"{row['sha256']}.json") if p.exists()]
        if found:
            out.append((row["sha256"], found[0], row))
        else:
            missing += 1
    if which == "dev":  # development reports that are not in the plan (no label)
        planned = {sha for sha, _, _ in out}
        out += [(p.name[:64], p, {}) for p in sorted((ROOT / "data" / folder).glob("*.json.gz")) if p.name[:64] not in planned]
    if missing:
        print(f"{missing} planned report(s) are not in data/{folder} and were skipped.")
    return out


def family_baseline(raw, row):
    """The baseline that needs no analysis: the family label of the sandbox report and a dictionary."""
    from agent_five.categories import family_category
    from agent_five.threat_rules import LABELS

    label = family_category(raw) or {}
    category = label.get("category") or ""
    return dict(row, threat_type=LABELS.get(category, category) or "Unknown", mapped_family=label.get("family", ""), family_source=label.get("source", ""))


def analyse(client, raw, sha, method, row):
    """One report through the API (the same path as an upload in the interface)."""
    from agent_five.report import to_markdown

    r = client.post("/api/analyze?wait=true", data={"model": method}, files={"file": (f"{sha}.json", json.dumps(raw).encode())})
    if not r.is_success:
        return dict(row, error=r.text[:200]), None
    run = r.json()
    e, p, info = run["evaluation"], run["report"], run.get("prompt_info") or {}
    repair = e.get("repair") or {}
    row = dict(
        row,
        actual_method=e["model"],
        threat_type=p["threat_type"],
        rules_threat_type=p["rules_threat_type"],
        model_threat_type=p["model_threat_type"] if e["model"] != "offline-rules" else "",
        confidence=p["confidence"],
        techniques=len(p["techniques"]),
        technique_ids=" ".join(t["id"] for t in p["techniques"]),
        unsupported=len(e["unsupported_claims"]),
        unsupported_list=" | ".join(e["unsupported_claims"]),
        repaired=int(bool(repair)),
        flags_before_repair=repair.get("flags_before", ""),
        fell_back=int(e["fell_back"]),
        retries=e["retries"],
        seconds=e["total_seconds"],
        model_seconds=e["latency"],
        prompt_tokens=e["prompt_tokens"],
        response_tokens=e["completion_tokens"],
        total_tokens=e["total_tokens"],
        cost=e["cost"],
        evidence_tokens=info.get("data_tokens", ""),
        items_trimmed=sum((info.get("trimmed") or {}).values()),
        calls_before=run["summary"]["stats"]["calls_before"],
        calls_after_noise=run["summary"]["stats"]["calls_after_noise"],
        reduction_percent=run["summary"]["stats"]["reduction_percent"],
        behaviours=len(run["summary"]["behaviours"]),
        synthetic=int(p.get("synthetic", False)),
    )
    row.update({f"agent_{i}": stage["seconds"] for i, stage in enumerate(run["pipeline"], 1)})
    return row, {"run": run, "markdown": to_markdown(run)}


def confusion(rows, types):
    table = {}
    for r in rows:
        table.setdefault(r["label"], Counter())[r["threat_type"]] += 1
    return table


def summarise(rows, methods, set_name):
    from agent_five.threat_rules import LABELS, THREAT_TYPES

    labels = [LABELS.get(c, c) for c in ("Ransomware", "Info stealer", "RAT", "Loader/Dropper", "Worm/Botnet")]
    lines = [f"# MARS evaluation: set '{set_name}'", ""]
    scored = {}
    for method in methods:
        group = [r for r in rows if r["method"] == method]
        ok = [r for r in group if not r.get("error")]
        labelled = [r for r in ok if r["label"]]
        hits = [r for r in labelled if r["match"] == 1]
        generic = [r for r in labelled if r["threat_type"] in GENERIC]
        wrong = len(labelled) - len(hits) - len(generic)
        scored[method] = {r["sha256"]: r["match"] for r in labelled}
        lines += [f"## {method}", "", f"Completed {len(ok)} of {len(group)} reports; {len(labelled)} have a label."]
        if not labelled:
            lines.append("")
            continue
        lines += [
            f"- Correct threat type: {share(len(hits), len(labelled))}",
            f"- No specific type given (Trojan, Unknown or Benign): {len(generic)}",
            f"- Wrong specific type: {wrong}",
        ]
        if "seconds" in ok[0]:
            mean = lambda key: sum(float(r[key] or 0) for r in ok) / len(ok)
            lines += [
                f"- Reports with at least one unsupported statement: {sum(int(r['unsupported']) > 0 for r in ok)} of {len(ok)}",
                f"- Fell back to the rules: {sum(int(r['fell_back']) for r in ok)}",
                f"- Mean time per report: {mean('seconds'):.3f} s; mean tokens: {mean('total_tokens'):.0f}; mean size reduction: {mean('reduction_percent'):.2f}%",
            ]
        table = confusion(labelled, THREAT_TYPES)
        lines += ["", "Confusion matrix (rows: label; columns: answer)", "", "| Label | " + " | ".join(THREAT_TYPES) + " | Recall |", "|---|" + "---:|" * (len(THREAT_TYPES) + 1)]
        for label in labels:
            row = table.get(label, Counter())
            total = sum(row.values())
            recall = f"{row[label]}/{total}" if total else "-"
            lines.append(f"| {label} | " + " | ".join(str(row[t]) for t in THREAT_TYPES) + f" | {recall} |")
        lines.append("")
    names = [m for m in methods if scored.get(m)]
    for i, a in enumerate(names):
        for b in names[i + 1 :]:
            both = set(scored[a]) & set(scored[b])
            only_a = sum(scored[a][s] == 1 and scored[b][s] == 0 for s in both)
            only_b = sum(scored[a][s] == 0 and scored[b][s] == 1 for s in both)
            lines.append(f"{a} against {b}: {only_a} report(s) only {a} got right, {only_b} only {b}; exact McNemar p = {mcnemar(only_a, only_b):.4f} (n = {len(both)}).")
    lines += ["", "Labels come from the sample plan (family name mapped to a type). They are not checked by hand, so a miss can also be a wrong label."]
    if "family" in methods and set_name in ("dev", "stored"):
        lines += ["", "On this set the plan labels were made with the same family dictionary that the 'family' baseline uses, so its score only shows that the two agree. It is not an independent result."]
    return "\n".join(lines) + "\n"


def main(argv=None):
    args = parse_args(argv)
    load_env()
    for name in ("DATABASE_URL", "REDIS_URL", "CAPE_URL", "MARS_USERS"):
        os.environ.pop(name, None)  # an isolated run: local database, no cache, no sandbox, no login
    from agent_five.threat_rules import LABELS
    from app import config

    methods = list(dict.fromkeys(m.strip() for m in args.methods.split(",") if m.strip()))
    versions = [v.strip() for v in args.prompt_versions.split(",") if v.strip()] or [config.get("PROMPT_VERSION")]
    chosen = samples(args.set)
    if args.limit:
        chosen = chosen[: args.limit]
    if not chosen or not methods:
        sys.exit("Nothing to do: no reports found for this set, or no method given.")
    out = Path(args.out) / "-".join(x for x in (args.set, datetime.now().strftime("%Y%m%d-%H%M%S"), args.name) if x)
    out.mkdir(parents=True)

    variants = []  # (name shown in the results, method sent to the API, prompt version)
    for method in methods:
        if method in ("rules", "family"):
            variants.append((method, method, None))
        else:
            variants += [(f"{method} [{v}]" if len(versions) > 1 else method, method, v) for v in versions]

    rows = []
    with tempfile.TemporaryDirectory() as folder:
        os.environ["MARS_DB"] = str(Path(folder) / "evaluation.db")
        from fastapi.testclient import TestClient

        from app.server import app

        client = TestClient(app)
        for shown, method, version in variants:
            if version:
                os.environ["PROMPT_VERSION"] = version
            target = out / "runs" / shown.replace("/", "_").replace(":", "_").replace(" ", "")
            target.mkdir(parents=True)
            for n, (sha, path, plan) in enumerate(chosen, 1):
                raw = load(path)
                label = LABELS.get(plan.get("category", ""), plan.get("category", ""))
                row = dict(method=shown, prompt_version=version or "", sha256=sha, label=label, family=plan.get("family", ""), error="")
                if method == "family":
                    row, saved = family_baseline(raw, row), None
                else:
                    row, saved = analyse(client, raw, sha, method, row)
                row["match"] = int(row.get("threat_type") == label) if label and not row["error"] else ""
                rows.append(row)
                if saved:
                    write_json(target / f"{sha}.json", saved["run"])
                    (target / f"{sha}.md").write_text(saved["markdown"], encoding="utf-8")
                print(f"\r{shown}: {n}/{len(chosen)}", end="", flush=True)
            print()

    write_csv(out / "evaluation.csv", rows)
    write_json(out / "manifest.json", manifest(
        set=args.set, reports=len(chosen), methods=[v[0] for v in variants], prompt_versions=versions,
        labels="data/dev_plan.csv" if args.set in ("dev", "stored") else "data/sample_plan.csv" if args.set == "final" else "examples",
        sample_sha256=[sha for sha, _, _ in chosen],
    ))  # fmt: skip
    text = summarise(rows, [v[0] for v in variants], args.set)
    (out / "summary.md").write_text(text, encoding="utf-8")
    print(text)
    print("Saved in", out)
    return out


if __name__ == "__main__":
    main()
