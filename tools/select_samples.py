"""Plan the 50-sample evaluation set from the WinMET label file.
Usage: python tools/select_samples.py reports_consensus_label.json [--available list.txt] [--per 10]
list.txt: output of `7z l WinMET_volume_1.7z` (limits the plan to samples inside that archive)."""

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_five.categories import CATEGORY, FAM

ap = argparse.ArgumentParser()
ap.add_argument("labels")
ap.add_argument("--available")
ap.add_argument("--per", type=int, default=10)
a = ap.parse_args()
labels = json.load(open(a.labels))
avail = set(re.findall(r"[a-f0-9]{64}", open(a.available).read())) if a.available else None
have = {p.stem for p in Path("data/reports").glob("*.json")}
pool, count = defaultdict(list), Counter()
for sha, v in labels.items():
    if not isinstance(v, dict):
        continue
    cat = FAM.get(str(v.get("avclass")).strip().lower()) or FAM.get(str(v.get("cape")).strip().lower())
    if cat and (avail is None or sha in avail):
        pool[cat].append((sha, str(v.get("avclass") or "(n/a)")))
        count[cat] += 1
rows = []
for cat in CATEGORY:
    chosen = sorted(pool[cat], key=lambda x: (x[0] not in have, x[1], x[0]))  # prefer files you already have
    seen, pick = Counter(), []
    for sha, fam in chosen:  # spread over families: at most per/2 from one family
        if seen[fam] < max(1, a.per // 2):
            pick.append((sha, fam))
            seen[fam] += 1
        if len(pick) == a.per:
            break
    print(f"{cat:15} available={count[cat]:5} chosen={len(pick):2} families={sorted(seen)}")
    rows += [(cat, f, s, "yes" if s in have else "no") for s, f in pick]
with open("data/sample_plan.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["category", "family", "sha256", "in_data_reports"])
    w.writerows(rows)
print("Wrote data/sample_plan.csv:", len(rows), "samples;", sum(r[3] == "no" for r in rows), "still to extract")
