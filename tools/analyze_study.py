"""Score complete, anonymized SUS responses and paired task times."""

import csv
import math
import statistics
import sys
from pathlib import Path


def sus(answers):
    if len(answers) != 10 or any(x not in range(1, 6) for x in answers):
        raise ValueError("SUS requires ten integer responses from 1 to 5")
    return 2.5 * sum(x - 1 if i % 2 == 0 else 5 - x for i, x in enumerate(answers))


def analyze(rows):
    manual, mars, scores = [], [], {}
    for r in rows:
        pid = r["participant_id"].strip()
        if not pid or pid in scores:
            raise ValueError("Missing or duplicate participant ID")
        if r["manual_sample"] == r["mars_sample"] or not all([r["manual_sample"], r["mars_sample"]]):
            raise ValueError(f"{pid}: enter two different sample IDs")
        a, b = float(r["T_manual"]), float(r["T_mars"])
        if not all(math.isfinite(v) and v > 0 for v in (a, b)):
            raise ValueError(f"{pid}: times must be positive seconds")
        manual.append(a)
        mars.append(b)
        scores[pid] = sus([int(r[f"sus{i}"]) for i in range(1, 11)])
    if not scores:
        return "No participant data. No results calculated."
    lines = [f"{pid} SUS {score:.1f}" for pid, score in scores.items()]
    lines.append(f"Mean SUS {statistics.mean(scores.values()):.2f}/100 for {len(scores)} participants")
    for label, times in [("Manual", manual), ("MARS", mars)]:
        lines.append(f"{label} seconds, mean {statistics.mean(times):.2f}, median {statistics.median(times):.2f}")
    if len(set(x - y for x, y in zip(manual, mars))) > 1:
        from scipy.stats import ttest_rel

        t, p = ttest_rel(manual, mars)
        lines.append(f"Paired two-sided t-test (manual minus MARS), t({len(scores) - 1}) = {t:.6g}, p = {p:.6g}")
    else:
        lines.append("Paired test unavailable. At least two pairs with varying time differences are required.")
    return "\n".join(lines)


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "study/responses.csv"
    with path.open(encoding="utf-8-sig", newline="") as f:
        print(analyze(csv.DictReader(f)))
