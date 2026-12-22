"""Score a human-reviewed coverage_template.csv. Blank rows are never negative answers."""

import csv
import sys
from collections import defaultdict
from statistics import StatisticsError, correlation, mean


def scores(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row["model"], row["actual_model"])].append(row)
    for pair, group in groups.items():
        print("Requested / actual:", *pair)
        coverage, flags, confidence, correct = [], [], [], []
        for r in group:
            if not r["source"].strip():
                continue
            if r["documented_count"] or r["matched_count"]:
                n, hits = int(r["documented_count"]), int(r["matched_count"])
                if n <= 0 or not 0 <= hits <= n:
                    raise ValueError("Invalid counts for " + r["report"])
                coverage.append(100 * hits / n)
                print(r["report"], f"{coverage[-1]:.2f}%")
            for field in ("unsupported_yes_no", "correct_yes_no"):
                answer = r[field].strip().lower()
                if not answer:
                    continue
                if answer not in ("yes", "no"):
                    raise ValueError(f"{r['report']} needs yes or no in {field}")
                if field == "unsupported_yes_no":
                    flags.append(answer == "yes")
                else:
                    confidence.append(float(r["confidence"]))
                    correct.append(int(answer == "yes"))
        print(
            "Reports:",
            len(group),
            "Mean coverage:",
            f"{mean(coverage):.2f}% (n={len(coverage)})" if coverage else "pending",
        )
        print(
            "Manual hallucination rate:",
            f"{sum(flags)}/{len(flags)} = {100 * mean(flags):.2f}%" if flags else "pending",
        )
        try:
            print(
                "Confidence vs correctness, Pearson r:",
                round(correlation(confidence, correct), 4),
                "n =",
                len(correct),
            )
        except StatisticsError:
            print("Correlation unavailable. Both measures need variation across at least two reviews.")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8-sig", newline="") as f:
        scores(csv.DictReader(f))
