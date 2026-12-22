"""Compare two evaluation runs on the same reports, report by report.

    python tools/compare_runs.py results/<first run>/evaluation.csv results/<second run>/evaluation.csv

Both files must hold one row per report and method with the columns sha256 and match (1 when the
threat type equals the label). Rows of the first method found in each file are used unless --method
names another one. The tool counts the reports that only the first run, only the second run, both
or neither got right, and gives the exact McNemar test for the difference.

Output: results/compare-<time>/ with summary.md, pairs.csv and manifest.json.
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, manifest, mcnemar, read_csv, wilson, write_csv, write_json  # noqa: E402

SPECIFIC = ("Ransomware", "InfoStealer", "RAT", "Loader/Dropper", "Worm/Botnet")


def method_rows(path, method=None):
    """sha256 -> row, for one method of an evaluation.csv (old files call the column 'model')."""
    rows = read_csv(path)
    column = "method" if rows and "method" in rows[0] else "model"
    method = method or rows[0][column]
    return {r["sha256"]: r for r in rows if r[column] == method and r.get("match") in ("0", "1")}, method


def compare(first, second):
    """Counts over the reports that both runs scored."""
    both = sorted(set(first) & set(second))
    a = [first[s]["match"] == "1" for s in both]
    b = [second[s]["match"] == "1" for s in both]
    only_first = sum(x and not y for x, y in zip(a, b))
    only_second = sum(y and not x for x, y in zip(a, b))
    wrong = lambda rows: sum(rows[s]["match"] == "0" and rows[s]["threat_type"] in SPECIFIC for s in both)
    return {
        "reports": len(both),
        "first_correct": sum(a),
        "second_correct": sum(b),
        "both_correct": sum(x and y for x, y in zip(a, b)),
        "only_first": only_first,
        "only_second": only_second,
        "neither": sum(not x and not y for x, y in zip(a, b)),
        "first_wrong_specific": wrong(first),
        "second_wrong_specific": wrong(second),
        "mcnemar_p": mcnemar(only_first, only_second),
    }, both


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("first")
    p.add_argument("second")
    p.add_argument("--method", help="method to compare (default: the first one in each file)")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    first, m1 = method_rows(args.first, args.method)
    second, m2 = method_rows(args.second, args.method)
    c, both = compare(first, second)
    if not both:
        sys.exit("The two files have no scored report in common.")
    n = c["reports"]
    line = lambda k: f"{c[k]}/{n} = {100 * c[k] / n:.1f}% (95% CI {wilson(c[k], n)[0]}-{wilson(c[k], n)[1]}%)"
    text = [
        "# Two runs compared report by report",
        "",
        f"- First: `{args.first}`, method {m1}",
        f"- Second: `{args.second}`, method {m2}",
        f"- Reports scored in both: {n}",
        "",
        "| | First run | Second run |",
        "|---|---:|---:|",
        f"| Correct threat type | {line('first_correct')} | {line('second_correct')} |",
        f"| Wrong specific type | {c['first_wrong_specific']} | {c['second_wrong_specific']} |",
        "",
        f"Correct in both: {c['both_correct']}; only in the first: {c['only_first']}; only in the second: {c['only_second']}; "
        f"in neither: {c['neither']}.",
        f"Exact McNemar test on the {c['only_first'] + c['only_second']} reports that differ: p = {c['mcnemar_p']:.4f}.",
    ]
    out = Path(args.out) / ("compare-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    out.mkdir(parents=True)
    (out / "summary.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    write_csv(out / "pairs.csv", [{"sha256": s, "first": first[s]["threat_type"], "first_match": first[s]["match"], "second": second[s]["threat_type"], "second_match": second[s]["match"]} for s in both])
    write_json(out / "manifest.json", manifest(tool="compare_runs", first=args.first, second=args.second, counts=c))
    print("\n".join(text))
    print("\nWritten to", out)
    return c


if __name__ == "__main__":
    main()
