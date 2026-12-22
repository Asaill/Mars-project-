"""Does a higher confidence go with a correct threat type? Read from the evaluation.csv of a run.

    python tools/calibration.py results/dev-20261218-203023-rules
    python tools/calibration.py results/dev-20261220-200557-qwen3b-v3-v4 --method "ollama/qwen2.5:3b [v3]"

For every labelled report of one method the confidence (0 to 100) is paired with correctness (1 when the threat
type in the report matches the label, else 0). The tool gives the Pearson correlation of the two, the share of
correct answers in four confidence bands, and a chart of both. It writes results/calibration-<time>/ with
summary.md, bands.csv, reports.csv, chart.svg and manifest.json. Nothing is run again: the numbers come from the
file as it was saved.
"""

import argparse
import sys
from datetime import datetime
from html import escape
from pathlib import Path
from statistics import StatisticsError, correlation

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, manifest, read_csv, wilson, write_csv, write_json  # noqa: E402

BANDS = ((0, 50), (51, 70), (71, 85), (86, 100))  # the bands of the report (section 6.4)


def pairs(rows, method="rules", prompt_version=""):
    """(sha256, confidence, correct) for every labelled report of one method."""
    out = []
    for r in rows:
        if r["method"] != method or (prompt_version and r.get("prompt_version", "") != prompt_version):
            continue
        if not r.get("label") or r.get("match", "") == "" or r.get("error"):
            continue
        out.append((r["sha256"], int(float(r["confidence"])), int(r["match"])))
    return out


def bands(data):
    out = []
    for low, high in BANDS:
        inside = [c for _, conf, c in data if low <= conf <= high]
        hits, n = sum(inside), len(inside)
        out.append({"band": f"{low} to {high}", "reports": n, "correct": hits, "share_percent": round(100 * hits / n, 1) if n else "", "ci95": "-".join(map(str, wilson(hits, n))) if n else ""})
    return out


def pearson(data):
    try:
        return round(correlation([conf for _, conf, _ in data], [c for _, _, c in data]), 4)
    except StatisticsError:
        return None  # fewer than two reports, or no variation in one of the two


def chart(rows, r, title):
    """A bar for each band: its height is the share correct, its label the count. Plain SVG, no library."""
    width, height, left, bottom, top = 560, 330, 56, 270, 40
    step = (width - left - 20) / len(rows)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" font-family="Arial, Helvetica, sans-serif" font-size="12">',
        f'<rect width="{width}" height="{height}" fill="white"/>',
        f'<text x="{left}" y="22" font-size="14" font-weight="bold">{escape(title)}</text>',
    ]
    for pct in (0, 25, 50, 75, 100):
        y = bottom - (bottom - top) * pct / 100
        out.append(f'<line x1="{left}" y1="{y:.1f}" x2="{width - 20}" y2="{y:.1f}" stroke="#d8dbe6" stroke-width="1"/>')
        out.append(f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#555">{pct}%</text>')
    for i, b in enumerate(rows):
        x = left + i * step + step * 0.2
        share = b["share_percent"] or 0
        y = bottom - (bottom - top) * share / 100
        out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{step * 0.6:.1f}" height="{bottom - y:.1f}" fill="#3157f0"/>')
        out.append(f'<text x="{x + step * 0.3:.1f}" y="{y - 6:.1f}" text-anchor="middle">{b["correct"]}/{b["reports"]}</text>')
        out.append(f'<text x="{x + step * 0.3:.1f}" y="{bottom + 18}" text-anchor="middle">{b["band"]}</text>')
    out.append(f'<text x="{(left + width - 20) / 2:.1f}" y="{bottom + 40}" text-anchor="middle" fill="#333">Confidence in the report (bars: share of correct threat types)</text>')
    out.append(f'<text x="{width - 20}" y="22" text-anchor="end" fill="#333">Pearson r = {r if r is not None else "n/a"}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folder", help="a result folder that holds evaluation.csv")
    p.add_argument("--method", default="rules", help="the value of the column method, as in the file (default rules; a model run with several prompt versions names each, for example 'ollama/qwen2.5:3b [v3]')")
    p.add_argument("--prompt-version", default="", help="only rows of this prompt version (model runs with several versions)")
    p.add_argument("--out", default=str(ROOT / "results"))
    args = p.parse_args(argv)
    source = Path(args.folder)
    data = pairs(read_csv(source / "evaluation.csv"), args.method, args.prompt_version)
    if not data:
        sys.exit(f"No labelled report of method {args.method!r} in {source / 'evaluation.csv'}.")
    r, table = pearson(data), bands(data)
    out = Path(args.out) / ("calibration-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    out.mkdir(parents=True)
    write_csv(out / "bands.csv", table)
    write_csv(out / "reports.csv", [{"sha256": s, "confidence": conf, "correct": c} for s, conf, c in data])
    name = args.method + (f" [{args.prompt_version}]" if args.prompt_version else "")
    (out / "chart.svg").write_text(chart(table, r, f"Confidence and correctness: {name}, {len(data)} reports"), encoding="utf-8")
    lines = [
        f"# Confidence and correctness: {name}",
        "",
        f"Source: `{source / 'evaluation.csv'}`, {len(data)} labelled reports.",
        "",
        f"- Pearson correlation of confidence (0-100) and correctness (1 or 0): **{r if r is not None else 'not defined'}**",
        f"- Correct threat type: {sum(c for _, _, c in data)} of {len(data)}",
        "",
        "| Confidence | Reports | Correct | Share correct | 95% interval |",
        "|---|---:|---:|---:|---|",
        *[f"| {b['band']} | {b['reports']} | {b['correct']} | {b['share_percent']}{'%' if b['reports'] else ''} | {b['ci95']} |" for b in table],
        "",
        "The confidence measures how much evidence supports the threat type. It is not a probability that the label agrees;",
        "a positive correlation says only that answers with more evidence were right more often.",
        "",
        "Chart: chart.svg. Every pair is in reports.csv, so the correlation can be computed again by hand.",
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_json(out / "manifest.json", manifest(source=str(source), method=args.method, prompt_version=args.prompt_version, reports=len(data), pearson=r))
    print("\n".join(lines[:7]))
    print(f"Written: {out}")
    return out


if __name__ == "__main__":
    main()
