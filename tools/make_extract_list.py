"""Select only planned JSON reports from a 7z listing, or import already extracted JSON."""

import argparse
import csv
import json
import re
import shutil
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("listing", type=Path, nargs="?")
p.add_argument("--import-dir", type=Path)
args = p.parse_args()
data = Path(__file__).resolve().parents[1] / "data"
with (data / "sample_plan.csv").open(encoding="utf-8-sig") as f:
    wanted = {r["sha256"].lower() for r in csv.DictReader(f)}
if args.listing:
    names = []
    for line in args.listing.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        name = re.sub(r"^\s*\d{4}-\d\d-\d\d\s+\S+\s+\S+\s+\d+\s+(?:\d+\s+)?", "", line).strip()
        parts = name.replace("\\", "/").split("/")
        if not re.fullmatch(r"[a-fA-F0-9]{64}\.json", parts[-1]) or parts[-1][:-5].lower() not in wanted:
            continue
        if all(re.fullmatch(r"[\w. -]+", x) and x not in (".", "..") for x in parts):
            names.append(name)
    (data / "wanted.txt").write_text("\n".join(sorted(set(names))), encoding="utf-8")
    print(len(set(names)), "planned JSON paths found")
elif args.import_dir:
    for src in args.import_dir.rglob("*.json"):
        sha = src.stem.lower()
        dest = data / "reports" / f"{sha}.json"
        if sha not in wanted or dest.exists() or src.is_symlink():
            continue
        raw = json.loads(src.read_bytes())
        if (
            isinstance(raw.get("behavior"), dict)
            and raw.get("target", {}).get("file", {}).get("sha256", "").lower() == sha
        ):
            shutil.copyfile(src, dest)
            print("Imported", sha)
else:
    p.error("Provide list.txt or --import-dir data/extracted")
