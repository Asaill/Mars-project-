"""Shared by the tools: paths, the run record (manifest), confidence intervals and CSV output."""

import csv
import hashlib
import json
import math
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

CODE_FOLDERS = ("agent_one", "agent_two", "agent_three", "agent_four", "agent_five", "agent_six", "app", "database")  # the analysis itself
TOOL_FOLDERS = ("tools",)  # the programs that measure it
CODE_TYPES = (".py", ".json", ".j2", ".yar", ".sql", ".js", ".html", ".css")
PACKAGES = ("fastapi", "uvicorn", "litellm", "pydantic", "Jinja2", "requests", "yara-python", "psycopg", "redis")


def load_env():
    """Read .env like the server does, without replacing values that are already set."""
    try:
        from dotenv import load_dotenv

        load_dotenv(ROOT / ".env")
    except ImportError:
        pass


def code_hash(folders=CODE_FOLDERS):
    """One SHA-256 over every source file of the given folders, so that a result can be tied to the exact code."""
    digest = hashlib.sha256()
    for folder in folders:
        for path in sorted((ROOT / folder).rglob("*")):
            if path.is_file() and path.suffix in CODE_TYPES and "vendor" not in path.parts and "__pycache__" not in path.parts:
                digest.update(str(path.relative_to(ROOT)).encode())
                digest.update(path.read_bytes())
    return digest.hexdigest()


def git_commit():
    """The commit of the working tree, or None when the folder is not a git repository."""
    if not (ROOT / ".git").exists():
        return None
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def versions():
    out = {"python": platform.python_version()}
    for name in PACKAGES:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = "not installed"
    return out


def manifest(**fields):
    """What is needed to repeat a run: when, with which code, settings and software, on which machine."""
    from app import config

    hidden = {"CAPE_TOKEN", "MARS_SECRET", "MARS_USERS", "DATABASE_URL", "REDIS_URL", "MARS_DB"}
    return {
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "command": " ".join(sys.argv),
        "code_sha256": code_hash(),
        "tools_sha256": code_hash(TOOL_FOLDERS),
        "git_commit": git_commit(),
        "settings": {name: config.get(name) for name in config.SETTINGS if name not in hidden},
        "versions": versions(),
        "machine": {"system": platform.platform(), "processor": platform.processor() or platform.machine(), "cpus": os.cpu_count()},
        **fields,
    }


def wilson(hits, n, z=1.96):
    """95% Wilson score interval for a proportion, as (low, high) in percent."""
    if n == 0:
        return (0.0, 0.0)
    p = hits / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1))


def mcnemar(only_a, only_b):
    """Exact two-sided McNemar test for paired results: only_a and only_b are the counts of samples
    that one method got right and the other got wrong. Returns the p-value."""
    n = only_a + only_b
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(only_a, only_b) + 1)) / 2**n
    return min(1.0, 2 * tail)


def share(hits, n):
    low, high = wilson(hits, n)
    return f"{hits}/{n} = {100 * hits / n:.1f}% (95% CI {low}-{high}%)" if n else "0/0"


def write_csv(path, rows):
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with Path(path).open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fields)
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
