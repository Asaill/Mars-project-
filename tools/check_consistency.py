"""Check that the tables, the prompts, the documents and the settings agree with each other.

    python tools/check_consistency.py

Prints one line per check and exits with 1 when any check fails. The checks are:
  - every ATT&CK id in the technique table is active in the pinned ATT&CK version;
  - every CAPE signature name used in a table exists (pinned community list, or the recorded older names);
  - every behaviour name used in a table is produced by Agent 2;
  - every prompt version names exactly the threat types of the code;
  - every setting is in .env.example, and .env.example holds nothing unknown and no real key;
  - .env is listed in .gitignore and .dockerignore;
  - the generated documents in docs/ are up to date;
  - the numbers written in README.md and docs/ match the code;
  - every API address is described in docs/api.md;
  - pinned package versions match what is installed.
"""

import json
import os
import re
import sys
from fnmatch import fnmatchcase
from importlib import metadata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT  # noqa: E402

SUMMARY_LISTS = {"connections", "urls", "domains", "ips", "deleted_files", "files", "registry_keys", "commands", "mutexes"}  # parts of the summary a claim rule may rely on
COMPOSE_ONLY = {"DB_PASSWORD", "MARS_PORT"}  # read by compose.yaml, not by the application
PROVIDER_KEYS = {"OPENAI_API_KEY"}  # read by LiteLLM for a hosted model, not by the application


def table_signatures():
    from agent_five.techniques import TECHNIQUES
    from agent_five.threat_rules import TYPES

    out = set()
    for spec in TECHNIQUES.values():
        for level in ("strong", "weak", "not_used"):
            out.update((spec.get(level) or {}).get("signatures", []))
    for spec in TYPES.values():
        for line in spec["evidence"]:
            out.update(line.get("signatures", []))
    return out


def table_behaviours():
    from agent_five.techniques import TECHNIQUES
    from agent_five.threat_rules import TYPES

    out = {b for spec in TECHNIQUES.values() for level in ("strong", "weak") for b in spec.get(level, {}).get("behaviours", [])}
    return out | {b for spec in TYPES.values() for line in spec["evidence"] for b in line.get("behaviours", [])}


def produced_behaviours():
    """Every behaviour name Agent 2 can produce, read from its code and tables."""
    from agent_two import behaviours, network

    source = "".join(Path(m.__file__).read_text(encoding="utf-8") for m in (behaviours, network))
    names = set(re.findall(r'(?:found|add)\(\s*"([^"]+)"', source)) | set(re.findall(r'return "([A-Z][^"]+)"', source))
    names |= set(re.findall(r'\(\s*"([A-Z][a-z][^"]+)", (?:STARTUP_KEYS|\[IFEO\]|SECURITY_KEYS|UAC_KEYS|SETTINGS_KEYS|P\[)', source))
    names |= {label + " accessed" for label in behaviours.STORES} | set(behaviours.COMMAND_NAMES.values())
    return names


def counts():
    """The numbers that documents may quote."""
    from agent_five.techniques import TECHNIQUES
    from agent_five.threat_rules import THREAT_TYPES
    from app import config

    yara_rules = len(re.findall(r"^rule \w+", (ROOT / "agent_two" / "rules.yar").read_text(encoding="utf-8"), re.M))
    filters = json.loads((ROOT / "agent_two" / "filters.json").read_text(encoding="utf-8"))
    return {
        "ATT&CK techniques": len(TECHNIQUES),
        "threat types": len(THREAT_TYPES),
        "settings": len(config.SETTINGS),
        "behaviour patterns": len(produced_behaviours()),
        "YARA rules": yara_rules,
        "noise groups": len(filters["noise_calls"]),
        "stored reports": len(list((ROOT / "data" / "reports").glob("*.json"))),
        "development reports": len(list((ROOT / "data" / "dev_reports").glob("*.json.gz"))),
        "database tables": len(re.findall(r"create table", (ROOT / "database" / "schema.sql").read_text(encoding="utf-8"))),
        "prompt versions": len(list((ROOT / "agent_three" / "templates").glob("system_*.j2"))),
        "claim rules": len(json.loads((ROOT / "agent_five" / "claims.json").read_text(encoding="utf-8"))["claims"]),
    }


def checks():
    from agent_five.techniques import ATTACK, TABLE, TECHNIQUES
    from agent_five.threat_rules import THREAT_TYPES
    from agent_three import prompt
    from app import config
    from app.server import app
    from tools import make_tables

    results = []
    ok = lambda name, problems: results.append((name, sorted(problems)))

    ok("technique ids are active in ATT&CK " + ATTACK["version"], [i for i in TECHNIQUES if i not in ATTACK["techniques"] or i in ATTACK["retired"]])

    known = set(json.loads((ROOT / "agent_five" / "cape_signatures.json").read_text(encoding="utf-8"))["signatures"]) | set(TABLE["older_cape_signatures"]["names"])
    ok("signature names exist in CAPE", [p for p in table_signatures() if not any(fnmatchcase(n, p.split("[")[0]) for n in known)])

    ok("behaviour names are produced by Agent 2", table_behaviours() - produced_behaviours())

    claims = json.loads((ROOT / "agent_five" / "claims.json").read_text(encoding="utf-8"))
    wrong = []
    for claim in claims["claims"]:
        wrong += [f"{claim['name']}: technique {t} is not in the technique table" for t in claim.get("techniques", []) if t not in TECHNIQUES]
        wrong += [f"{claim['name']}: behaviour '{b}' is not produced by Agent 2" for b in set(claim.get("behaviours", [])) - produced_behaviours()]
        wrong += [f"{claim['name']}: no CAPE signature matches '{g}'" for g in claim.get("signatures", []) if not any(fnmatchcase(n, g) for n in known)]
        wrong += [f"{claim['name']}: unknown threat type {k}" for k in claim.get("types", []) if k not in THREAT_TYPES]
        wrong += [f"{claim['name']}: the summary has no part '{k}'" for k in claim.get("lists", []) if k not in SUMMARY_LISTS]
        try:
            re.compile(claim["words"])
        except re.error as e:
            wrong.append(f"{claim['name']}: bad expression ({e})")
    ok("claim rules name existing techniques, behaviours, signatures and types", wrong)

    wrong = []
    for version in prompt.VERSIONS:
        os.environ["PROMPT_VERSION"] = version
        text = prompt.system_prompt()
        listed = re.search(r"\[[^\]]*\"Ransomware\"[^\]]*\]", text)
        if not listed or json.loads(listed.group(0)) != THREAT_TYPES:
            wrong.append(version)
    os.environ.pop("PROMPT_VERSION", None)
    ok("every prompt version lists the threat types of the code", wrong)

    example = ROOT / ".env.example"
    listed = set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", example.read_text(encoding="utf-8"), re.M)) if example.exists() else set()
    ok("every setting is in .env.example", set(config.SETTINGS) - listed)
    ok(".env.example holds no unknown setting", listed - set(config.SETTINGS) - COMPOSE_ONLY - PROVIDER_KEYS)

    real = [m.group(1) for m in re.finditer(r"^#?\s*(?:" + "|".join(sorted(PROVIDER_KEYS)) + r")=(\S+)", example.read_text(encoding="utf-8"), re.M)] if example.exists() else []
    ok(".env.example holds no real key", ["a value is written after a key name"] if real else [])
    ignored = lambda name: (ROOT / name).exists() and ".env" in (ROOT / name).read_text(encoding="utf-8").split()  # noqa: E731
    ok(".env is listed in .gitignore and .dockerignore", [name for name in (".gitignore", ".dockerignore") if not ignored(name)])

    stale = [name for name, make in make_tables.DOCS.items() if not (ROOT / "docs" / name).exists() or (ROOT / "docs" / name).read_text(encoding="utf-8") != make()]
    ok("generated documents are up to date (python tools/make_tables.py --docs)", stale)

    numbers, wrong = counts(), []
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        text = path.read_text(encoding="utf-8")
        for label, value in numbers.items():
            for found in re.findall(r"\b(\d+) " + re.escape(label) + r"\b", text):
                if int(found) != value:
                    wrong.append(f"{path.name}: '{found} {label}' but the code has {value}")
    ok("numbers quoted in README.md and docs/ match the code", wrong)

    api = ROOT / "docs" / "api.md"
    text = api.read_text(encoding="utf-8") if api.exists() else ""
    routes = {r.path for r in app.routes if getattr(r, "include_in_schema", False) and r.path.startswith("/api/")}
    ok("every API address is described in docs/api.md", {r for r in routes if r not in text})

    wrong = []
    for name in ("requirements.txt", "requirements-full.txt", "requirements-dev.txt"):
        path = ROOT / name
        for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
            m = re.fullmatch(r"([A-Za-z0-9_.\-\[\]]+)==([^\s#]+).*", line.strip())
            if m:
                package = m.group(1).split("[")[0]
                try:
                    installed = metadata.version(package)
                except metadata.PackageNotFoundError:
                    installed = "not installed"
                if installed != m.group(2):
                    wrong.append(f"{name}: {package} pinned {m.group(2)}, installed {installed}")
            elif line.strip() and not line.strip().startswith(("#", "-r")):
                wrong.append(f"{name}: '{line.strip()}' has no pinned version")
    ok("package versions are pinned and match the installed ones", wrong)
    return results


def main():
    failed = 0
    for name, problems in checks():
        print(("OK    " if not problems else "FAIL  ") + name)
        for problem in problems:
            print("        " + str(problem))
        failed += bool(problems)
    print(f"\n{failed} check(s) failed." if failed else "\nEverything is consistent.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
