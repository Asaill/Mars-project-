"""Evidence check: every statement in an answer must be backed by the evidence summary.

The check looks at seven things, and returns one flag for each statement it cannot support:
  1. indicators (URLs, IP addresses, domains, file paths, file names, registry keys, hashes, e-mail
     addresses and CVE numbers) that do not occur in the summary; indicators written in a
     "defanged" form (hxxp://, example[.]com) are read as the real ones;
  2. mutex names that do not occur in the summary;
  3. ATT&CK technique numbers that the evidence rules do not allow;
  4. behaviours named in the text (persistence, encryption, keylogging and so on) without evidence:
     the table claims.json lists the behaviours, the words that name them and their evidence;
  5. Windows programs said to have been run that the summary does not contain;
  6. malware family names that the model was not shown: the names of a dictionary and of the
     report, and any other name used the way a family name is used ("the X worm", "a variant of X");
  7. a threat type that the scored evidence table does not support.

What the check cannot see: an invented argument added to a real command line, an invented name
that follows a space inside an otherwise real path or key, and a behaviour that is described with
words the table does not list. docs/evidence_check.md gives the measured rates.
"""

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path

from .categories import FAM
from .techniques import evidence
from .threat_rules import TYPES, nothing_suspicious, scores

FILE_ENDINGS = (".exe", ".dll", ".ocx", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk",
                ".tmp", ".dat", ".inf", ".txt", ".log", ".ini", ".xml", ".json", ".db", ".sqlite", ".zip", ".msi")  # fmt: skip
INDICATORS = {
    "URL": r"https?://[^\s\"'<>\])]+",
    "IP address": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.]*\w)",
    "file path": r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n\s]+(?: [^\\/:*?\"<>|\r\n\s]+)*?\.[A-Za-z0-9]{1,5}\b|\b[A-Za-z]:\\[^\s\"']+",
    "registry key": r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[^\s\"',;]+",
    "hash": r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b",
    "e-mail address": r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b",
    "CVE": r"\bCVE-\d{4}-\d{4,7}\b",
    "file name": r"(?<![\w\\/.-])[\w$~()-]+\.(?:exe|dll|sys|scr|bat|cmd|ps1|vbs|hta|lnk|inf)\b",
    "domain": r"(?<![\w@\\/.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])",
}
# A name that follows the word "mutex". Plain lower-case words ("mutex that prevents ...") are not names.
MUTEX = re.compile(r"\bmutex(?:es)?(?: (?:named|called|name|object))?[ :]+[(\"'`]?([^\s\"'`,;()]{4,})", re.I)
TABLE = json.loads(Path(__file__).with_name("claims.json").read_text(encoding="utf-8"))
CLAIMS = TABLE["claims"]
UTILITIES = TABLE["utilities"]
NEGATION = re.compile(r"\b(?:no|not|without|none|never|neither|nor|lack\w*|absen\w*|unable|cannot|can't|didn't|doesn't|isn't|wasn't)\b", re.I)
# Family names that are also ordinary words.
AMBIGUOUS = {"stop", "autorun", "snake"}


def strings(x):
    if isinstance(x, dict):
        return [t for k, v in x.items() for t in [str(k), *strings(v)]]
    if isinstance(x, list):
        return [t for v in x for t in strings(v)]
    return [str(x)]


def corpus(s):
    """All text of the summary, in lower case. An indicator is supported when it occurs here."""
    return "\n".join(strings({k: v for k, v in s.items() if k not in ("stats", "family_names")})).lower()


def occurs(token, text):
    """True when the token stands in the text as a whole item, not as a piece of a longer one."""
    # A folder written with its closing backslash is supported by any path below it.
    tail = "" if token.endswith(("\\", "/")) else r"(?![\w])"
    return re.search(r"(?<![\w.])" + re.escape(token) + tail, text) is not None


def refang(text):
    """Read 'defanged' indicators as the real ones: hxxp://a[.]example -> http://a.example."""
    text = re.sub(r"\bh(xx|\*\*)p(s?)(?=\[?:)", lambda m: "http" + m.group(2), text, flags=re.I)
    text = re.sub(r"\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?", ".", text, flags=re.I)
    text = re.sub(r"\[\s?(://|:)\s?\]", lambda m: m.group(1), text)
    return re.sub(r"\s?[\[({]\s?(?:@|at)\s?[\])}]\s?", "@", text, flags=re.I)


def negated(text, start):
    """Is the word at this position part of a denial such as 'no evidence of persistence'?"""
    sentence = re.split(r"(?<=[.!?;])\s", text[:start])[-1]
    return NEGATION.search(sentence) is not None


def scan(text, s, known_text):
    """Return (unsupported indicators, the text with every indicator blanked out)."""
    flags = []
    # Known paths, keys, URLs and commands are taken out first, so that names with spaces
    # ("C:\\Program Files\\...") are matched whole and not cut at the first space. Only a whole item
    # is taken out: a known folder or key that is followed by a further part stays, and is then
    # checked together with that part.
    known = sorted({v for k in ("files", "deleted_files", "registry_keys", "urls", "url_strings", "trusted_urls", "commands", "mutexes") for v in s.get(k, [])}, key=len, reverse=True)
    rest = refang(text)
    for item in known:
        if len(item) >= 6:
            rest = re.sub(r"(?<![\w\\/.-])" + re.escape(item) + r"(?![\w\\/]|\.\w)", lambda m: " " * len(m.group(0)), rest, flags=re.I)
    for kind, pattern in INDICATORS.items():
        for match in re.finditer(pattern, rest, re.I if kind == "domain" else 0):
            token = match.group(0).rstrip(".,;:)'\"")
            low = token.lower()
            if kind == "domain" and (low.endswith(FILE_ENDINGS) or re.fullmatch(r"[\d.]+", low)):
                continue
            if kind == "IP address" and not all(int(p) <= 255 for p in low.split(":")[0].split(".")):
                continue
            if not occurs(low, known_text) and not (kind == "IP address" and occurs(low.split(":")[0], known_text) and ":" not in low):
                flags.append(token)
            rest = rest[: match.start()] + " " * len(match.group(0)) + rest[match.end() :]
    for match in MUTEX.finditer(rest):
        token = match.group(1).rstrip(".,;:)'\"")
        if len(token) >= 4 and not re.fullmatch(r"[a-z]+", token):
            if not occurs(token.lower(), known_text):
                flags.append(token)
            rest = rest[: match.start(1)] + " " * len(match.group(1)) + rest[match.end(1) :]
    return flags, rest


def claim_supported(claim, s, ev, table):
    """Is there evidence for this behaviour: a technique, a behaviour pattern, a signature, a threat type or a filled list?"""
    if set(claim.get("techniques", ())) & set(ev):
        return True
    if set(claim.get("behaviours", ())) & {b["name"] for b in s.get("behaviours", [])}:
        return True
    names = [g.get("name", "") for g in s.get("signatures", [])]
    if any(fnmatchcase(name, pattern) for pattern in claim.get("signatures", ()) for name in names):
        return True
    if table and any(table[kind]["met"] for kind in claim.get("types", ())):
        return True
    return any(s.get(key) for key in claim.get("lists", ()))


def unsupported_claims(prose, s, ev, table=None):
    """Behaviours and programs that the text names without evidence. Denials ("no sign of ...") are not claims."""
    flags = []
    for claim in CLAIMS:
        if claim_supported(claim, s, ev, table):
            continue
        if any(not negated(prose, m.start()) for m in re.finditer(claim["words"], prose, re.I)):
            flags.append("unsupported claim: " + claim["name"])
    known_text = corpus(s)
    for program in UTILITIES:
        name = program.removesuffix(".exe")
        if name in known_text:
            continue
        if any(not negated(prose, m.start()) for m in re.finditer(r"(?<![\w\\.-])" + re.escape(name) + r"(?:\.exe)?(?![\w-])", prose, re.I)):
            flags.append("unsupported program: " + name)
    return flags


# A name used the way a family name is used: "the Conficker worm", "a variant of Qakbot".
NAMED = re.compile(
    r"\b([A-Z][A-Za-z0-9]{2,})\s+(?:family|variant|ransomware|trojan|worm|stealer|infostealer|botnet|loader|dropper|banker|backdoor|malware|keylogger|campaign)\b"
    r"|\b(?:known as|variant of|strain of|sample of|member of the|belongs to the)\s+(?:the\s+)?([A-Z][A-Za-z0-9]{2,})"
)
# Capitalised words that stand in those places without being a family name.
NOT_NAMES = {w.lower() for w in (
    "This The That These Those Its Their Our Each Another Some Any One Such Known New Old Windows Microsoft Linux Android Office Word Excel PowerShell Python Delphi AutoIt Java "
    "JavaScript NET Remote Access Trojan Ransomware Worm Loader Dropper Stealer InfoStealer Info RAT Botnet Bot Benign Unknown Generic Malicious Suspicious Banking Commodity "
    "Common Typical Possible Potential Suspected Likely Fileless Polymorphic Wiper Spyware Adware Rootkit Miner Backdoor Keylogger Malware CAPE YARA MARS MITRE SOC LLM API DLL"
).split()}


def unsupported_families(text, s, families_shown, known_text=""):
    """Family names of the dictionary or of the report, and other names used as a family name, that the model was not shown."""
    allowed = {n.lower() for n in s.get("family_names", [])} if families_shown else set()
    names = ({*FAM} | {n.lower() for n in s.get("family_names", []) if len(n) >= 4}) - AMBIGUOUS - allowed
    low = text.lower()
    found = [n for n in sorted(names) if re.search(r"(?<![a-z0-9])" + re.escape(n) + r"(?![a-z0-9])", low)]
    for match in NAMED.finditer(text):
        name = (match.group(1) or match.group(2)).lower()
        if name in NOT_NAMES or name in allowed or name in found or re.fullmatch(r"t\d{4}", name) or occurs(name, known_text) or negated(text, match.start()):
            continue
        found.append(name)
    return ["unsupported family: " + n for n in found]


def type_supported(kind, s, ev, table):
    """A specific type needs at least two points in the evidence table; Benign needs a clean trace."""
    if kind == "Unknown":
        return True
    if kind == "Benign":
        return nothing_suspicious(s, ev, table)
    if kind == "Trojan":
        return table["Trojan"]["points"] >= 2 or bool(ev)
    return kind in TYPES and table[kind]["points"] >= 2


def check(s, out, families_shown=False):
    """Return the unsupported statements of one answer, in the order they were found, without repeats."""
    ev = evidence(s)
    table = scores(s)
    text = "\n".join(strings({k: v for k, v in out.items() if k not in ("confidence", "severity")}))
    known_text = corpus(s)
    found, _ = scan(text, s, known_text)
    flags = [t for t in out.get("techniques", []) if t not in ev]
    flags += found
    flags += [x for x in out.get("iocs", []) if not occurs(refang(str(x)).lower().rstrip(".,;:"), known_text)]
    flags += [t for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", text) if t not in ev]
    # Behaviours are looked for in the explanation only, after its indicators are blanked out,
    # so that a name such as "keylogger.exe" is checked as a file name and not read as a claim.
    flags += unsupported_claims(scan(str(out.get("summary", "")), s, known_text)[1], s, ev, table)
    flags += unsupported_families(text, s, families_shown, known_text)
    if not type_supported(out.get("threat_type"), s, ev, table):
        flags.append("unsupported classification: " + str(out.get("threat_type")))
    return list(dict.fromkeys(flags))
