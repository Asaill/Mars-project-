"""Agent 3: the system and user prompts, from versioned templates, within a token budget."""

import json
import math
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from agent_five.techniques import ATTACK_VERSION, MITRE, evidence
from agent_five.threat_rules import THREAT_TYPES
from app import config

TEMPLATES = Path(__file__).parent / "templates"
ENV = Environment(loader=FileSystemLoader(TEMPLATES), undefined=StrictUndefined)
VERSIONS = ("v1", "v2", "v3", "v4")
FAMILY_SIGNATURES = ("cape_detected_threat", "cape_extracted_content")

# What the model is given, most important first. When the block is over the budget, items are
# removed from the END of this list first, one item at a time, down to the number kept in brackets.
ORDER = [
    ("behaviours", 6),
    ("signatures", 5),
    ("connections", 3),
    ("urls", 3),
    ("domains", 3),
    ("ips", 3),
    ("commands", 3),
    ("registry_keys", 3),
    ("files", 5),
    ("security_calls", 5),
    ("yara_rules", 0),
    ("findings", 0),
    ("url_strings", 0),
    ("mutexes", 0),
    ("api_calls", 5),
    ("services", 0),
    ("hashes", 0),
    ("stats", 0),
]


def version():
    v = config.get("PROMPT_VERSION")
    if v not in VERSIONS:
        raise ValueError("Set PROMPT_VERSION to one of: " + ", ".join(VERSIONS) + ".")
    return v


def count_tokens(text, model="rules"):
    """Tokens in the text, and how they were counted.

    With a model chosen, LiteLLM's tokenizer is used (the model's own where LiteLLM has it, tiktoken
    otherwise). Rules-only runs make no call, so one token per four characters is close enough.
    The provider's own figures are recorded after every call (agent_four/llm.py).
    """
    if model and model != "rules":
        try:
            from litellm import token_counter

            return int(token_counter(model=model, text=text)), "LiteLLM tokenizer"
        except Exception:
            pass
    return math.ceil(len(text) / 4), "one token per four characters"


def scrub(text, names):
    """Replace malware family names so that the model has to judge the behaviour, not the label."""
    for name in sorted({n for n in names if len(n) >= 4}, key=len, reverse=True):
        text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", "[family]", text, flags=re.I)
    return text


def model_view(s):
    """The part of the summary that the model sees, in the order of ORDER."""
    hide = config.get("HIDE_FAMILY_NAMES")
    signatures = sorted(
        (g for g in s["signatures"] if not (hide and g["name"] in FAMILY_SIGNATURES)),
        key=lambda g: -(g.get("severity") or 0),
    )
    view = {
        "behaviours": [{"name": b["name"], "evidence": b["detail"]} for b in s["behaviours"]],
        "signatures": [{"name": g["name"], "description": g["description"], **({"marks": g["marks"][:2]} if g.get("marks") else {})} for g in signatures],
        "connections": [c["to"] for c in s["connections"]],
        "urls": s["urls"],
        "domains": s["domains"],
        "ips": s["ips"],
        "commands": s["commands"],
        "registry_keys": [k + (" = " + s["registry_values"][k] if k in s["registry_values"] else "") + f" [{', '.join(s['registry_actions'][k])}]" for k in s["registry_keys"]],
        "files": [f"{f} [{', '.join(s['file_actions'][f])}]" for f in s["files"]],
        "security_calls": s["security_calls"],
        "yara_rules": sorted({h["rule"] for h in s["cape_yara"] if not (hide and h["family"])}),
        "findings": s["findings"],
        "url_strings": s["url_strings"],
        "mutexes": s["mutexes"],
        "api_calls": s["api_calls"],
        "services": s["services"],
        "hashes": s["hashes"][:1],
        "stats": {k: s["stats"][k] for k in ("calls_before", "calls_after_noise", "processes_after") if k in s.get("stats", {})},
    }
    view["network_capture_present"] = s["has_network_section"]
    return {k: v for k, v in view.items() if v not in ([], {}, "")}


def fit(view, budget, model="rules"):
    """Trim the view item by item until it fits the budget. Returns the JSON text and what was done."""
    encode = lambda: json.dumps(view, separators=(",", ":"), ensure_ascii=False).replace("<", "\\u003c")
    size = lambda: count_tokens(encode(), model)[0]
    trimmed = {}

    def drop_one(key):
        value = view[key]
        if isinstance(value, dict):
            value.pop(next(reversed(value)))  # dictionaries are ordered most frequent first
        else:
            value.pop()
        trimmed[key] = trimmed.get(key, 0) + 1
        if not value:
            del view[key]

    room = budget - 40  # leaves space for the note that says what was trimmed
    for floor_round in (True, False):  # first down to the kept number, then, if needed, to nothing
        for key, keep in reversed(ORDER):
            while key in view and size() > room and (len(view[key]) > keep or not floor_round):
                drop_one(key)
        if size() <= room:
            break
    if trimmed:
        view["trimmed"] = trimmed
    if size() > budget or (trimmed and not any(key in view for key, _ in ORDER)):
        view.clear()
        trimmed = {"everything": 1}
        view["trimmed"] = trimmed
    text = encode()
    tokens, method = count_tokens(text, model)
    return text, {"data_tokens": tokens, "token_budget": budget, "counted_with": method, "trimmed": trimmed}


def system_prompt():
    return ENV.get_template(f"system_{version()}.j2").render(threats=THREAT_TYPES, attack_version=ATTACK_VERSION)


def build(s, model="rules"):
    """Return the user prompt and a record of its size and of anything that was trimmed."""
    view = model_view(s)
    names = s.get("family_names", []) if config.get("HIDE_FAMILY_NAMES") else []
    if names:
        view = json.loads(scrub(json.dumps(view, ensure_ascii=False), names))
    data, info = fit(view, max(1, config.get("PROMPT_TOKEN_BUDGET")), model)
    allowed = {i: MITRE[i]["name"] for i in evidence(s)}
    user = ENV.get_template(f"user_{version()}.j2").render(data=data, candidates=json.dumps(list(allowed)), allowed=allowed)
    info.update(prompt_version=version(), family_names_hidden=bool(names), prompt_tokens_estimated=count_tokens(system_prompt() + user, model)[0])
    return user, info


def build_prompt(s, model="rules"):
    return build(s, model)[0]
