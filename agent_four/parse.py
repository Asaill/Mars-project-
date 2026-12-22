"""Reading and checking the model's reply."""

import json
import re

from agent_five.threat_rules import THREAT_TYPES, rules
from agent_three import prompt

SIX_KEYS = ("behavioral_summary", "threat_type", "mitre_techniques", "iocs", "mitigation", "confidence")
NOTE = re.compile(r"\s*\[[a-z]+(?:, [a-z]+)*\]$")  # what Agent 3 appends to a file or a registry key: " [read, write]"
HIVES = ("HKEY_", "HKLM\\", "HKCU\\", "HKCR\\", "HKU\\")


def indicator(text):
    """An indicator as the model copied it from the prompt, without the notes that the prompt added to it."""
    text = NOTE.sub("", text.strip())
    key, found, _ = text.partition(" = ")  # a registry key is shown with its value
    return key if found and key.upper().startswith(HIVES) else text


def extract_json(text):
    """The JSON object in a reply, whether it stands alone, in a ``` block or inside a sentence."""
    text = str(text or "").strip()
    block = re.search(r"```(?:json)?\s*(.*?)```", text, re.S | re.I)
    if block:
        text = block.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("The reply contains no JSON object") from None
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError as error:
            raise ValueError(f"The reply is not valid JSON ({error.msg})") from None


def parse_reply(text, summary):
    """Return the answer in the internal form, or raise ValueError saying what is wrong with it."""
    out = extract_json(text)
    if not isinstance(out, dict):
        raise ValueError("Expected a JSON object")
    if prompt.version() in ("v3", "v4"):  # the six-key format
        missing = [k for k in SIX_KEYS if k not in out]
        if missing:
            raise ValueError("Missing keys: " + ", ".join(missing))
        out = {
            "threat_type": out["threat_type"],
            "summary": out["behavioral_summary"],
            "techniques": out["mitre_techniques"],
            "mitigations": out["mitigation"],
            "confidence": out["confidence"],
            "iocs": out["iocs"],
            "severity": rules(summary)["severity"],
        }
    for key in ("threat_type", "summary", "techniques", "mitigations", "confidence", "severity"):
        if key not in out:
            raise ValueError("Missing key: " + key)
    if out["severity"] not in ("Low", "Medium", "High", "Critical"):
        raise ValueError("Unknown severity")
    if out["threat_type"] not in THREAT_TYPES:
        raise ValueError(f"Unknown threat type: {str(out['threat_type'])[:40]}")
    if type(out["confidence"]) not in (int, float) or not 0 <= out["confidence"] <= 100:
        raise ValueError("Invalid confidence")
    if not isinstance(out["summary"], str) or not out["summary"].strip():
        raise ValueError("Missing explanation")
    for k in ("techniques", "mitigations", "iocs"):
        items = out.get(k, [])
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            raise ValueError(f"Expected a list of strings in {k}")
    if "iocs" in out:
        out["iocs"] = list(dict.fromkeys(indicator(x) for x in out["iocs"]))
    return {
        k: out[k]
        for k in ("severity", "threat_type", "confidence", "summary", "techniques", "mitigations", "iocs")
        if k in out
    }
