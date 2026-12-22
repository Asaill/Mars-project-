"""Every setting MARS reads, in one table.

Values come from the environment (or from .env when the server is started with --env-file) and are
read when they are needed, so a test or a tool can change one without restarting anything.
The table is also the source of the configuration appendix in the report (tools/make_tables.py).
"""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SETTINGS = {
    # name: (default, type, meaning)
    "LLM_MODEL": ("rules", str, "Analysis method when the request names none: 'rules', or a LiteLLM model id such as ollama/qwen2.5:3b"),
    "OLLAMA_API_BASE": ("http://localhost:11434", str, "Address of the local Ollama server"),
    "LLM_TIMEOUT": (180, int, "Seconds to wait for one model reply"),
    "LLM_NUM_CTX": (8192, int, "Context window requested from a local model, in tokens"),
    "LLM_MAX_TOKENS": (700, int, "Longest reply the model may write, in tokens"),
    "LLM_TEMPERATURE": (0.2, float, "Sampling temperature"),
    "LLM_ATTEMPTS": (3, int, "Calls made before the rules are used instead"),
    "LLM_REPAIR": (True, bool, "Send unsupported statements back to the model once for a corrected answer"),
    "PROMPT_VERSION": ("v3", str, "Prompt templates in agent_three/templates: v1, v2, v3 or v4"),
    "PROMPT_TOKEN_BUDGET": (3000, int, "Largest evidence block sent to the model, in tokens"),
    "HIDE_FAMILY_NAMES": (True, bool, "Remove malware family names from the text given to the model"),
    "TOP_API_CALLS": (30, int, "How many of the most frequent API calls are kept in the summary"),
    "MAX_LIST_ITEMS": (30, int, "Longest list of files, registry keys or commands kept in the summary"),
    "PRICE_INPUT_PER_MTOK": (0.0, float, "Price of one million prompt tokens, in US dollars (0 for a local model)"),
    "PRICE_OUTPUT_PER_MTOK": (0.0, float, "Price of one million reply tokens, in US dollars (0 for a local model)"),
    "CAPE_URL": ("", str, "Address of the CAPE server; empty means stored reports only"),
    "CAPE_TOKEN": ("", str, "API token of the CAPE server"),
    "CAPE_POLL_SECONDS": (10, int, "Seconds between two status checks of a running CAPE task"),
    "CAPE_TIMEOUT": (600, int, "Seconds to wait for a CAPE task before giving up"),
    "CAPE_RESUBMIT": (1, int, "How many times a failed CAPE task is submitted again"),
    "DATABASE_URL": ("", str, "PostgreSQL address; empty means the SQLite file in MARS_DB"),
    "MARS_DB": (str(ROOT / "mars.db"), str, "SQLite file used when DATABASE_URL is empty"),
    "REDIS_URL": ("", str, "Redis address for the result cache; empty switches the cache off"),
    "CACHE_TTL": (86400, int, "Seconds a cached result is kept"),
    "MARS_USERS": ("", str, "Accounts as name:role:password-hash, separated by commas (tools/make_user.py); empty switches login off"),
    "MARS_SECRET": ("", str, "Key that signs the login cookie; required when MARS_USERS is set"),
    "SESSION_HOURS": (8, int, "Hours a login stays valid"),
    "MAX_UPLOAD_MB": (100, int, "Largest upload accepted, in megabytes"),
    "WORKERS": (2, int, "Analyses that run at the same time"),
}  # fmt: skip


def get(name):
    default, kind, _ = SETTINGS[name]
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    if kind is bool:
        return raw.strip().lower() in ("1", "true", "yes", "on")
    try:
        return kind(raw)
    except ValueError:
        raise ValueError(f"Setting {name} needs a value of type {kind.__name__}.") from None


def describe():
    """Rows for the configuration table: name, default, meaning. Secrets are never printed."""
    hidden = {"CAPE_TOKEN", "MARS_SECRET", "MARS_USERS"}
    return [
        {"name": name, "default": "" if name in hidden else str(default).replace(str(ROOT), "<project folder>"), "meaning": meaning}
        for name, (default, _, meaning) in SETTINGS.items()
    ]
