"""The analysis methods a user can choose."""

import requests

from app import config


def default_model():
    return config.get("LLM_MODEL")


def list_models():
    out = [{"id": "rules", "label": "Without a model (rules only)"}]
    try:
        tags = requests.get(config.get("OLLAMA_API_BASE") + "/api/tags", timeout=2).json()
        for m in tags.get("models", []):
            out.append({"id": "ollama/" + m["name"], "label": m["name"] + " (local model, Ollama)"})
    except Exception:
        pass  # Ollama is not running: only the configured model and the rules remain
    cfg = default_model()
    if cfg and all(x["id"] != cfg for x in out):
        out.append({"id": cfg, "label": cfg + " (configured)"})
    return out
