"""Agent 1: input checks, hashing, cache lookup and the choice between replay, upload and live CAPE.

An uploaded file is handled in memory only. MARS never writes it to disk and never runs it; an
executable is either looked up by its hash or passed on to the CAPE server.
"""

import hashlib
import json
import re

from agent_three import prompt
from app import config
from database import cache
from database.db import db, execute

from . import cape_client


def limit():
    return config.get("MAX_UPLOAD_MB") * 1024 * 1024


def clean_name(name):
    base = str(name or "").replace("\\", "/").split("/")[-1]
    return re.sub(r"[^\w. ()-]", "_", base).strip(". ")[:160] or "sample"


def lookup(sha, model):
    """Recover an uploaded report by hash if no replay file exists."""
    with db() as c:
        rows = execute(c, "select id,data from runs where sha=? order by id desc", (sha,)).fetchall()
    for rid, data in rows:
        run = json.loads(data)
        if run.get("prompt_version") == prompt.version() and run["evaluation"].get("requested_model") == model:
            return {**run, "id": rid, "cache": "HISTORY"}


def cache_key(origin, sha, model):
    """Everything that changes the result is part of the key, so an old result is never reused."""
    v = prompt.version()
    templates = tuple((prompt.TEMPLATES / f"{part}_{v}.j2").stat().st_mtime_ns for part in ("system", "user"))
    switches = (config.get("HIDE_FAMILY_NAMES"), config.get("PROMPT_TOKEN_BUDGET"), config.get("TOP_API_CALLS"))
    return f"v17:{origin}:{sha}:{model}:{v}:{templates}:{switches}"


def intake(name, data, sha, model):
    """name and data describe an upload (or are empty); sha is a typed hash (or empty)."""
    if data is not None and sha:
        raise ValueError("Choose either a file or a hash.")
    task = None
    if data is not None:
        if not data:
            raise ValueError("The file is empty.")
        if len(data) > limit():
            raise ValueError(f"The file is too large (limit {config.get('MAX_UPLOAD_MB')} MB).")
        name = clean_name(name)
        sha = hashlib.sha256(data).hexdigest()
    else:
        name = ""
    if not re.fullmatch("[a-f0-9]{64}", sha):
        raise ValueError("Enter a valid SHA-256 (64 hexadecimal characters).")
    # Uploaded JSON cannot overwrite a sample's cached result by claiming its hash.
    uploaded = name.lower().endswith(".json")
    path = cape_client.REPORTS / f"{sha}.json"
    origin = "json" if uploaded else str(path.stat().st_mtime_ns) if path.exists() else "cape"
    key = cache_key(origin, sha, model)
    hit = cache.get(key)
    if hit:
        return {"saved": {**hit, "cache": "HIT"}}
    if uploaded:
        raw, source = json.loads(data), "uploaded report"
    else:
        try:
            raw, source, task = cape_client.fetch_report(sha)
        except LookupError:
            if data is None:
                saved = lookup(sha, model)
                if saved:
                    return {"saved": saved}
                raise
            if not config.get("CAPE_URL"):
                raise
            raw, task = cape_client.submit_to_cape(name, data)
            source = "cape"
    if not isinstance(raw, dict) or not isinstance(raw.get("behavior"), dict):
        raise ValueError("Expected a CAPE report with a behavior object.")
    target = (raw.get("target") or {}).get("file") or {}
    claimed = str(target.get("sha256") or "").lower()
    if claimed and (not re.fullmatch("[a-f0-9]{64}", claimed) or (not uploaded and claimed != sha)):
        raise ValueError("The report's sample SHA-256 is invalid or does not match.")
    return dict(
        raw=raw,
        key=key,
        sha256=claimed or sha,
        source=source,
        cape_task=task,
        hash_source="JSON upload" if uploaded and not claimed else "sample",
        filename=clean_name(target.get("name") or name or "Unknown file"),
    )
