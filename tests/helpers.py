"""Shared pieces of the tests: a client, small CAPE-shaped reports and canned model answers."""

import json

from fastapi.testclient import TestClient

from agent_one import cape_client
from agent_two.preprocess import preprocess
from app import server
from examples.build import SELF, USER, call, process, report  # noqa: F401  (re-exported)

client = TestClient(server.app)
STORED = sorted(p.stem for p in cape_client.REPORTS.glob("*.json"))
SAMPLE = STORED[0]
EXE = USER + "\\Downloads\\sample.exe"


def one(calls, signatures=(), summary=None, name="sample.exe", **extra):
    """A report with one process that makes the given calls."""
    return report(name, [process(1000, name, EXE, list(calls))], signatures, summary, **extra)


def summary_of(calls=(), signatures=(), summary=None, **extra):
    return preprocess(one(calls, signatures, summary, **extra))


def names(s):
    return {b["name"] for b in s["behaviours"]}


def analyze(wait=True, **fields):
    """POST /api/analyze. Keyword 'upload' sends a report as a JSON file."""
    upload = fields.pop("upload", None)
    files = {"file": (fields.pop("filename", "report.json"), json.dumps(upload).encode())} if upload is not None else None
    return client.post("/api/analyze" + ("?wait=true" if wait else ""), data=fields or None, files=files)


def answer(**changes):
    """A valid model reply in the six-key format of prompt v3."""
    base = {
        "behavioral_summary": "The sample ran and exited.",
        "threat_type": "Unknown",
        "mitre_techniques": [],
        "iocs": [],
        "mitigation": [],
        "confidence": 40,
    }
    return json.dumps({**base, **changes})


def fake_model(monkeypatch, *replies):
    """Make agent_four.llm.call return the given replies in turn (an Exception is raised instead)."""
    from agent_four import llm

    queue, seen = list(replies), []

    def call_(model, messages, meta):
        seen.append(messages)
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(reply, Exception):
            raise reply
        meta["prompt_tokens"] += 100
        meta["completion_tokens"] += 20
        meta["total_tokens"] += 120
        meta["tokens"] = 120
        meta["cost"] = llm.cost_of(meta["prompt_tokens"], meta["completion_tokens"])
        return reply

    monkeypatch.setattr(llm, "call", call_)
    monkeypatch.setattr(llm.time, "sleep", lambda seconds: None)
    monkeypatch.setenv("LLM_MODEL", "ollama/test-model")
    return seen
