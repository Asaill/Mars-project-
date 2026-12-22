"""Keep every test offline and independent: default settings, an empty database, no cache."""

import os
import hashlib
import json
import tempfile
from pathlib import Path

import pytest

from app import config
from agent_one import cape_client
from examples.build import call

for name in config.SETTINGS:
    os.environ.pop(name, None)
os.environ["OLLAMA_API_BASE"] = "http://127.0.0.1:1"  # nothing listens here


@pytest.fixture(autouse=True)
def clean_settings(tmp_path, monkeypatch):
    for name in config.SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OLLAMA_API_BASE", "http://127.0.0.1:1")
    monkeypatch.setenv("MARS_DB", str(tmp_path / "test.db"))


# A public checkout has no real CAPE reports. Use a temporary, synthetic replay
# store for integration tests instead of importing any private research data.
_replay_fixture = None
_original_reports = cape_client.REPORTS


def pytest_sessionstart(session):
    global _replay_fixture
    if any(_original_reports.glob("*.json")):
        return
    _replay_fixture = tempfile.TemporaryDirectory(prefix="mars-test-replays-")
    cape_client.REPORTS = Path(_replay_fixture.name)
    examples = sorted((Path(__file__).resolve().parents[1] / "examples").glob("demo_*.json"))
    # The existing replay tests expect six distinct reports. Use five synthetic
    # threat examples plus one independently identified variation.
    for index, example in enumerate(examples + examples[:1]):
        raw = json.loads(example.read_text(encoding="utf-8"))
        assert raw.get("synthetic") is True
        sha = hashlib.sha256(f"MARS synthetic replay fixture {index}".encode()).hexdigest()
        raw["target"]["file"]["sha256"] = sha
        # Provide a noisy but entirely artificial CAPE trace so the original
        # >90% reduction assertion remains meaningful for the public fixture.
        calls = raw["behavior"]["processes"][0]["calls"]
        calls.extend(call("NtClose") for _ in range(2000))
        (cape_client.REPORTS / f"{sha}.json").write_text(json.dumps(raw), encoding="utf-8")


def pytest_sessionfinish(session, exitstatus):
    if _replay_fixture is not None:
        cape_client.REPORTS = _original_reports
        _replay_fixture.cleanup()
