"""Agent 1 against a simulated CAPE server (tests/fake_cape.py). No live sandbox is involved."""

import hashlib

import pytest
import requests

from agent_one import cape_client
from examples.build import DEMOS
from tests.fake_cape import FakeCape
from tests.helpers import SAMPLE, client

UNKNOWN = "ab" * 32


def test_stored_report_is_used_before_the_sandbox_is_asked(monkeypatch):
    cape = FakeCape().install(monkeypatch, cape_client)
    raw, source, task = cape_client.fetch_report(SAMPLE)
    assert source == "replay" and task is None and cape.requests == []


def test_the_newest_finished_task_of_a_hash_is_downloaded(monkeypatch):
    tasks = [
        {"id": 7, "status": "reported", "completed_on": "2026-01-03 10:00:00"},
        {"id": 9, "status": "failed_analysis", "completed_on": "2026-01-09 10:00:00"},
        {"id": 8, "status": "reported", "completed_on": "2026-01-05 10:00:00"},
        {"id": 10, "status": "running", "completed_on": None},
    ]
    cape = FakeCape(reports={8: {"behavior": {}, "info": {"id": 8}}}, tasks=tasks).install(monkeypatch, cape_client)
    raw, source, task = cape_client.fetch_report(UNKNOWN)
    assert (source, task, raw["info"]["id"]) == ("cape", 8, 8)
    assert [r[1] for r in cape.requests] == [f"/apiv2/tasks/search/sha256/{UNKNOWN}/", "/apiv2/tasks/get/report/8/"]


def test_no_finished_task_means_no_report(monkeypatch):
    FakeCape(tasks=[{"id": 3, "status": "running"}]).install(monkeypatch, cape_client)
    with pytest.raises(LookupError):
        cape_client.fetch_report(UNKNOWN)
    with pytest.raises(ValueError):
        cape_client.fetch_report("not-a-hash")


def test_submit_waits_until_the_task_is_reported(monkeypatch):
    cape = FakeCape(reports={101: {"behavior": {}}}, statuses={101: ["pending", "running", "completed", "reported"]}).install(monkeypatch, cape_client)
    assert cape_client.submit_to_cape("demo.exe", b"MZ") == ({"behavior": {}}, 101)
    assert cape.submitted == [("demo.exe", b"MZ")]
    assert [r[1] for r in cape.requests].count("/apiv2/tasks/status/101/") == 4


def test_a_failed_task_is_submitted_once_more(monkeypatch):
    cape = FakeCape(reports={102: {"behavior": {}}}, statuses={101: ["running", "failed_analysis"], 102: ["reported"]}).install(monkeypatch, cape_client)
    assert cape_client.submit_to_cape("demo.exe", b"MZ") == ({"behavior": {}}, 102)
    assert len(cape.submitted) == 2
    # with no resubmission allowed, the failure is reported
    monkeypatch.setenv("CAPE_RESUBMIT", "0")
    cape = FakeCape(statuses={101: ["failed_processing"]}).install(monkeypatch, cape_client)
    with pytest.raises(RuntimeError, match="CAPE analysis failed"):
        cape_client.submit_to_cape("demo.exe", b"MZ")
    assert len(cape.submitted) == 1


def test_timeout_and_token(monkeypatch):
    monkeypatch.setenv("CAPE_TOKEN", "secret-token")
    cape = FakeCape(statuses={101: ["running"]}).install(monkeypatch, cape_client)
    with pytest.raises(TimeoutError):
        cape_client.submit_to_cape("demo.exe", b"MZ", timeout=0)
    assert all(headers == {"Authorization": "Token secret-token"} for _, _, headers in cape.requests)


def test_executable_upload_goes_to_the_sandbox_and_the_result_is_analysed(monkeypatch):
    data = b"MZ\x90\x00 pretend program"
    report = DEMOS["demo_ransomware.json"]()
    report["target"]["file"]["sha256"] = hashlib.sha256(data).hexdigest()
    cape = FakeCape(reports={101: report}, statuses={101: ["running", "reported"]}).install(monkeypatch, cape_client)
    run = client.post("/api/analyze?wait=true", files={"file": ("invoice.exe", data)}).json()
    assert run["source"] == "cape" and run["cape_task"] == 101 and run["report"]["threat_type"] == "Ransomware"
    assert cape.submitted == [("invoice.exe", data)]
    # a report for another sample is refused
    report["target"]["file"]["sha256"] = "cd" * 32
    cape = FakeCape(reports={101: report}).install(monkeypatch, cape_client)
    r = client.post("/api/analyze?wait=true", files={"file": ("invoice.exe", data)})
    assert r.status_code == 400 and "does not match" in r.json()["detail"]


def test_sandbox_problems_become_clear_answers(monkeypatch):
    cape = FakeCape().install(monkeypatch, cape_client)

    def down(*args, **kwargs):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(cape_client.requests, "get", down)
    r = client.post("/api/analyze?wait=true", data={"sha256": UNKNOWN})
    assert r.status_code == 502 and r.json()["detail"] == "CAPE unavailable. Check the server and try again."
    monkeypatch.setattr(cape_client.requests, "get", cape.get)
    monkeypatch.setenv("CAPE_TIMEOUT", "0")
    cape.statuses = {101: ["running"]}
    r = client.post("/api/analyze?wait=true", files={"file": ("a.exe", b"MZ")})
    assert r.status_code == 504 and "timed out" in r.json()["detail"]
