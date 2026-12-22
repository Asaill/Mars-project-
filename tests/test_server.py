"""The API: background analysis and its status, input checks, uploads in memory, storage and cache."""

import json
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_one import cape_client
from app import jobs, server
from examples.build import DEMOS
from tests.helpers import SAMPLE, STORED, analyze, answer, client, fake_model, one


def wait_for(analysis_id, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        status = client.get(f"/api/analyses/{analysis_id}").json()
        if status["state"] in ("done", "failed"):
            return status
        time.sleep(0.02)
    raise AssertionError("the analysis did not finish")


def test_analysis_runs_in_the_background_and_reports_its_stage():
    r = analyze(wait=False, sha256=SAMPLE)
    assert r.status_code == 202
    accepted = r.json()
    assert accepted["state"] == "queued" and accepted["status_url"] == f"/api/analyses/{accepted['analysis_id']}"
    status = wait_for(accepted["analysis_id"])
    assert status["state"] == "done" and status["stage"] == 6 and status["error"] is None
    assert status["stages"] == jobs.STAGES and len(status["stages"]) == 6
    run = client.get(f"/api/runs/{status['run_id']}").json()
    assert run["analysis_id"] == accepted["analysis_id"] and run["sha256"] == SAMPLE and run["source"] == "replay"
    assert [p["agent"][0] for p in run["pipeline"]] == list("123456")
    assert {p["analysis_id"] for p in run["pipeline"]} == {accepted["analysis_id"]}
    assert client.get("/api/analyses/unknown").status_code == 404


def test_a_failure_in_the_background_is_reported_by_the_status():
    r = analyze(wait=False, sha256="0" * 64)
    status = wait_for(r.json()["analysis_id"])
    assert status["state"] == "failed" and status["error"]["status"] == 404 and "No CAPE report" in status["error"]["detail"]
    assert status["run_id"] is None


def test_every_stored_report_can_be_analysed_and_downloaded():
    for sha in STORED:
        run = analyze(sha256=sha).json()
        raw = json.loads((cape_client.REPORTS / f"{sha}.json").read_text(encoding="utf-8"))
        assert run["sha256"] == sha and run["evaluation"]["model"] == "offline-rules"
        assert run["report"]["synthetic"] == bool(raw.get("synthetic", False))
        text = client.get(f"/api/runs/{run['id']}/download")
        assert text.headers["content-disposition"] == f"attachment; filename=mars-{run['id']}.md"
        assert "# MARS report" in text.text and sha in text.text and "MITRE ATT&CK (version 20.1)" in text.text
    assert len(client.get("/api/runs").json()) == len(STORED)


def test_wrong_input_gets_a_clear_answer():
    assert analyze(sha256="xyz").json()["detail"].startswith("Enter a valid SHA-256")
    assert analyze().status_code == 400
    assert analyze(sha256=SAMPLE, upload={"behavior": {}}).json()["detail"] == "Choose either a file or a hash."
    assert client.post("/api/analyze", files={"file": ("empty.json", b"")}).json()["detail"] == "The file is empty."
    assert client.post("/api/analyze?wait=true", files={"file": ("bad.json", b"{not json")}).status_code == 400
    for broken in ([1, 2], {"no_behavior": 1}, {"behavior": {"processes": "x"}}, {"behavior": {"summary": {"files": [1]}}}):
        r = analyze(upload=broken)
        assert r.status_code == 400 and "CAPE" in r.json()["detail"]
    assert analyze(sha256="0" * 64).status_code == 404
    assert analyze(sha256=SAMPLE, model="gpt-unknown").json()["detail"] == "Unknown analysis method."
    assert client.get("/api/runs/999").status_code == 404
    mismatch = analyze(upload={"behavior": {}, "target": {"file": {"sha256": "nothex"}}})
    assert mismatch.status_code == 400 and "SHA-256" in mismatch.json()["detail"]


def test_upload_limit(monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    body = json.dumps({"behavior": {}, "padding": "x" * (1024 * 1024 + 10)}).encode()
    r = client.post("/api/analyze?wait=true", files={"file": ("big.json", body)})
    assert r.status_code == 413 and "limit 1 MB" in r.json()["detail"]
    # a body far over the limit is refused from its length, before it is read
    r = client.post("/api/analyze", content=b"x" * (3 * 1024 * 1024), headers={"content-type": "multipart/form-data; boundary=x"})
    assert r.status_code == 413


def test_an_upload_is_never_written_to_disk(monkeypatch):
    def no_disk(self):
        raise AssertionError("the upload was moved to a temporary file")

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", no_disk)
    raw = DEMOS["demo_rat.json"]()
    raw["padding"] = "x" * (3 * 1024 * 1024)  # three megabytes: more than the framework keeps in memory by default
    r = analyze(upload=raw)
    assert r.status_code == 200 and r.json()["report"]["threat_type"] == "RAT"


def test_an_executable_is_only_hashed_when_no_sandbox_is_configured(monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", lambda self: (_ for _ in ()).throw(AssertionError("written to disk")))
    before = set(tmp_path.iterdir())
    r = client.post("/api/analyze?wait=true", files={"file": ("../../evil name.exe", b"MZ\x90\x00" + b"\x00" * 2000)})
    assert r.status_code == 404 and "No CAPE report exists for this hash" in r.json()["detail"]
    assert set(tmp_path.iterdir()) - before <= {tmp_path / "test.db"}


def test_uploaded_report_is_stored_and_can_be_reopened_by_its_hash():
    raw = DEMOS["demo_worm_botnet.json"]()
    run = analyze(upload=raw, filename="..\\..\\my report.json").json()
    assert run["source"] == "uploaded report" and run["report"]["synthetic"] and run["report"]["threat_type"] == "Worm/Botnet"
    assert run["filename"] == "photos_2026.exe" and run["sha256"] == raw["target"]["file"]["sha256"]
    again = analyze(sha256=run["sha256"]).json()
    assert again["id"] == run["id"] and again["cache"] == "HISTORY"
    # a report without a sample hash is filed under the hash of the upload itself
    bare = analyze(upload={"behavior": {"processes": [], "summary": {}}}).json()
    assert bare["hash_source"] == "JSON upload" and len(bare["sha256"]) == 64


def test_file_name_from_the_report_is_cleaned():
    raw = one([], name="..\\..\\<script>alert(1)</script>.exe")
    run = analyze(upload=raw).json()
    assert "<" not in run["filename"] and "\\" not in run["filename"] and "/" not in run["filename"]


def test_feedback_is_saved_with_the_user_and_counted_per_threat_type():
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    assert client.post(f"/api/feedback/{run['id']}", json={"rating": "up", "comment": "Clear and useful"}).json() == {"saved": True}
    assert client.post(f"/api/feedback/{run['id']}", json={"rating": "down"}).is_success
    assert client.post(f"/api/feedback/{run['id']}", json={"rating": "maybe"}).status_code == 400
    assert client.post(f"/api/feedback/{run['id']}", json={"rating": "up", "comment": "x" * 1001}).status_code == 400
    assert client.post("/api/feedback/999", json={"rating": "up"}).status_code == 404
    admin = client.get("/api/admin").json()
    assert admin["feedback"] == [{"threat": "RAT", "up": 1, "down": 1}]
    assert admin["comments"] == [{"id": run["id"], "rating": "up", "comment": "Clear and useful", "at": admin["comments"][0]["at"], "user": "local"}]
    assert admin["runs"] == 1 and admin["methods"][0]["method"] == "offline-rules"


def test_flagged_run_is_listed_and_can_be_marked_as_reviewed(monkeypatch):
    monkeypatch.setenv("LLM_REPAIR", "false")
    fake_model(monkeypatch, answer(behavioral_summary="It contacts http://evil.demo-other.example/ and encrypts files."))
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    claims = run["evaluation"]["unsupported_claims"]
    assert claims == ["http://evil.demo-other.example/", "unsupported claim: encryption"] and run["report"]["review_needed"]
    assert run["model_output"]["summary"].startswith("It contacts")  # the original answer is kept for the team
    flagged = client.get("/api/admin").json()["flagged"]
    assert flagged == [{"id": run["id"], "sha256": run["sha256"], "claims": claims, "reviewed": None, "reviewed_by": None}]
    assert client.post(f"/api/runs/{run['id']}/review").json() == {"reviewed": True, "flags": 2}
    after = client.get("/api/admin").json()["flagged"][0]
    assert after["reviewed"] and after["reviewed_by"] == "local"
    clean = analyze(upload=DEMOS["demo_worm_botnet.json"](), model="rules").json()
    assert client.post(f"/api/runs/{clean['id']}/review").status_code == 400


def test_fallback_is_labelled_and_not_cached(monkeypatch):
    store = {}
    monkeypatch.setattr(server.cache, "put", store.__setitem__)
    fake_model(monkeypatch, "not json")
    run = analyze(sha256=SAMPLE).json()
    assert run["evaluation"]["fell_back"] and "Rules used instead" in run["evaluation"]["note"] and run["model_output"] is None
    assert store == {}
    assert "Rules used instead" in client.get(f"/api/runs/{run['id']}/download").text


def test_several_analyses_at_once_and_a_database_failure(tmp_path, monkeypatch):
    with ThreadPoolExecutor(max_workers=3) as pool:
        runs = list(pool.map(lambda sha: analyze(sha256=sha).json(), STORED[:3]))
    assert [r["sha256"] for r in runs] == STORED[:3] and len({r["id"] for r in runs}) == 3
    started = [analyze(wait=False, sha256=sha).json()["analysis_id"] for sha in STORED]
    assert all(wait_for(a)["state"] == "done" for a in started)
    monkeypatch.setenv("MARS_DB", str(tmp_path))  # a folder, not a file
    assert client.get("/api/runs").status_code == 503
    assert client.get("/api/health").json() == {"status": "degraded", "database": False, "cache": "off"}
    r = analyze(sha256=STORED[0])
    assert r.status_code == 503 and r.json()["detail"].startswith("Database unavailable")


def test_cache_returns_the_stored_run_and_keeps_different_inputs_apart(monkeypatch):
    store = {}
    monkeypatch.setattr(server.cache, "put", store.__setitem__)
    monkeypatch.setattr(server.cache, "get", store.get)
    first = analyze(sha256=SAMPLE).json()
    again = analyze(sha256=SAMPLE).json()
    assert again["id"] == first["id"] and again["cache"] == "HIT"
    # the same hash claimed by an uploaded report is a different entry
    upload = analyze(upload={"behavior": {}, "target": {"file": {"sha256": SAMPLE}}}).json()
    assert upload["id"] != first["id"]
    # so is another prompt version, another method and another setting that changes the prompt
    monkeypatch.setenv("PROMPT_VERSION", "v2")
    assert analyze(sha256=SAMPLE).json()["id"] not in (first["id"], upload["id"])
    monkeypatch.delenv("PROMPT_VERSION")
    monkeypatch.setenv("HIDE_FAMILY_NAMES", "false")
    assert analyze(sha256=SAMPLE).json()["cache"] != "HIT"
    assert len(store) == 4


def test_a_cache_outage_does_not_lose_the_report(monkeypatch):
    def unavailable():
        raise ConnectionError()

    monkeypatch.setattr(server.cache, "_client", unavailable)
    run = analyze(sha256=SAMPLE).json()
    assert client.get(f"/api/runs/{run['id']}").json()["report"] == run["report"]


def test_methods_and_settings():
    methods = client.get("/api/models").json()
    assert methods["default"] == "rules" and methods["list"][0] == {"id": "rules", "label": "Without a model (rules only)"}
    settings = client.get("/api/settings").json()
    assert settings["mode"] == "Replay" and settings["prompt_version"] == "v3" and settings["attack_version"] == "20.1"
    assert settings["samples"] == STORED and settings["login"] is False and settings["max_upload_mb"] == 100
    rows = {r["name"]: r for r in client.get("/api/config").json()}
    assert rows["LLM_ATTEMPTS"]["value"] == "3" and rows["MARS_SECRET"]["value"] == "not set"
    assert "<project folder>" in rows["MARS_DB"]["default"]


def test_old_addresses_still_work():
    run = client.post("/analyze?wait=true", data={"sha256": SAMPLE}).json()
    assert client.get(f"/report/{run['id']}").json()["id"] == run["id"]
    assert client.post(f"/feedback/{run['id']}", json={"rating": "up"}).is_success


def test_api_description_lists_typed_bodies():
    spec = client.get("/openapi.json").json()
    schemas = spec["components"]["schemas"]
    assert {"Accepted", "Status", "Run", "RunListItem", "FeedbackIn", "LoginIn", "User", "Settings", "Methods", "Health"} <= set(schemas)
    assert "202" in spec["paths"]["/api/analyze"]["post"]["responses"]


def test_live_cape_route_through_the_api(monkeypatch):
    monkeypatch.setenv("CAPE_URL", "http://cape.invalid")
    report = DEMOS["demo_loader_dropper.json"]()
    data = b"MZ\x90\x00 pretend program"
    import hashlib

    report["target"]["file"]["sha256"] = hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(cape_client, "fetch_report", lambda sha: (_ for _ in ()).throw(LookupError("none")))
    monkeypatch.setattr(cape_client, "submit_to_cape", lambda name, body: (report, 71))
    run = client.post("/api/analyze?wait=true", files={"file": ("viewer.exe", data)}).json()
    assert run["source"] == "cape" and run["cape_task"] == 71 and run["report"]["threat_type"] == "Loader/Dropper"
    assert client.get("/api/settings").json()["mode"] == "Live CAPE"


def test_page_files_are_checked_before_reuse():
    for path in ("/", "/static/js/main.js", "/static/js/views/report.js", "/static/styles/tokens.css"):
        r = client.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache", path
    assert "cache-control" not in client.get("/api/health").headers
