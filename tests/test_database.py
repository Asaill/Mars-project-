"""The four tables, what each run writes into them, and the move from the older three-table layout."""

import json
import sqlite3

from app import config
from database import db as database
from database.db import db, execute
from examples.build import DEMOS
from tests.helpers import analyze, answer, client, fake_model


def tables(conn):
    return {r[0] for r in conn.execute("select name from sqlite_master where type='table'")}


def test_schema_has_four_tables_and_can_be_applied_twice():
    with db() as c:
        assert tables(c) == {"runs", "metrics", "feedback", "flags"}
        for sql in database.statements("integer primary key"):
            c.execute(sql)  # running the schema again changes nothing
        assert tables(c) == {"runs", "metrics", "feedback", "flags"}
        assert {"analysis_id", "method", "prompt_version", "threat_type", "severity", "confidence"} <= database.columns(c, "runs")
        assert {"reviewed_at", "reviewed_by", "claim"} <= database.columns(c, "flags")


def test_one_run_writes_one_metrics_row_and_one_row_per_flag(monkeypatch):
    monkeypatch.setenv("LLM_REPAIR", "false")
    fake_model(monkeypatch, answer(behavioral_summary="It contacts http://evil.demo-other.example/ and encrypts files.", threat_type="RAT"))
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    with db() as c:
        row = execute(c, "select analysis_id, method, prompt_version, threat_type, severity, confidence, filename from runs where id=?", (run["id"],)).fetchone()
        assert row == (run["analysis_id"], "ollama/test-model", "v3", "RAT", "High", run["report"]["confidence"], "winupd.exe")
        m = execute(c, "select requested_model, model, fell_back, prompt_tokens, completion_tokens, total_tokens, retries, flag_count, repaired, reduction_percent, agent2_seconds from metrics where run_id=?", (run["id"],)).fetchone()
        assert m[:9] == ("ollama/test-model", "ollama/test-model", 0, 100, 20, 120, 0, 2, 0)
        assert m[9] == run["summary"]["stats"]["reduction_percent"] and m[10] == run["pipeline"][1]["seconds"]
        flags = execute(c, "select claim, reviewed_at from flags where run_id=? order by id", (run["id"],)).fetchall()
        assert flags == [("http://evil.demo-other.example/", None), ("unsupported claim: encryption", None)]
    client.post(f"/api/feedback/{run['id']}", json={"rating": "down", "comment": "wrong"})
    with db() as c:
        assert execute(c, "select run_id, rating, comment, username from feedback").fetchall() == [(run["id"], "down", "wrong", "local")]


def test_database_of_the_earlier_version_is_migrated(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    old_run = {
        "sha256": "ab" * 32, "analysis_id": "old-1", "filename": "old.exe", "source": "replay", "prompt_version": "v2",
        "summary": {"stats": {"reduction_percent": 99.1}},
        "report": {"threat_type": "Trojan", "severity": "Medium", "confidence": 75},
        "pipeline": [{"agent": f"{i}. x", "seconds": i / 10} for i in range(1, 7)],
        "evaluation": {"model": "offline-rules", "requested_model": "rules", "fell_back": False, "total_seconds": 0.5, "latency": 0,
                       "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost": 0, "retries": 0,
                       "unsupported_claims": ["evil.example", "T1486"]},
    }  # fmt: skip
    old = sqlite3.connect(path)
    old.executescript(
        "create table runs(id integer primary key, at text, sha text, data text);"
        "create table feedback(id integer primary key, run_id integer, rating text, comment text, at text);"
        "create table reviews(run_id integer primary key, at text);"
    )
    old.execute("insert into runs(at,sha,data) values(?,?,?)", ("2026-12-01 10:00:00", old_run["sha256"], json.dumps(old_run)))
    old.execute("insert into feedback(run_id,rating,comment,at) values(1,'up','kept','2026-12-01 10:01:00')")
    old.execute("insert into reviews values(1,'2026-12-02 09:00:00')")
    old.commit()
    old.close()

    monkeypatch.setenv("MARS_DB", str(path))
    with db() as c:
        assert tables(c) == {"runs", "metrics", "feedback", "flags"}  # reviews became part of flags
        assert execute(c, "select threat_type, method, prompt_version, filename from runs").fetchall() == [("Trojan", "offline-rules", "v2", "old.exe")]
        assert execute(c, "select flag_count, total_seconds, agent6_seconds from metrics").fetchall() == [(2, 0.5, 0.6)]
        assert execute(c, "select claim, reviewed_at, reviewed_by from flags order by id").fetchall() == [
            ("evil.example", "2026-12-02 09:00:00", "team"),
            ("T1486", "2026-12-02 09:00:00", "team"),
        ]
        assert execute(c, "select rating, comment, username from feedback").fetchall() == [("up", "kept", None)]
    # the old run is readable through the API, and opening the database again does not repeat the work
    assert client.get("/api/runs").json()[0]["threat"] == "Trojan"
    database._ready.clear()
    with db() as c:
        assert execute(c, "select count(*) from metrics").fetchone()[0] == 1 and execute(c, "select count(*) from flags").fetchone()[0] == 2
    assert client.get("/api/admin").json()["flagged"][0]["reviewed"] == "2026-12-02 09:00:00"


def test_settings_are_read_when_needed_and_checked(monkeypatch):
    import pytest

    assert config.get("LLM_ATTEMPTS") == 3 and config.get("HIDE_FAMILY_NAMES") is True
    monkeypatch.setenv("LLM_ATTEMPTS", "5")
    monkeypatch.setenv("HIDE_FAMILY_NAMES", "no")
    assert config.get("LLM_ATTEMPTS") == 5 and config.get("HIDE_FAMILY_NAMES") is False
    monkeypatch.setenv("LLM_ATTEMPTS", "many")
    with pytest.raises(ValueError, match="LLM_ATTEMPTS"):
        config.get("LLM_ATTEMPTS")
    rows = {r["name"]: r for r in config.describe()}
    assert set(rows) == set(config.SETTINGS) and all(r["meaning"] for r in rows.values())
