"""Login and the two roles. The server, not the page, decides what a role may see."""

import time

import pytest
from fastapi.testclient import TestClient

from app import auth, server
from examples.build import DEMOS
from tests.helpers import SAMPLE


@pytest.fixture
def accounts(monkeypatch):
    monkeypatch.setenv("MARS_USERS", f"joud:analyst:{auth.hash_password('analyst-pass-1')},ethar:team:{auth.hash_password('team-pass-22')}")
    monkeypatch.setenv("MARS_SECRET", "a-test-secret-of-32-characters!!")
    auth._failures.clear()


def sign_in(name, password):
    c = TestClient(server.app)
    r = c.post("/api/login", json={"username": name, "password": password})
    return c, r


def test_password_hash_round_trip():
    stored = auth.hash_password("correct horse battery")
    assert stored.startswith("pbkdf2_sha256.200000.") and "correct" not in stored and "$" not in stored and ":" not in stored
    assert auth.verify_password("correct horse battery", stored)
    assert not auth.verify_password("wrong", stored) and not auth.verify_password("x", "garbage")
    assert auth.hash_password("correct horse battery") != stored  # a new salt every time


def test_without_accounts_login_is_off_and_the_local_user_has_the_team_role():
    c = TestClient(server.app)
    assert c.get("/api/me").json() == {"user": "local", "role": "team", "login": False}
    assert c.get("/api/admin").status_code == 200
    assert c.post("/api/login", json={"username": "a", "password": "x"}).status_code == 400


def test_every_data_address_needs_a_session(accounts):
    c = TestClient(server.app)
    for method, url in [
        ("get", "/api/me"), ("get", "/api/runs"), ("get", "/api/runs/1"), ("get", "/api/runs/1/download"), ("get", "/api/settings"),
        ("get", "/api/models"), ("get", "/api/admin"), ("get", "/api/config"), ("get", "/api/analyses/x"), ("post", "/api/runs/1/review"),
    ]:  # fmt: skip
        assert getattr(c, method)(url).status_code == 401, url
    assert c.post("/api/analyze", data={"sha256": SAMPLE}).status_code == 401
    assert c.post("/api/feedback/1", json={"rating": "up"}).status_code == 401
    assert c.get("/").status_code == 200 and c.get("/api/health").status_code == 200  # the page and the health check hold no data


def test_wrong_password_and_lockout(accounts):
    assert sign_in("joud", "wrong")[1].status_code == 401
    assert sign_in("nobody", "analyst-pass-1")[1].json()["detail"] == "Wrong user name or password."
    for _ in range(5):
        sign_in("ethar", "wrong")
    locked = sign_in("ethar", "team-pass-22")[1]
    assert locked.status_code == 429 and "Wait a minute" in locked.json()["detail"]


def test_analyst_gets_the_report_but_not_how_it_was_made(accounts):
    analyst, r = sign_in("joud", "analyst-pass-1")
    assert r.json() == {"user": "joud", "role": "analyst", "login": True}
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    run = analyst.post("/api/analyze?wait=true", files={"file": ("r.json", __import__("json").dumps(DEMOS["demo_rat.json"]()).encode())}).json()
    assert run["report"]["threat_type"] == "RAT" and run["user"] == "joud"
    for hidden in ("prompt", "system_prompt", "prompt_info", "model_output", "pipeline"):
        assert run.get(hidden) is None, hidden
    assert set(run["evaluation"]) == {"model", "requested_model", "fell_back", "note", "total_seconds"}
    assert analyst.get(f"/api/runs/{run['id']}").json().get("prompt") is None
    assert analyst.post(f"/api/feedback/{run['id']}", json={"rating": "up", "comment": "ok"}).is_success
    for url in ("/api/admin", "/api/config"):
        assert analyst.get(url).status_code == 403
    assert analyst.post(f"/api/runs/{run['id']}/review").status_code == 403

    team, r = sign_in("ethar", "team-pass-22")
    full = team.get(f"/api/runs/{run['id']}").json()
    assert full["prompt"] and full["system_prompt"] and len(full["pipeline"]) == 6 and "unsupported_claims" in full["evaluation"]
    assert team.get("/api/admin").json()["comments"][0]["user"] == "joud"


def test_forged_changed_and_expired_sessions_are_refused(accounts, monkeypatch):
    c, r = sign_in("joud", "analyst-pass-1")
    token = c.cookies.get(auth.COOKIE)
    body, signature = token.split(".")
    for forged in ("x.y", body + "." + "0" * 64, auth.sign({"user": "joud", "role": "team", "until": time.time() + 99}), ""):
        fresh = TestClient(server.app, cookies={auth.COOKIE: forged})
        assert fresh.get("/api/admin").status_code in (401, 403) and fresh.get("/api/me").status_code == 401
    assert TestClient(server.app, cookies={auth.COOKIE: token}).get("/api/me").status_code == 200
    expired = auth.sign({"user": "joud", "role": "analyst", "until": time.time() - 1})
    assert TestClient(server.app, cookies={auth.COOKIE: expired}).get("/api/me").status_code == 401
    # a session signed with another key is worthless
    monkeypatch.setenv("MARS_SECRET", "another-secret-of-32-characters!")
    assert TestClient(server.app, cookies={auth.COOKIE: token}).get("/api/me").status_code == 401


def test_sign_out_ends_the_session(accounts):
    c, _ = sign_in("ethar", "team-pass-22")
    assert c.get("/api/me").status_code == 200
    assert c.post("/api/logout").json() == {"saved": True}
    assert c.get("/api/me").status_code == 401


def test_login_needs_a_signing_key(monkeypatch):
    monkeypatch.setenv("MARS_USERS", f"joud:analyst:{auth.hash_password('demo-test-only')}")
    r = TestClient(server.app).post("/api/login", json={"username": "joud", "password": "demo-test-only"})
    assert r.status_code == 500 and "MARS_SECRET" in r.json()["detail"]
