"""Login with two roles, checked by the server on every request.

analyst: may start analyses, read reports and leave feedback.
team:    may also read prompts, raw model answers, measurements and flags, and mark flags as reviewed.

Accounts are listed in MARS_USERS as name:role:password-hash (see tools/make_user.py). When the
setting is empty, login is off and every visitor has the team role: this is the local demo mode,
meant for one person on one computer.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time

from fastapi import HTTPException, Request

from app import config

COOKIE = "mars_session"
ROLES = ("analyst", "team")
ITERATIONS = 200_000
_failures = {}  # user name -> (count, time of the last failure)


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f"pbkdf2_sha256.{ITERATIONS}.{salt}.{digest}"  # no $ or : so it is safe in .env files


def verify_password(password, stored):
    try:
        scheme, iterations, salt, digest = stored.split(".")
        found = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations)).hex()
    except ValueError:
        return False
    return scheme == "pbkdf2_sha256" and hmac.compare_digest(found, digest)


def users():
    """name -> (role, password hash)."""
    out = {}
    for entry in config.get("MARS_USERS").split(","):
        parts = entry.strip().split(":", 2)
        if len(parts) == 3 and parts[1] in ROLES:
            out[parts[0]] = (parts[1], parts[2])
    return out


def enabled():
    return bool(users())


def secret():
    key = config.get("MARS_SECRET")
    if len(key) < 16:
        raise HTTPException(500, "Login is on but MARS_SECRET is missing or shorter than 16 characters.")
    return key.encode()


def sign(payload):
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    return body + "." + hmac.new(secret(), body.encode(), hashlib.sha256).hexdigest()


def read(token):
    body, _, signature = str(token or "").partition(".")
    if not signature or not hmac.compare_digest(hmac.new(secret(), body.encode(), hashlib.sha256).hexdigest(), signature):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
    except ValueError:
        return None
    known = users().get(payload.get("user"))
    if not known or known[0] != payload.get("role") or payload.get("until", 0) < time.time():
        return None
    return payload


def login(name, password):
    """Return a signed session token, or raise 401. Five wrong passwords lock the name for a minute."""
    count, last = _failures.get(name, (0, 0))
    if count >= 5 and time.time() - last < 60:
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    known = users().get(name)
    # The hash is checked even for an unknown name, so that the answer takes the same time.
    valid = verify_password(password, known[1] if known else hash_password("x", "00" * 16))
    if not known or not valid:
        _failures[name] = (count + 1 if time.time() - last < 60 else 1, time.time())
        raise HTTPException(401, "Wrong user name or password.")
    _failures.pop(name, None)
    until = int(time.time() + 3600 * config.get("SESSION_HOURS"))
    return sign({"user": name, "role": known[0], "until": until})


def current_user(request: Request):
    """The signed-in user of a request. With login off, a local user with the team role."""
    if not enabled():
        return {"user": "local", "role": "team", "login": False}
    session = read(request.cookies.get(COOKIE))
    if not session:
        raise HTTPException(401, "Sign in first.")
    return {"user": session["user"], "role": session["role"], "login": True}


def team_only(request: Request):
    user = current_user(request)
    if user["role"] != "team":
        raise HTTPException(403, "This needs the team role.")
    return user
