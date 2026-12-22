"""Agent 6: the measurements of one run, and the summary the team sees."""

import time

from database.db import db, execute


def evaluation_record(meta, flags, trace, used, chosen, start, repair=None):
    record = {
        **meta,
        "unsupported_claims": flags,
        "analysis_id": trace,
        "fell_back": not used and chosen != "rules",
        "total_seconds": round(time.perf_counter() - start, 6),
    }
    if repair:
        record["repair"] = repair
    return record


def admin_summary():
    """Averages, ratings and flags, read from the metrics, feedback and flags tables."""
    with db() as c:
        runs, seconds, cost, tokens, fallbacks = execute(
            c, "select count(*), avg(total_seconds), avg(cost), avg(total_tokens), sum(fell_back) from metrics"
        ).fetchone()
        methods = execute(
            c,
            "select model, count(*), avg(total_seconds), avg(total_tokens), sum(flag_count) from metrics group by model order by model",
        ).fetchall()
        ratings = execute(
            c,
            "select r.threat_type, f.rating, count(*) from feedback f join runs r on r.id=f.run_id group by r.threat_type, f.rating",
        ).fetchall()
        comments = execute(
            c, "select run_id, rating, comment, at, username from feedback where comment<>'' order by id desc"
        ).fetchall()
        flagged = execute(
            c,
            "select f.run_id, r.sha, f.claim, f.reviewed_at, f.reviewed_by from flags f join runs r on r.id=f.run_id order by f.run_id desc, f.id",
        ).fetchall()
    by_threat = {}
    for threat, rating, n in ratings:
        by_threat.setdefault(threat, {"threat": threat, "up": 0, "down": 0})[rating] = n
    by_run = {}
    for run_id, sha, claim, reviewed_at, reviewed_by in flagged:
        entry = by_run.setdefault(run_id, {"id": run_id, "sha256": sha, "claims": [], "reviewed": reviewed_at, "reviewed_by": reviewed_by})
        entry["claims"].append(claim)
    rounded = lambda x: None if x is None else round(x, 6)
    return {
        "runs": runs,
        "mean_seconds": rounded(seconds),
        "mean_cost": rounded(cost),
        "mean_tokens": rounded(tokens),
        "fallbacks": int(fallbacks or 0),
        "methods": [dict(method=m, runs=n, mean_seconds=rounded(s), mean_tokens=rounded(t), flags=int(f or 0)) for m, n, s, t, f in methods],
        "feedback": list(by_threat.values()),
        "comments": [dict(id=i, rating=r, comment=m, at=a, user=u or "") for i, r, m, a, u in comments],
        "flagged": list(by_run.values()),
    }
