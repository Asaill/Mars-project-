"""Review status of the unsupported statements (flags) of a run."""

from database.db import db, execute


def mark_reviewed(run_id, at, username=""):
    """Mark every open flag of the run as reviewed. Returns how many rows changed."""
    with db() as c:
        cur = execute(
            c,
            "update flags set reviewed_at=?, reviewed_by=? where run_id=? and reviewed_at is null",
            (at, username or "team", run_id),
        )
        return cur.rowcount


def count(run_id):
    with db() as c:
        return execute(c, "select count(*) from flags where run_id=?", (run_id,)).fetchone()[0]
