"""Check that the token counts MARS saves are the figures that the model server returned.

    python tools/check_tokens.py ollama/qwen2.5:3b
    python tools/check_tokens.py ollama/qwen2.5:3b --set stored --name qwen3b

The tool puts a small recorder between MARS and Ollama. It passes every request on unchanged and notes
the counts in Ollama's reply (prompt_eval_count and eval_count). Each report is then analysed through
the normal path, and the counts in the saved run are compared with the sum of what Ollama returned for
the calls of that run (a run has more than one call after a failed attempt or with a repair round).

Output: results/token-check-<time>[-name]/ with manifest.json, tokens.csv and summary.md.
"""

import argparse
import json
import os
import sys
import tempfile
import threading
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import ROOT, load_env, manifest, write_csv, write_json  # noqa: E402
from tools.run_evaluation import load, samples  # noqa: E402

SEEN = []  # one entry for every reply of the model server that carries token counts


def recorder(target):
    class Handler(BaseHTTPRequestHandler):
        def forward(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
            request = urllib.request.Request(target + self.path, data=body, method=self.command, headers={"Content-Type": self.headers.get("Content-Type") or "application/json"})
            with urllib.request.urlopen(request, timeout=600) as reply:
                data, status, kind = reply.read(), reply.status, reply.headers.get("Content-Type", "application/json")
            for line in data.splitlines():  # one JSON object, or one per line when the reply is streamed
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and "eval_count" in item:
                    SEEN.append({"path": self.path, "prompt": item.get("prompt_eval_count", 0), "reply": item.get("eval_count", 0), "seconds": round(item.get("total_duration", 0) / 1e9, 3)})
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = forward

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("model", help="an Ollama model id as MARS uses it, for example ollama/qwen2.5:3b")
    p.add_argument("--set", choices=("stored", "demo", "dev"), default="stored")
    p.add_argument("--limit", type=int, default=0, help="use only the first N reports (0 = all)")
    p.add_argument("--name", default="", help="short label added to the folder name")
    p.add_argument("--out", default=str(ROOT / "results"))
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    load_env()
    for name in ("DATABASE_URL", "REDIS_URL", "CAPE_URL", "MARS_USERS"):
        os.environ.pop(name, None)
    from app import config

    if not args.model.startswith("ollama"):
        sys.exit("This check reads the reply format of Ollama; give an Ollama model id.")
    server = recorder(config.get("OLLAMA_API_BASE").rstrip("/"))
    os.environ["OLLAMA_API_BASE"] = f"http://127.0.0.1:{server.server_address[1]}"
    chosen = samples(args.set)
    chosen = chosen[: args.limit] if args.limit else chosen
    out = Path(args.out) / "-".join(x for x in ("token-check", datetime.now().strftime("%Y%m%d-%H%M%S"), args.name) if x)
    out.mkdir(parents=True)
    rows = []
    with tempfile.TemporaryDirectory() as folder:
        os.environ["MARS_DB"] = str(Path(folder) / "tokens.db")
        from fastapi.testclient import TestClient

        from app.server import app
        from database.db import db, execute

        client = TestClient(app)
        for n, (sha, path, _) in enumerate(chosen, 1):
            start = len(SEEN)
            r = client.post("/api/analyze?wait=true", data={"model": args.model}, files={"file": (f"{sha}.json", json.dumps(load(path)).encode())})
            if not r.is_success:
                rows.append(dict(sha256=sha, error=r.text[:200]))
                continue
            run, calls = r.json(), SEEN[start:]
            e = run["evaluation"]
            with db() as c:
                saved = execute(c, "select prompt_tokens, completion_tokens, model_seconds from metrics where run_id = ?", (run["id"],)).fetchone()
            row = dict(
                sha256=sha,
                error="",
                calls=len(calls),
                failed_attempts=e["retries"],
                repair_round=int(bool(e.get("repair"))),
                fell_back=int(e["fell_back"]),
                server_prompt_tokens=sum(c["prompt"] for c in calls),
                mars_prompt_tokens=e["prompt_tokens"],
                database_prompt_tokens=saved[0],
                server_reply_tokens=sum(c["reply"] for c in calls),
                mars_reply_tokens=e["completion_tokens"],
                database_reply_tokens=saved[1],
                server_seconds=round(sum(c["seconds"] for c in calls), 3),
                mars_model_seconds=e["latency"],
                database_model_seconds=saved[2],
            )
            row["equal"] = int(row["server_prompt_tokens"] == row["mars_prompt_tokens"] == row["database_prompt_tokens"] and row["server_reply_tokens"] == row["mars_reply_tokens"] == row["database_reply_tokens"])
            rows.append(row)
            print(f"\r{n}/{len(chosen)}", end="", flush=True)
        print()
    server.shutdown()
    done = [r for r in rows if not r["error"]]
    lines = [
        f"# Token counts: MARS against the model server ({args.model})",
        "",
        f"Reports: {len(done)} (set '{args.set}'). Calls to the model: {sum(r['calls'] for r in done)}.",
        f"Runs in which the saved prompt and reply tokens equal the sum of the server's figures: {sum(r['equal'] for r in done)} of {len(done)}.",
        "",
        "| Report | Calls | Prompt tokens: server | MARS | database | Reply tokens: server | MARS | database | Equal |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    lines += [f"| {r['sha256'][:12]} | {r['calls']} | {r['server_prompt_tokens']} | {r['mars_prompt_tokens']} | {r['database_prompt_tokens']} | {r['server_reply_tokens']} | {r['mars_reply_tokens']} | {r['database_reply_tokens']} | {'yes' if r['equal'] else 'NO'} |" for r in done]
    lines += [
        "",
        "'Server' is the sum of prompt_eval_count and of eval_count in the replies of Ollama for the calls of one run, read by a recorder between MARS and Ollama.",
        "'MARS' is the evaluation record of the run and 'database' is its row in the table metrics.",
        "The time that MARS measures for the model includes sending the request and reading the reply, so it is a little longer than the server's own figure.",
    ]
    write_csv(out / "tokens.csv", rows)
    write_json(out / "manifest.json", manifest(model=args.model, set=args.set, reports=len(chosen), sample_sha256=[sha for sha, _, _ in chosen]))
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print("Saved in", out)
    return 0 if done and all(r["equal"] for r in done) else 1


if __name__ == "__main__":
    sys.exit(main())
