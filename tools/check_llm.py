"""Check that the configured model answers: python tools/check_llm.py [model id]

Sends one stored report to the model (LLM_MODEL in .env, or the id given on the command line) and
prints the parsed answer, the unsupported statements found by the evidence check, and the tokens
and time used. Exits with 1 when no valid answer came back.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tools.common import load_env  # noqa: E402


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    load_env()
    from agent_five.report import make_report
    from agent_four.llm import ask_llm
    from agent_one.cape_client import REPORTS
    from agent_three import prompt
    from agent_two.preprocess import preprocess
    from app import config

    model = argv[0] if argv else config.get("LLM_MODEL")
    if model == "rules":
        print("No model is configured (LLM_MODEL=rules). Give a model id, for example: python tools/check_llm.py ollama/qwen2.5:3b")
        return 1
    path = sorted(REPORTS.glob("*.json"))[0]
    summary = preprocess(json.loads(path.read_bytes()))
    user, info = prompt.build(summary, model)
    print(f"Report {path.stem[:12]}, prompt {info['prompt_version']}, evidence block {info['data_tokens']} tokens ({info['counted_with']}), trimmed: {info['trimmed'] or 'nothing'}")
    out, meta = ask_llm(summary, model)
    if meta["model"] == "offline-rules":
        print("FAILED:", meta["note"])
        for i, attempt in enumerate(meta["attempts"], 1):
            print(f"  attempt {i}: {attempt['seconds']} s, {attempt['error']}")
        return 1
    report, flags = make_report(summary, out)
    print(json.dumps(out, indent=1))
    print(f"Unsupported statements: {flags or 'none'}")
    print(f"Threat type shown: {report['threat_type']} (model: {report['model_threat_type']}, rules: {report['rules_threat_type']})")
    print(f"{meta['prompt_tokens']} prompt tokens, {meta['completion_tokens']} reply tokens, {meta['latency']} s, {meta['retries']} retries")
    print("OK: the model answered with valid JSON.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
