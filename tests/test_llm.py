"""Agent 4: reading the reply, attempts and fallback, JSON mode, cost and the repair round."""

import json
import sys
import types

import pytest

from agent_four import llm
from agent_four.parse import extract_json, parse_reply
from agent_five.threat_rules import THREAT_TYPES
from agent_two.preprocess import preprocess
from examples.build import DEMOS
from tests.helpers import analyze, answer, fake_model, summary_of

RAT = lambda: preprocess(DEMOS["demo_rat.json"]())


def test_json_is_found_alone_in_a_code_block_and_inside_a_sentence():
    obj = {"a": 1}
    assert extract_json('{"a": 1}') == obj
    assert extract_json('```json\n{"a": 1}\n```') == obj
    assert extract_json('```\n{"a": 1}\n```\nI hope this helps.') == obj
    assert extract_json('Here is the result: {"a": 1} Thank you.') == obj
    for bad in ("", "no json here", "{broken", "```json\n{broken\n```"):
        with pytest.raises(ValueError):
            extract_json(bad)


def test_valid_reply_is_put_into_the_internal_form():
    s = summary_of()
    out = parse_reply(answer(threat_type="RAT", mitre_techniques=["T1056.001"], mitigation=["Isolate the host."], iocs=["a.example"], confidence=70), s)
    assert out == {
        "severity": "Low", "threat_type": "RAT", "confidence": 70, "summary": "The sample ran and exited.",
        "techniques": ["T1056.001"], "mitigations": ["Isolate the host."], "iocs": ["a.example"],
    }  # fmt: skip
    for kind in THREAT_TYPES:
        assert parse_reply(answer(threat_type=kind), s)["threat_type"] == kind


def test_notes_that_the_prompt_adds_to_an_indicator_are_removed_from_the_answer():
    s = summary_of()
    key = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdater"
    copied = [key + " = C:\\Users\\Public\\winupd.exe [write]", "C:\\Users\\Public\\winupd.exe [read, write]", "c2.rat-demo.example", "a = b [not a note]"]
    out = parse_reply(answer(iocs=copied), s)
    assert out["iocs"] == [key, "C:\\Users\\Public\\winupd.exe", "c2.rat-demo.example", "a = b [not a note]"]


@pytest.mark.parametrize(
    "reply, message",
    [
        (json.dumps({"threat_type": "RAT"}), "Missing keys"),
        (answer(threat_type="Virus"), "Unknown threat type"),
        (answer(threat_type="Info stealer"), "Unknown threat type"),
        (answer(confidence=150), "Invalid confidence"),
        (answer(confidence="high"), "Invalid confidence"),
        (answer(behavioral_summary=""), "Missing explanation"),
        (answer(mitre_techniques="T1055"), "list of strings"),
        (answer(mitigation=[{"step": 1}]), "list of strings"),
        ("[1, 2]", "Expected a JSON object"),
    ],
)
def test_invalid_reply_is_refused_with_the_reason(reply, message):
    with pytest.raises(ValueError, match=message):
        parse_reply(reply, summary_of())


def test_older_prompt_versions_keep_their_own_reply_format(monkeypatch):
    monkeypatch.setenv("PROMPT_VERSION", "v2")
    reply = json.dumps({"threat_type": "RAT", "confidence": 60, "severity": "High", "summary": "x", "techniques": [], "mitigations": []})
    assert parse_reply(reply, summary_of())["severity"] == "High"
    with pytest.raises(ValueError):
        parse_reply(answer(), summary_of())


def test_rules_only_makes_no_call():
    out, meta = llm.ask_llm(RAT(), "rules")
    assert out["threat_type"] == "RAT" and meta["model"] == "offline-rules" and meta["attempts"] == [] and meta["tokens"] == 0


def test_failed_attempts_are_repeated_then_the_reply_is_used(monkeypatch, caplog):
    fake_model(monkeypatch, ConnectionError("refused"), "this is not json at all", answer(threat_type="RAT"))
    with caplog.at_level("WARNING", logger="uvicorn.error"):
        out, meta = llm.ask_llm(RAT(), "ollama/test-model")
    assert out["threat_type"] == "RAT" and meta["model"] == "ollama/test-model"
    assert meta["retries"] == 2 and [bool(a["error"]) for a in meta["attempts"]] == [True, True, False]
    assert "ConnectionError" in meta["attempts"][0]["error"] and "ValueError" in meta["attempts"][1]["error"]
    # the cause and the start of the reply are written to the server log
    assert "this is not json at all" in caplog.text and "no JSON object" in caplog.text
    assert meta["raw_reply"] == answer(threat_type="RAT") and meta["total_tokens"] == 240  # tokens of the failed call count too


def test_after_the_last_attempt_the_rules_answer_and_the_run_says_so(monkeypatch):
    fake_model(monkeypatch, "not json")
    out, meta = llm.ask_llm(RAT(), "ollama/test-model")
    assert meta["model"] == "offline-rules" and meta["requested_model"] == "ollama/test-model"
    assert len(meta["attempts"]) == 3 and "after 3 attempts" in meta["note"] and "Rules used instead" in meta["note"]
    assert out["threat_type"] == "RAT"
    monkeypatch.setenv("LLM_ATTEMPTS", "1")
    assert len(llm.ask_llm(RAT(), "ollama/test-model")[1]["attempts"]) == 1


def test_json_mode_is_requested_from_the_provider(monkeypatch):
    seen = []

    def completion(**kwargs):
        seen.append(kwargs)
        usage = types.SimpleNamespace(prompt_tokens=1000, completion_tokens=200, total_tokens=1200)
        message = types.SimpleNamespace(content=answer())
        return types.SimpleNamespace(usage=usage, choices=[types.SimpleNamespace(message=message)])

    monkeypatch.setitem(sys.modules, "litellm", types.SimpleNamespace(completion=completion))
    monkeypatch.setenv("PRICE_INPUT_PER_MTOK", "3")
    monkeypatch.setenv("PRICE_OUTPUT_PER_MTOK", "15")
    monkeypatch.setenv("LLM_MAX_TOKENS", "500")
    out, meta = llm.ask_llm(RAT(), "ollama/qwen2.5:3b")
    local = seen[-1]
    assert local["format"] == "json" and local["num_predict"] == 500 and local["num_ctx"] == 8192 and local["temperature"] == 0.2
    assert "response_format" not in local and local["api_base"] == "http://127.0.0.1:1"
    out, meta = llm.ask_llm(RAT(), "gpt-4o")
    hosted = seen[-1]
    assert hosted["response_format"] == {"type": "json_object"} and hosted["max_tokens"] == 500 and "format" not in hosted
    # cost is tokens times the configured prices: 1000 x 3/1e6 + 200 x 15/1e6
    assert meta["cost"] == pytest.approx(0.006) and meta["prompt_tokens"] == 1000 and meta["completion_tokens"] == 200


def test_cost_is_zero_without_a_price():
    assert llm.cost_of(5000, 700) == 0


def bad():
    return answer(behavioral_summary="It encrypts files and contacts http://evil.demo-other.example/.", threat_type="RAT")


def good():
    return answer(behavioral_summary="It installs a keyboard hook.", threat_type="RAT", mitre_techniques=["T1056.001"], confidence=75)


def test_repair_round_keeps_the_corrected_answer(monkeypatch):
    seen = fake_model(monkeypatch, bad(), good())
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    repair = run["evaluation"]["repair"]
    assert repair["flags_before"] == 2 and repair["flags_after"] == 0 and repair["kept"] == "corrected answer"
    assert run["report"]["summary"] == "It installs a keyboard hook." and not run["report"]["review_needed"]
    assert run["evaluation"]["unsupported_claims"] == [] and run["model_output"]["summary"] == "It installs a keyboard hook."
    assert "encrypts files" in repair["first_answer"]["summary"]  # the first answer stays on record
    # the second call shows the model its own answer and the unsupported statements
    follow_up = seen[1]
    assert follow_up[-2] == {"role": "assistant", "content": bad()}
    assert "http://evil.demo-other.example/" in follow_up[-1]["content"] and "unsupported claim: encryption" in follow_up[-1]["content"]
    assert [a.get("repair", False) for a in run["evaluation"]["attempts"]] == [False, True]
    assert run["evaluation"]["total_tokens"] == 240


def test_repair_round_keeps_the_first_answer_when_the_second_is_no_better(monkeypatch):
    fake_model(monkeypatch, bad(), bad())
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    assert run["evaluation"]["repair"]["kept"] == "first answer" and run["evaluation"]["repair"]["flags_after"] == 2
    assert run["report"]["review_needed"] and len(run["evaluation"]["unsupported_claims"]) == 2


def test_repair_round_can_be_switched_off_and_is_skipped_for_clean_answers(monkeypatch):
    seen = fake_model(monkeypatch, good())
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    assert len(seen) == 1 and "repair" not in run["evaluation"]
    monkeypatch.setenv("LLM_REPAIR", "false")
    seen = fake_model(monkeypatch, bad())
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    assert len(seen) == 1 and "repair" not in run["evaluation"] and run["report"]["review_needed"]


def test_a_failed_repair_call_leaves_the_first_answer(monkeypatch):
    fake_model(monkeypatch, bad(), "not json")
    run = analyze(upload=DEMOS["demo_rat.json"]()).json()
    assert run["evaluation"]["repair"] == {**run["evaluation"]["repair"], "flags_after": None, "kept": "first answer"}
    assert run["evaluation"]["attempts"][-1]["error"].startswith("repair:")
