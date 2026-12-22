"""Agent 4: the model call, with JSON output, a limited number of attempts and a labelled fallback."""

import logging
import time

from agent_five.threat_rules import rules
from agent_three.prompt import build_prompt, system_prompt
from app import config

from .parse import parse_reply

log = logging.getLogger("uvicorn.error")
REPAIR = (
    "Your previous answer contained statements that the evidence does not support: {flags}. "
    "Answer again with the same JSON keys. Leave out everything that is not in the evidence."
)


def cost_of(prompt_tokens, completion_tokens):
    """Tokens times the prices in the settings. A local model has the price 0."""
    return round(
        prompt_tokens * config.get("PRICE_INPUT_PER_MTOK") / 1e6
        + completion_tokens * config.get("PRICE_OUTPUT_PER_MTOK") / 1e6,
        8,
    )


def new_meta(model):
    return dict(
        model="offline-rules",
        requested_model=model,
        tokens=0,
        total_tokens=0,
        prompt_tokens=0,
        completion_tokens=0,
        cost=0,
        retries=0,
        latency=0,
        attempts=[],
        note="",
        raw_reply=None,
    )


def call(model, messages, meta):
    """One call. Adds the usage to meta and returns the reply text."""
    from litellm import completion

    extra = {}
    if model.startswith("ollama"):
        extra = dict(
            num_ctx=config.get("LLM_NUM_CTX"),
            num_predict=config.get("LLM_MAX_TOKENS"),
            repeat_penalty=1.15,
            api_base=config.get("OLLAMA_API_BASE"),
            format="json",
        )
    else:
        extra = dict(max_tokens=config.get("LLM_MAX_TOKENS"), response_format={"type": "json_object"})
    r = completion(
        model=model,
        temperature=config.get("LLM_TEMPERATURE"),
        timeout=config.get("LLM_TIMEOUT"),
        messages=messages,
        num_retries=0,
        **extra,
    )
    usage = getattr(r, "usage", None)
    for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
        meta[field] += getattr(usage, field, 0) or 0
    meta["tokens"] = getattr(usage, "total_tokens", 0) or 0
    meta["cost"] = cost_of(meta["prompt_tokens"], meta["completion_tokens"])
    return r.choices[0].message.content


def ask_llm(s, model=None, messages=None):
    """Return the answer and a record of the call. Time and tokens of failed attempts are included."""
    model = model or config.get("LLM_MODEL")
    meta = new_meta(model)
    if model == "rules":
        meta["note"] = "Rules only: no model was used."
        return rules(s), meta
    if messages is None:
        messages = [{"role": "system", "content": system_prompt()}, {"role": "user", "content": build_prompt(s, model)}]
    attempts = max(1, config.get("LLM_ATTEMPTS"))
    start = time.perf_counter()
    error = ""
    for attempt in range(attempts):
        t = time.perf_counter()
        reply = None
        try:
            reply = call(model, messages, meta)
            out = parse_reply(reply, s)
            error = ""
        except Exception as exc:
            # The cause and the start of the reply are logged; the reply may contain sample text,
            # so it goes to the server log only and never into an error message for the user.
            error = f"{type(exc).__name__}: {str(exc)[:120]}"
            log.warning("LLM attempt %s failed (%s). Reply starts: %r", attempt + 1, error, str(reply or "")[:300])
        meta["attempts"].append({"seconds": round(time.perf_counter() - t, 4), "error": error})
        meta.update(retries=attempt, latency=round(time.perf_counter() - start, 4))
        if not error:
            meta.update(model=model, raw_reply=reply)
            return out, meta
        if attempt < attempts - 1:
            time.sleep(1)
    meta["note"] = f"LLM produced no valid output after {attempts} attempts ({error}). Rules used instead."
    return rules(s), meta


def repair(s, model, messages, reply, flags, meta):
    """One more call that shows the model its unsupported statements. Returns a new answer or None."""
    t = time.perf_counter()
    follow_up = [
        *messages,
        {"role": "assistant", "content": reply},
        {"role": "user", "content": REPAIR.format(flags="; ".join(flags[:12]))},
    ]
    try:
        text = call(model, follow_up, meta)
        out = parse_reply(text, s)
    except Exception as exc:
        log.warning("Repair round failed (%s)", type(exc).__name__)
        meta["attempts"].append({"seconds": round(time.perf_counter() - t, 4), "error": "repair: " + type(exc).__name__})
        return None, None
    meta["attempts"].append({"seconds": round(time.perf_counter() - t, 4), "error": "", "repair": True})
    meta["latency"] = round(meta["latency"] + time.perf_counter() - t, 4)
    return out, text
