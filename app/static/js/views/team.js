// The pages of the team role about the open analysis: Pipeline, Prompt and Evaluation.
import { Card, CodeCard, List, Meter, Table } from "../ui.js";
import { fileSize, scalar } from "../format.js";

const h = React.createElement;

export function Pipeline({ run }) {
  const s = run.summary,
    r = run.report,
    st = s.stats || {},
    steps = run.pipeline || [],
    slowest = Math.max(0, ...steps.map((p) => p.seconds));
  return h(
    "div",
    null,
    Card(
      "Agent timings",
      h("p", { className: "tiny muted wrap", style: { marginBottom: "0.5rem" } }, "Analysis ID " + run.analysis_id),
      Table(
        ["Agent", "Seconds", "Share of the slowest agent"],
        steps.map((p) => [p.agent, p.seconds, h(Meter, { value: p.seconds, max: slowest, kind: "sweep" })]),
        { numeric: [1] },
      ),
    ),
    st.calls_before > 0 &&
      st.raw_bytes > 0 &&
      Card(
        "What the preprocessor kept",
        h(
          "div",
          { className: "bars" },
          h("span", null, "API calls"),
          h(Meter, { value: st.calls_after_noise, max: st.calls_before, kind: "sweep" }),
          h("span", { className: "is-num" }, `${st.calls_after_noise} of ${st.calls_before}`),
          h("span", null, "Size"),
          h(Meter, { value: st.summary_bytes, max: st.raw_bytes, kind: "sweep" }),
          h("span", { className: "is-num" }, `${fileSize(st.summary_bytes)} of ${fileSize(st.raw_bytes)}`),
        ),
        h("p", { className: "card-foot" }, `The summary given to the next agents is ${st.reduction_percent}% smaller than the sandbox report.`),
      ),
    h(
      "div",
      { className: "grid-2" },
      Card(
        "Preprocessing",
        Table(
          ["Measure", "Value"],
          Object.entries(st)
            .filter(([, v]) => typeof v !== "object")
            .map(([k, v]) => [k.replace(/_/g, " "), v]),
          { numeric: [1] },
        ),
      ),
      Card(
        "Calls removed by the noise filter",
        Table(["Group", "Calls removed"], Object.entries(st.calls_removed || {}), { numeric: [1], empty: "The noise filter removed no call." }),
        h("p", { className: "card-foot" }, "Windows background processes left out: " + ((st.processes_left_out || []).join(", ") || "none")),
      ),
      Card("Most frequent API calls", Table(["API", "Count"], Object.entries(s.api_calls), { numeric: [1], mono: [0], scroll: true, empty: "The report holds no API call." })),
      Card("Security-relevant API calls", Table(["API", "Count"], Object.entries(s.security_calls || {}), { numeric: [1], mono: [0], empty: "No security-relevant call was found." })),
    ),
    Card(
      "Network evidence",
      Table(
        ["Source", "Items"],
        Object.entries(s.network_evidence || {}).map(([k, v]) => [k.replace(/_/g, " "), v]),
        { numeric: [1] },
      ),
    ),
    h(
      "div",
      { className: "grid-2" },
      Card(
        "YARA rules matched by CAPE",
        List(
          (s.cape_yara || []).map((y) => `${y.rule} (${y.where}${y.family ? ", family rule" : ""})`),
          "CAPE recorded no YARA match.",
        ),
      ),
      Card("MARS rules matched on the summary", List(s.yara_matches, "None of the MARS rules matched.")),
    ),
    Card("Sandbox signatures", List(s.signatures.map((g) => g.name + ": " + g.description))),
    r.hints && Object.keys(r.hints).length > 0 && Card("Weak hints (not reported as techniques)", List(Object.entries(r.hints).map(([k, v]) => k + ": " + v.join(" | ")))),
  );
}

export function Prompt({ run }) {
  const p = run.prompt_info || {},
    e = run.evaluation;
  return h(
    "div",
    null,
    Card(
      "Prompt " + (run.prompt_version || "") + " · " + (e.requested_model === "rules" ? "preview only, no model was called" : "sent to the model"),
      Table(
        ["Measure", "Value"],
        [
          ["Evidence block (tokens)", p.data_tokens],
          ["Token budget", p.token_budget],
          ["Whole prompt (tokens, estimated)", p.prompt_tokens_estimated],
          ["Counted with", p.counted_with],
          ["Family names hidden from the model", scalar(p.family_names_hidden)],
          [
            "Items trimmed to fit the budget",
            Object.keys(p.trimmed || {}).length
              ? Object.entries(p.trimmed)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(", ")
              : "None",
          ],
        ],
      ),
      p.data_tokens > 0 &&
        p.token_budget > 0 &&
        h(
          "p",
          { className: "card-foot" },
          h(Meter, { value: p.data_tokens, max: p.token_budget, kind: "sweep" }),
          `The evidence block uses ${Math.round((100 * p.data_tokens) / p.token_budget)}% of the token budget.`,
        ),
    ),
    CodeCard("Text", [run.system_prompt, run.prompt].join("\n\n")),
  );
}

export function Evaluation({ run }) {
  const e = run.evaluation,
    usedModel = e.model !== "offline-rules";
  return h(
    "div",
    null,
    Card(
      "This run",
      Table(
        ["Measure", "Value"],
        [
          ["Total seconds", e.total_seconds],
          ["Method", usedModel ? e.model : "Rules"],
          ["Prompt tokens", e.prompt_tokens],
          ["Response tokens", e.completion_tokens],
          ["Total tokens", e.total_tokens ?? e.tokens],
          ["Model seconds", e.latency],
          ["Retries", e.retries],
          ["Cost (USD)", e.cost_unknown ? "No price is set for this model" : e.cost],
          ["Unsupported statements", (e.unsupported_claims || []).length ? e.unsupported_claims.join(", ") : "None"],
          ["Note", e.note || "None"],
        ],
      ),
    ),
    e.repair &&
      Card(
        "Repair round",
        Table(
          ["Measure", "Value"],
          [
            ["Unsupported statements in the first answer", e.repair.flags_before],
            ["In the corrected answer", scalar(e.repair.flags_after)],
            ["Answer kept", e.repair.kept],
          ],
        ),
      ),
    e.attempts &&
      e.attempts.length > 0 &&
      Card(
        "Attempts",
        Table(
          ["Attempt", "Seconds", "Status"],
          e.attempts.map((a, i) => [i + 1, a.seconds, a.error || (a.repair ? "OK (repair round)" : "OK")]),
          { numeric: [1] },
        ),
      ),
    run.model_output && CodeCard("Model answer as parsed · before the evidence check", JSON.stringify(run.model_output, null, 2)),
    e.raw_reply && CodeCard("Raw reply of the model", e.raw_reply),
  );
}
