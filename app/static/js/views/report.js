// Report: the verdict, the behaviour and techniques behind it, what to do, the indicators, and the feedback form.
import { postJson } from "../api.js";
import { Badge, Banner, Card, CardWith, CopyButton, Icon, List, Meter, Spinner, Table } from "../ui.js";
import { tone } from "../format.js";

const h = React.createElement,
  { useState, useEffect } = React;

const IOC_TITLES = {
  hashes: "Sample hashes",
  ips: "IP addresses",
  urls: "URLs requested",
  url_strings: "URLs found as text (not requested)",
  files: "Files",
  registry_keys: "Registry keys",
  domains: "Domains",
  mutexes: "Mutexes",
  commands: "Commands",
};
const SECTIONS = [
  ["verdict", "Verdict"],
  ["behaviour", "Behaviour"],
  ["techniques", "ATT&CK"],
  ["types", "Threat types"],
  ["findings", "Findings"],
  ["actions", "Actions"],
  ["indicators", "Indicators"],
  ["feedback", "Feedback"],
];
const calm = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** The confidence as an orbit around a planet that is lit in the colour of the severity. */
function Orbit({ value }) {
  const [drawn, setDrawn] = useState(calm()), // the arc and its moon start at zero and sweep to the value
    [shown, setShown] = useState(calm() ? value : 0); // the number counts up beside them
  useEffect(() => {
    if (calm()) return;
    const began = performance.now();
    let frame = requestAnimationFrame(function step(now) {
      const t = Math.min(1, (now - began) / 1000);
      setDrawn(true);
      setShown(Math.round(value * (1 - Math.pow(1 - t, 3))));
      if (t < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  const r = 92,
    around = 2 * Math.PI * r,
    part = drawn ? value / 100 : 0;
  return h(
    "div",
    { className: "orbit", role: "img", "aria-label": value + "% confidence" },
    h("div", { className: "planet" }),
    h(
      "svg",
      { viewBox: "0 0 200 200", "aria-hidden": true },
      h("circle", { className: "orbit-track", cx: 100, cy: 100, r }),
      h("circle", { className: "orbit-arc", cx: 100, cy: 100, r, strokeDasharray: around, strokeDashoffset: around * (1 - part) }),
      h("g", { className: "orbit-moon", style: { transform: `rotate(${part * 360}deg)` } }, h("circle", { cx: 100, cy: 8, r: 5 })),
    ),
    h("div", { className: "orbit-value", "aria-hidden": true }, h("span", { className: "orbit-number" }, shown, h("small", null, "%")), h("span", { className: "orbit-label" }, "confidence")),
  );
}

function Verdict({ run }) {
  const r = run.report,
    e = run.evaluation,
    usedModel = e.model !== "offline-rules";
  return h(
    "section",
    { className: "verdict tone-" + tone(r.severity), id: "verdict" },
    (r.synthetic || e.fell_back || r.review_needed) &&
      h(
        "div",
        { className: "verdict-alerts" },
        r.review_needed &&
          h(
            Banner,
            { kind: "warn" },
            "Review needed. The model made statements that the evidence does not support. A summary built from the evidence is shown instead.",
          ),
        e.fell_back && h(Banner, { kind: "warn", title: "The rules were used instead of the model" }, e.note),
        r.synthetic && h(Banner, { kind: "warn" }, h("strong", null, "Synthetic demonstration · Exclude from evaluation")),
      ),
    h(
      "div",
      { className: "verdict-panel" },
      h(
        "div",
        null,
        h("h2", { className: "verdict-label" }, "Verdict"),
        h("div", { className: "verdict-kind" }, h(Badge, { s: r.severity }), "Behaviour"),
        h("p", { className: "verdict-type" }, r.threat_type),
        h("p", { className: "verdict-summary" }, r.summary),
        h(
          "div",
          { className: "verdict-meta" },
          h("span", { className: "chip" }, h(Icon, { name: "file", size: 14 }), run.filename),
          h("span", { className: "chip" }, "Run " + run.id),
          h("span", { className: "chip" }, run.at + " UTC"),
          run.cache === "HIT" && h("span", { className: "chip is-ok" }, h(Icon, { name: "bolt", size: 14 }), "Cache hit"),
        ),
        h(
          "div",
          { className: "verdict-actions" },
          h("a", { href: `/api/runs/${run.id}/download`, className: "btn btn-on-night" }, h(Icon, { name: "download" }), "Download report"),
        ),
      ),
      h(Orbit, { value: r.confidence }),
    ),
    h(
      "div",
      { className: "verdict-notes" },
      r.limited && h(Banner, { kind: "info" }, "Evidence is limited: " + r.limited + "."),
      h(
        "dl",
        { className: "facts" },
        h("dt", null, `SHA-256 (${run.hash_source || "sample"})`),
        h("dd", { className: "row" }, h("span", { className: "mono" }, run.sha256), h(CopyButton, { text: run.sha256, what: "the SHA-256" })),
        h("dt", null, "Source and method"),
        h("dd", null, `source: ${run.source}, method: ${usedModel ? e.model : "rules"}`),
        usedModel && h("dt", null, "Threat type"),
        usedModel &&
          h(
            "dd",
            null,
            `Threat type by the model: ${r.model_threat_type} · by the rules: ${r.rules_threat_type}` +
              (r.threat_type_source === "rules" && r.model_threat_type !== r.rules_threat_type ? " · the rules decide the type that is shown" : ""),
          ),
      ),
      r.family_label &&
        h(
          "div",
          { className: "note" },
          r.family_label.category
            ? h("strong", null, "Family label in the sandbox report · " + r.family_label.category)
            : "The family labels in the sandbox report disagree. Review required.",
          r.family_label.category &&
            h(
              "p",
              { className: "muted" },
              r.family_label.source + " family " + r.family_label.family + " · Shown for comparison only. The verdict above is based on behaviour and does not use this label.",
            ),
        ),
    ),
  );
}

/** Buttons that scroll to a part of the report; the part on screen is marked. */
function JumpBar() {
  const [here, setHere] = useState("verdict");
  useEffect(() => {
    const seen = new IntersectionObserver(
      (entries) => entries.forEach((entry) => entry.isIntersecting && setHere(entry.target.id)),
      { rootMargin: "-20% 0px -65% 0px" },
    );
    SECTIONS.forEach(([id]) => {
      const part = document.getElementById(id);
      if (part) seen.observe(part);
    });
    return () => seen.disconnect();
  }, []);
  return h(
    "nav",
    { className: "jump", "aria-label": "Parts of this report" },
    SECTIONS.map(([id, label]) =>
      h(
        "button",
        {
          key: id,
          type: "button",
          "aria-current": here === id ? "true" : undefined,
          onClick: () => {
            const part = document.getElementById(id);
            if (part) part.scrollIntoView({ block: "start" });
          },
        },
        label,
      ),
    ),
  );
}

function Feedback({ runId }) {
  const [comment, setComment] = useState(""),
    [sending, setSending] = useState(""),
    [saved, setSaved] = useState(""),
    [message, setMessage] = useState("");
  const send = async (rating) => {
    setSending(rating);
    try {
      await postJson("/api/feedback/" + runId, { rating, comment });
      setSaved(rating);
      setMessage("Thank you, your feedback was saved.");
    } catch (e) {
      setMessage("Could not save feedback. " + e.message);
    }
    setSending("");
  };
  const button = (rating, label, icon) =>
    h(
      "button",
      { type: "button", className: "btn" + (saved === rating ? " is-chosen" : ""), disabled: !!sending, "aria-pressed": saved === rating, onClick: () => send(rating) },
      sending === rating ? h(Spinner, null) : h(Icon, { name: icon }),
      label,
    );
  return CardWith(
    { id: "feedback" },
    "Was this report useful?",
    h(
      "div",
      { className: "field" },
      h("label", { htmlFor: "comment" }, "Comment (optional)"),
      h("textarea", { id: "comment", className: "textarea", value: comment, maxLength: 1000, onChange: (e) => setComment(e.target.value) }),
      h("p", { className: "hint" }, comment.length + " of 1000 characters"),
    ),
    h("div", { className: "feedback-buttons" }, button("up", "Yes", "thumbUp"), button("down", "No", "thumbDown"), message && h("span", { role: "status", className: "small" }, message)),
  );
}

export function Report({ run }) {
  const r = run.report,
    s = run.summary;
  const met = Object.entries(r.category_scores).filter(([, v]) => v.points > 0);
  const kinds = Object.entries(r.iocs),
    none = kinds.filter(([, v]) => !v.length);
  return h(
    "div",
    { className: "report" },
    h(JumpBar, null),
    h(Verdict, { run }),
    CardWith(
      { id: "behaviour", count: r.behaviours.length || undefined },
      "Observed behaviour",
      Table(
        ["Behaviour", "Evidence", "Process", "Times"],
        r.behaviours.map((b) => [b.name, b.detail, b.process, b.count]),
        { numeric: [3], empty: "No behaviour pattern was found in this report." },
      ),
    ),
    CardWith(
      { id: "techniques", count: r.techniques.length || undefined },
      "MITRE ATT&CK (version " + r.attack_version + ")",
      Table(
        ["ID", "Technique", "Tactic", "Evidence"],
        r.techniques.map((t) => [
          h("a", { href: t.url, target: "_blank", rel: "noopener", className: "technique-id", title: "Open " + t.id + " on attack.mitre.org in a new tab" }, t.id, h(Icon, { name: "external", size: 12 })),
          h("span", { className: "words" }, t.name),
          h("span", { className: "words" }, t.tactic),
          h(
            "ul",
            { className: "evidence-lines" },
            t.evidence.map((x, i) => h("li", { key: i }, x)),
          ),
        ]),
        { tight: [0], empty: "No technique is supported by the evidence." },
      ),
      r.other_techniques.length > 0 &&
        h("p", { className: "card-foot" }, "Also supported by the evidence, but not named in the answer: " + r.other_techniques.map((t) => `${t.id} ${t.name}`).join("; ")),
    ),
    CardWith(
      { id: "types" },
      "Evidence for each threat type",
      Table(
        ["Threat type", "Points", "Needed", "Evidence"],
        met.map(([k, v]) => [
          h("span", null, k, v.met && h("span", { className: "met" }, "✓ met")),
          h("span", { className: "points" }, v.points, h(Meter, { value: v.points, max: Math.max(v.points, v.needed), kind: v.met ? "met" : undefined })),
          v.needed,
          v.reasons.join("; "),
        ]),
        { numeric: [2], empty: "No threat type has any point in this report." },
      ),
      h("p", { className: "card-foot" }, "A type is met (✓) when it has the points needed, from at least two kinds of evidence."),
    ),
    h(
      "div",
      { className: "grid-2" },
      CardWith({ id: "findings" }, "Key findings", List(r.findings)),
      CardWith({ id: "actions" }, "Recommended actions", List(r.mitigations, null, "steps")),
    ),
    r.model_advice && r.model_advice.length > 0 && Card("General advice from the model (not checked against the evidence)", List(r.model_advice)),
    h(
      "div",
      { className: "grid-2", id: "indicators" },
      kinds
        .filter(([, v]) => v.length)
        .map(([k, v]) => {
          const actions = k === "files" ? s.file_actions : k === "registry_keys" ? s.registry_actions : null;
          return h(
            "div",
            { key: k },
            CardWith(
              { count: v.length, aside: h(CopyButton, { text: v.join("\n"), label: "Copy all", what: (IOC_TITLES[k] || k).toLowerCase() }) },
              IOC_TITLES[k] || k,
              List(
                v.map((x) => (actions && actions[x] ? actions[x].join(" / ") + " · " + x : x)),
                null,
                "values",
              ),
            ),
          );
        }),
      none.length > 0 &&
        h(
          "div",
          null,
          Card(
            "Not available in this report",
            h(
              "div",
              { className: "row" },
              none.map(([k]) => h("span", { key: k, className: "tag" }, IOC_TITLES[k] || k)),
            ),
            h("p", { className: "card-foot" }, "The sandbox report holds no value of these kinds."),
          ),
        ),
    ),
    h(Feedback, { runId: run.id }),
  );
}
