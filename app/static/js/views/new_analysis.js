// New analysis: choose a file or a hash, choose the method, start, and watch the six agents work.
import { Banner, Card, Icon, Spinner } from "../ui.js";
import { fileSize, isSha256 } from "../format.js";

const h = React.createElement,
  { useState } = React;

const METHOD_NOTES = {
  rules: "Rules only: the answer is there in about a second and no model is called.",
  ollama: "Local model through Ollama: nothing leaves this computer. An answer can take a few minutes.",
  other: "Hosted model: the evidence summary is sent to the provider named in the settings.",
};

/** The place to drop a file, or the chosen file with its size. */
function FilePicker({ file, disabled, choose }) {
  const [over, setOver] = useState(false);
  const input = h("input", {
    id: "file",
    type: "file",
    className: "file-input",
    disabled,
    onChange: (e) => {
      choose(e.target.files[0]);
      e.target.value = ""; // the same file can be chosen again after "Clear"
    },
  });
  if (file)
    return h(
      "div",
      { className: "file-row" },
      input,
      h(Icon, { name: "file", size: 22 }),
      h("div", { style: { minWidth: 0, flex: 1 } }, h("div", { className: "file-name" }, file.name), h("div", { className: "tiny muted" }, fileSize(file.size))),
      h("button", { type: "button", className: "btn btn-small", disabled, onClick: () => choose(null), "aria-label": "Clear " + file.name }, "Clear"),
    );
  return h(
    "div",
    {
      className: "drop" + (over ? " is-over" : "") + (disabled ? " is-off" : ""),
      onDragOver: (e) => {
        e.preventDefault();
        if (!disabled) setOver(true);
      },
      onDragLeave: () => setOver(false),
      onDrop: (e) => {
        e.preventDefault();
        setOver(false);
        if (!disabled && e.dataTransfer.files.length) choose(e.dataTransfer.files[0]);
      },
    },
    h("span", { className: "drop-icon", "aria-hidden": true }, h(Icon, { name: "upload", size: 22 })),
    h("p", { className: "drop-title" }, over ? "Drop the file to choose it" : "Drop a file here"),
    h("p", { className: "small muted" }, "A CAPE report (.json), or a sample whose report is stored"),
    input,
    h("label", { htmlFor: "file", className: "btn", style: { marginTop: "0.5rem" }, "aria-disabled": disabled || undefined }, "Choose file"),
  );
}

function HashHint({ sha }) {
  const text = sha.trim();
  if (!text) return h("p", { className: "hint" }, "64 characters, 0–9 and a–f.");
  if (isSha256(text)) return h("p", { className: "hint is-ok" }, "This is a complete SHA-256.");
  return h("p", { className: "hint is-warn" }, `A SHA-256 has 64 characters from 0–9 and a–f. This text has ${text.length}.`);
}

/** The stages of the running analysis, as the server reports them. */
function Tracker({ job }) {
  const finished = job.state === "done",
    share = finished ? 100 : (100 * Math.max(0, job.stage - 1)) / job.stages.length;
  return h(
    "div",
    { role: "status", "aria-live": "polite" },
    h("div", { className: "run-line" }, h("span", { style: { width: Math.max(4, share) + "%" } })),
    h(
      "ol",
      { className: "tracker" },
      job.stages.map((s, i) => {
        const n = i + 1,
          state = finished || n < job.stage ? "done" : n === job.stage ? "now" : "";
        return h(
          "li",
          { key: s, className: state },
          h("span", { className: "mark", "aria-hidden": true }, state === "done" ? h(Icon, { name: "check", size: 15 }) : n),
          h("span", null, `${n}. ${s}`),
          h("span", { className: "state" }, state === "now" ? "running" : state === "done" ? "done" : "waiting"),
        );
      }),
    ),
    h(
      "p",
      { className: "tiny muted wrap", style: { marginTop: "0.75rem" } },
      `${job.seconds.toFixed(0)} s so far. A local model can take a few minutes. Analysis ID ${job.analysis_id}`,
    ),
  );
}

export function NewAnalysis({ analysis, cfg, models }) {
  const { file, sha, method, busy, job, error } = analysis,
    kind = method === "rules" ? "rules" : method.startsWith("ollama") ? "ollama" : "other";
  return h(
    "div",
    { className: "grid-form" },
    Card(
      "Analyze a sample",
      h("p", { className: "label", style: { marginBottom: "0.5rem" } }, "File or CAPE report (.json)"),
      h(FilePicker, { file, disabled: busy, choose: analysis.chooseFile }),
      h("div", { className: "or" }, "or"),
      h(
        "div",
        { className: "field" },
        h("label", { htmlFor: "sha" }, "SHA-256 of a stored sample"),
        h("input", {
          id: "sha",
          className: "input mono",
          list: "stored-samples",
          value: sha,
          disabled: !!file || busy,
          spellCheck: false,
          autoComplete: "off",
          placeholder: "Paste a hash or choose one below",
          onChange: (e) => analysis.chooseHash(e.target.value),
        }),
        h("datalist", { id: "stored-samples" }, cfg && cfg.samples.map((x) => h("option", { key: x, value: x }))),
        file ? h("p", { className: "hint" }, "Clear the file to use a hash instead.") : h(HashHint, { sha }),
        cfg &&
          cfg.samples.length > 0 &&
          h(
            "div",
            { className: "samples", role: "group", "aria-label": "Stored samples" },
            cfg.samples.map((x) =>
              h(
                "button",
                { key: x, type: "button", className: "chip", title: x, disabled: !!file || busy, "aria-pressed": sha === x, onClick: () => analysis.chooseHash(x) },
                x.slice(0, 8),
              ),
            ),
          ),
      ),
      h(
        "div",
        { className: "field" },
        h("label", { htmlFor: "method" }, "Analysis method"),
        h(
          "select",
          { id: "method", className: "select", value: method, disabled: busy, onChange: (e) => analysis.setMethod(e.target.value) },
          models.list.map((m) => h("option", { key: m.id, value: m.id }, m.label)),
        ),
        h("p", { className: "hint" }, METHOD_NOTES[kind]),
      ),
      h(
        "button",
        { type: "button", onClick: analysis.start, disabled: busy || (!file && !sha), className: "btn btn-primary btn-large" },
        busy && h(Spinner, null),
        busy ? "Analyzing…" : "Analyze",
      ),
      cfg &&
        h(
          "p",
          { className: "card-foot" },
          `Uploads up to ${cfg.max_upload_mb} MB. A file is handled in memory only; MARS never runs it or writes it to disk.`,
        ),
    ),
    Card(
      busy || error ? "Progress" : "How it works",
      error &&
        h(
          Banner,
          { kind: "error", title: job ? "The analysis stopped" : "The sample was not accepted", onClose: analysis.clearError },
          error,
        ),
      busy && !job && h("div", { role: "status" }, h("div", { className: "run-line is-waiting" }, h("span", null)), h("p", { className: "small muted" }, "Sending the sample to the server…")),
      busy && job && h(Tracker, { job }),
      !busy &&
        h(
          "ol",
          { className: "list is-steps muted" },
          ["Choose a file, or the hash of a stored sample.", "Choose the analysis method.", "Click Analyze. Six agents run one after another, and each stage shows here while it works.", "The report opens by itself when the last stage is done."].map((x, i) =>
            h("li", { key: i }, x),
          ),
        ),
    ),
  );
}
