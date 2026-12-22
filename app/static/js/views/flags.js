// Flags & feedback (team): reports whose model answer was flagged, the ratings, and the measurements of each method.
import { Card, CardWith, Loading, Meter, Spinner, Table } from "../ui.js";
import { methodName, shortHash } from "../format.js";

const h = React.createElement,
  { useState } = React;

export function Flags({ adm, open, review }) {
  const [marking, setMarking] = useState(null);
  if (!adm) return Card("Reports flagged for review", h(Loading, { what: "Loading the flags" }));
  const mark = async (id) => {
    setMarking(id);
    await review(id);
    setMarking(null);
  };
  const waiting = adm.flagged.filter((f) => !f.reviewed).length;
  return h(
    "div",
    null,
    CardWith(
      { count: adm.flagged.length ? waiting + " waiting" : undefined },
      "Reports flagged for review",
      Table(
        ["Run", "Sample", "Unsupported statements", "Review"],
        adm.flagged.map((f) => [
          h("button", { type: "button", className: "linklike", onClick: () => open(f.id), "aria-label": "Open run " + f.id }, f.id),
          h("span", { className: "mono", title: f.sha256 }, shortHash(f.sha256)),
          f.claims.join(", "),
          f.reviewed
            ? `${f.reviewed} by ${f.reviewed_by}`
            : h("button", { type: "button", className: "btn btn-small", disabled: marking === f.id, onClick: () => mark(f.id) }, marking === f.id && h(Spinner, null), "Mark reviewed"),
        ]),
        { tight: [0, 1], empty: "No report has been flagged." },
      ),
    ),
    Card(
      "Feedback by threat type",
      Table(
        ["Threat type", "Useful", "Not useful", "Share of the ratings that say useful"],
        adm.feedback.map((f) => [f.threat, f.up, f.down, h(Meter, { value: f.up, max: f.up + f.down, kind: "met" })]),
        { numeric: [1, 2], empty: "No report has been rated yet. The rating buttons are at the end of every report." },
      ),
    ),
    Card(
      "Feedback comments",
      Table(
        ["Run", "Rating", "Comment", "By", "UTC"],
        adm.comments.map((f) => [f.id, f.rating === "up" ? "Useful" : "Not useful", f.comment, f.user, f.at]),
        { tight: [0, 4], empty: "No comment has been written yet." },
      ),
    ),
    Card(
      "Measurements by method",
      Table(
        ["Method", "Runs", "Mean seconds", "Mean tokens", "Flags"],
        adm.methods.map((m) => [methodName(m.method), m.runs, m.mean_seconds, m.mean_tokens, m.flags]),
        { numeric: [1, 2, 3, 4], empty: "No analysis has been stored yet." },
      ),
      h("p", { className: "card-foot" }, `${adm.runs} runs in total · mean ${adm.mean_seconds} s · mean cost ${adm.mean_cost} USD · ${adm.fallbacks} fell back to the rules`),
    ),
  );
}
