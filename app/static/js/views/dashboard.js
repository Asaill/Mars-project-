// Dashboard: how many analyses of each severity are stored, which threat types they show, and the latest ones.
import { Badge, Card, CardWith, Empty, Icon, Loading, Meter, Table } from "../ui.js";
import { SEVERITIES, ago, methodName, shortHash, tone } from "../format.js";
import { href } from "../router.js";

const h = React.createElement;

/** The table of analyses, used here and on the History page. short: leave out the method (the Dashboard has less room). */
export const RunTable = (list, open, opening, short) => {
  const head = ["Time (UTC)", "Sample", "Threat type", "Severity", "Method", ""],
    keep = (row) => (short ? row.filter((_, j) => j !== 4) : row);
  return Table(
    keep(head),
    list.map((r) =>
      keep([
        h("span", { title: ago(r.at) }, r.at),
        h(
          "span",
          { className: "sample-cell", title: r.sha256 },
          h("strong", null, r.filename || shortHash(r.sha256)),
          r.filename && h("span", { className: "mono" }, shortHash(r.sha256)),
        ),
        r.threat,
        h(Badge, { s: r.severity }),
        methodName(r.method),
        h(
          "button",
          { type: "button", className: "btn btn-small", onClick: () => open(r.id), "aria-label": "Open analysis " + r.id },
          opening === r.id ? h("span", { className: "spinner", "aria-hidden": true }) : null,
          "Open",
        ),
      ]),
    ),
    { tight: short ? [0, 3, 4] : [0, 3, 5], plain: true, onRow: (i) => open(list[i].id) },
  );
};

const count = (list, key) => {
  const out = {};
  list.forEach((r) => (out[r[key] || "Unknown"] = (out[r[key] || "Unknown"] || 0) + 1));
  return out;
};

export function Dashboard({ runs, open, opening, showSeverity }) {
  if (!runs) return h("div", null, Card("Analyses by severity", h(Loading, { what: "Loading the analyses" })));
  if (!runs.length)
    return Card(
      "Recent analyses",
      h(
        Empty,
        {
          title: "No analyses yet",
          actions: h("a", { className: "btn btn-primary", href: href("New analysis") }, h(Icon, { name: "plus" }), "Start an analysis"),
        },
        "Upload a CAPE report or enter the SHA-256 of a stored sample. The report appears here when it is done.",
      ),
    );
  const bySeverity = count(runs, "severity"),
    byThreat = Object.entries(count(runs, "threat")).sort((a, b) => b[1] - a[1]),
    most = byThreat.length ? byThreat[0][1] : 0;
  return h(
    "div",
    null,
    h(
      "div",
      { className: "grid-2" },
      Card(
        "Analyses by severity",
        h(
          "div",
          { className: "dist-bar", role: "img", "aria-label": SEVERITIES.map((s) => `${s}: ${bySeverity[s] || 0}`).join(", ") },
          SEVERITIES.filter((s) => bySeverity[s]).map((s) => h("span", { key: s, className: "tone-" + tone(s), style: { flexGrow: bySeverity[s] } })),
        ),
        h(
          "div",
          { className: "dist-legend" },
          SEVERITIES.map((s) =>
            h(
              "button",
              { key: s, type: "button", className: "dist-item tone-" + tone(s), onClick: () => showSeverity(s), title: "Show the " + s + " analyses in History" },
              h("span", { className: "dist-count" }, bySeverity[s] || 0),
              h(Badge, { s }),
            ),
          ),
        ),
        h("p", { className: "card-foot" }, "Click a severity to see its analyses in History."),
      ),
      Card(
        "Threat types found",
        h(
          "div",
          { className: "bars" },
          byThreat.map(([name, n]) => [
            h("span", { key: name + 1 }, name),
            h(Meter, { key: name + 2, value: n, max: most, kind: "sweep" }),
            h("span", { key: name + 3, className: "is-num" }, n),
          ]),
        ),
        h("p", { className: "card-foot" }, "Counted over the " + (runs.length === 200 ? "latest 200" : runs.length) + " stored analyses."),
      ),
    ),
    CardWith(
      { aside: h("a", { className: "btn btn-small btn-ghost", href: href("History") }, "Show all " + runs.length) },
      "Recent analyses",
      RunTable(runs.slice(0, 5), open, opening, true),
    ),
  );
}
