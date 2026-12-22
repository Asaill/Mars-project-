// History: every stored analysis, with a search field and a severity filter.
import { Card, Empty, Icon, Loading } from "../ui.js";
import { SEVERITIES, methodName, plural } from "../format.js";
import { href } from "../router.js";
import { RunTable } from "./dashboard.js";

const h = React.createElement,
  { useState } = React;
const PAGE = 50;

export function History({ runs, open, opening, severity, setSeverity }) {
  const [query, setQuery] = useState(""),
    [shown, setShown] = useState(PAGE);
  if (!runs) return Card("All analyses", h(Loading, { what: "Loading the analyses", lines: 8 }));
  if (!runs.length)
    return Card(
      "All analyses",
      h(
        Empty,
        { title: "No analyses yet", actions: h("a", { className: "btn btn-primary", href: href("New analysis") }, h(Icon, { name: "plus" }), "Start an analysis") },
        "Start one in New analysis.",
      ),
    );
  const q = query.trim().toLowerCase(),
    list = runs.filter(
      (r) =>
        (!severity || r.severity === severity) &&
        (!q || [r.filename, r.sha256, r.threat, methodName(r.method), String(r.id)].some((x) => (x || "").toLowerCase().includes(q))),
    );
  return Card(
    "All analyses",
    h(
      "div",
      { className: "toolbar" },
      h(
        "div",
        { className: "search" },
        h(Icon, { name: "search", size: 16 }),
        h("input", {
          className: "input",
          type: "search",
          value: query,
          placeholder: "Search by name, hash, threat type or method",
          "aria-label": "Search the analyses",
          onChange: (e) => {
            setQuery(e.target.value);
            setShown(PAGE);
          },
        }),
      ),
      h(
        "div",
        { className: "row", role: "group", "aria-label": "Show one severity" },
        [null, ...SEVERITIES].map((s) =>
          h("button", { key: s || "all", type: "button", className: "chip", "aria-pressed": severity === s, onClick: () => setSeverity(s) }, s || "All"),
        ),
      ),
      h("span", { className: "push small muted", role: "status" }, list.length === runs.length ? plural(runs.length, "analysis", "analyses") : `${list.length} of ${runs.length}`),
    ),
    list.length
      ? RunTable(list.slice(0, shown), open, opening)
      : h(
          Empty,
          {
            icon: "search",
            title: "Nothing matches",
            actions: h(
              "button",
              {
                type: "button",
                className: "btn",
                onClick: () => {
                  setQuery("");
                  setSeverity(null);
                },
              },
              "Show all analyses",
            ),
          },
          "No stored analysis fits this search and filter.",
        ),
    list.length > shown &&
      h("p", { className: "card-foot" }, h("button", { type: "button", className: "btn btn-small", onClick: () => setShown(shown + PAGE) }, `Show ${Math.min(PAGE, list.length - shown)} more`)),
    runs.length === 200 && h("p", { className: "card-foot" }, "The list holds the latest 200 analyses."),
  );
}
