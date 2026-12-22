// Building blocks shared by the pages: cards, tables, labels, messages, copy buttons.
// Every text is given to React as text, never as HTML, so a value from a sandbox report cannot run as code.
import { ICONS } from "./icons.js";
import { tone } from "./format.js";

const h = React.createElement,
  { useState, useEffect } = React;

export const Icon = ({ name, size = 18 }) =>
  h(
    "svg",
    {
      className: "icon",
      width: size,
      height: size,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 1.8,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": true,
      focusable: "false",
    },
    (ICONS[name] || []).map(([tag, attrs], i) => h(tag, { key: i, ...attrs })),
  );

export const Spinner = () => h("span", { className: "spinner", "aria-hidden": true });

/** Severity label: Low, Medium, High or Critical, each with its own colour. */
export const Badge = ({ s }) => h("span", { className: "sev tone-" + tone(s) }, s || "Unknown");

/** A card: a section whose first child is its heading. options: id, count, aside, className. */
export const CardWith = (options, title, ...kids) =>
  h(
    "section",
    { className: "card" + (options.className ? " " + options.className : ""), id: options.id },
    h(
      "div",
      { className: "card-head" },
      h("h2", { className: "card-title" }, title),
      options.count !== undefined && h("span", { className: "count" }, options.count),
      options.aside && h("div", { className: "push row" }, options.aside),
    ),
    ...kids,
  );

export const Card = (title, ...kids) => CardWith({}, title, ...kids);

/** options: numeric / mono / tight = lists of column numbers; empty = text shown when there are no rows;
    onRow = click on a row; plain = the first column is not a name, so it is not set in bold; scroll = a long table scrolls inside its card. */
export const Table = (head, rows, options = {}) => {
  if (!rows.length && options.empty) return h("p", { className: "small muted" }, options.empty);
  const kind = (j) =>
    [
      (options.numeric || []).includes(j) && "is-num",
      (options.mono || []).includes(j) && "is-mono",
      (options.tight || []).includes(j) && "is-tight",
    ]
      .filter(Boolean)
      .join(" ") || undefined;
  return h(
    "div",
    { className: "table-wrap" + (options.scroll ? " is-scroll" : ""), tabIndex: options.scroll ? 0 : undefined },
    h(
      "table",
      { className: "table" + (options.onRow ? " is-clickable" : "") + (options.plain ? " is-plain" : "") },
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          head.map((x, j) => h("th", { key: j, scope: "col", className: kind(j) }, x)),
        ),
      ),
      h(
        "tbody",
        null,
        rows.map((r, i) =>
          h(
            "tr",
            { key: i, onClick: options.onRow ? (e) => !e.target.closest("button, a") && options.onRow(i) : undefined },
            r.map((c, j) => h("td", { key: j, className: kind(j) }, c)),
          ),
        ),
      ),
    ),
  );
};

/** A list of sentences (kind "points"), of values such as paths (kind "values"), or of numbered steps (kind "steps"). */
export const List = (items, empty, kind = "points") =>
  items && items.length
    ? h(
        kind === "steps" ? "ol" : "ul",
        { className: "list" + (kind === "values" ? " is-values" : kind === "steps" ? " is-steps" : "") },
        items.map((x, i) => h("li", { key: i }, x)),
      )
    : h("p", { className: "small muted" }, empty || "Not available in this report.");

export const Field = (id, label, props) =>
  h("div", { className: "field" }, h("label", { htmlFor: id }, label), h("input", { id, className: "input", ...props }));

/** A message. kind: error, warn or info. An error is announced to screen readers at once. */
export const Banner = ({ kind = "info", title, onClose, children }) =>
  h(
    "div",
    { className: "banner is-" + kind, role: kind === "error" ? "alert" : "status" },
    h(Icon, { name: kind === "info" ? "info" : "alert" }),
    h("div", { className: "banner-body" }, title && h("div", { className: "banner-title" }, title), h("div", { className: "banner-text" }, children)),
    onClose &&
      h("button", { type: "button", className: "btn btn-ghost btn-small banner-close", onClick: onClose, "aria-label": "Close this message" }, h(Icon, { name: "close", size: 16 })),
  );

/** An empty place that says what to do next. */
export const Empty = ({ icon = "inbox", title, children, actions }) =>
  h(
    "div",
    { className: "empty" },
    h("div", { className: "empty-icon" }, h(Icon, { name: icon, size: 22 })),
    title && h("p", { className: "empty-title" }, title),
    children && h("p", null, children),
    actions && h("div", { className: "row" }, actions),
  );

/** Grey lines shown while data is on its way. */
export const Skeleton = ({ lines = 4 }) =>
  h(
    "div",
    { "aria-hidden": true },
    Array.from({ length: lines }, (_, i) => h("span", { key: i, className: "skeleton", style: { width: 96 - ((i * 17) % 40) + "%" } })),
  );

export const Loading = ({ what = "Loading", lines = 5 }) =>
  h("div", { role: "status" }, h("span", { className: "sr-only" }, what + "…"), h(Skeleton, { lines }));

/** A bar. kind: "sweep" (brand colours) or "met" (green). */
export const Meter = ({ value, max, kind }) =>
  h("span", { className: "meter" + (kind ? " is-" + kind : "") }, h("span", { style: { width: Math.max(0, Math.min(100, max ? (100 * value) / max : 0)) + "%" } }));

// ---- Short messages at the corner of the page ----
let push = () => {};

/** kind: "ok" or "error". */
export const toast = (text, kind = "ok") => push({ text, kind, id: Date.now() + Math.random() });

export function Toasts() {
  const [items, setItems] = useState([]);
  useEffect(() => {
    push = (item) => {
      setItems((all) => [...all.slice(-2), item]);
      setTimeout(() => setItems((all) => all.filter((x) => x.id !== item.id)), item.kind === "error" ? 7000 : 3200);
    };
    return () => {
      push = () => {};
    };
  }, []);
  return h(
    "div",
    { className: "toasts", role: "status", "aria-live": "polite" },
    items.map((t) => h("div", { key: t.id, className: "toast is-" + t.kind }, h(Icon, { name: t.kind === "error" ? "alert" : "check" }), t.text)),
  );
}

// ---- Copying ----
export async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  // Older way, for a page that is opened over plain HTTP from another computer.
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  let done = false;
  try {
    done = document.execCommand("copy");
  } catch {}
  area.remove();
  return done;
}

export function CopyButton({ text, label = "Copy", what, night }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    if (await copyText(text)) {
      setDone(true);
      setTimeout(() => setDone(false), 1600);
    } else toast("The browser blocked copying. Select the text and copy it by hand.", "error");
  };
  return h(
    "button",
    { type: "button", className: "btn btn-small " + (night ? "btn-on-night" : "btn-ghost"), onClick: copy, "aria-label": what ? label + " " + what : undefined },
    h(Icon, { name: done ? "check" : "copy", size: 15 }),
    done ? "Copied" : label,
  );
}

/** Text shown exactly as it is, with a copy button in the card heading. */
export const CodeCard = (title, text) =>
  CardWith({ aside: h(CopyButton, { text, what: "this text" }) }, title, h("div", { className: "code" }, h("pre", { tabIndex: 0 }, text)));
