// Settings: what this server is set to. The team role also sees every setting with its meaning.
import { Card, CardWith, Icon, Loading, Table } from "../ui.js";
import { capitalize } from "../format.js";

const h = React.createElement,
  { useState } = React;

export function Settings({ cfg, conf, user, team }) {
  const [query, setQuery] = useState("");
  if (!cfg) return Card("Configuration", h(Loading, { what: "Loading the settings" }));
  const q = query.trim().toLowerCase(),
    rows = (conf || []).filter((c) => !q || (c.name + " " + c.meaning).toLowerCase().includes(q));
  return h(
    "div",
    null,
    Card(
      "Configuration",
      Table(
        ["Setting", "Value"],
        [
          ["Signed in as", user.login ? `${capitalize(user.user)} (${user.role})` : "Login is off: local user with the team role"],
          ["Sandbox mode", cfg.mode],
          ["Default method", cfg.model],
          ["Prompt version", cfg.prompt_version],
          ["MITRE ATT&CK version", cfg.attack_version],
          ["Stored reports", cfg.samples.length],
        ],
      ),
      h("p", { className: "card-foot" }, "Change these in the .env file, then restart."),
    ),
    team &&
      (conf
        ? CardWith(
            {
              count: rows.length === conf.length ? conf.length : `${rows.length} of ${conf.length}`,
              aside: h(
                "div",
                { className: "search" },
                h(Icon, { name: "search", size: 16 }),
                h("input", { className: "input", type: "search", value: query, placeholder: "Search the settings", "aria-label": "Search the settings", onChange: (e) => setQuery(e.target.value) }),
              ),
            },
            "All settings (team)",
            Table(
              ["Name", "Value", "Default", "Meaning"],
              rows.map((c) => [c.name, c.value, c.default, c.meaning]),
              { mono: [0], empty: "No setting has this text in its name or meaning." },
            ),
            h("p", { className: "card-foot" }, "Secrets are never sent to the page: a secret shows only “set” or “not set”."),
          )
        : Card("All settings (team)", h(Loading, { what: "Loading all settings", lines: 8 }))),
  );
}
