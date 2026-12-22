// MARS page: who is signed in, which page is shown, which analysis is open.
// The pages themselves are in views/; shared parts are in ui.js; calls to the server are in api.js.
import { api, postJson, watchActivity, whenSignedOut } from "./api.js";
import { useAnalysis } from "./analysis.js";
import { PAGES, go, href, useRoute } from "./router.js";
import { Banner, Card, Empty, Icon, Loading, Spinner, Toasts, toast } from "./ui.js";
import { capitalize, tone } from "./format.js";
import { Boot, Brand, SignIn } from "./views/sign_in.js";
import { Dashboard } from "./views/dashboard.js";
import { NewAnalysis } from "./views/new_analysis.js";
import { History } from "./views/history.js";
import { Report } from "./views/report.js";
import { Evaluation, Pipeline, Prompt } from "./views/team.js";
import { Flags } from "./views/flags.js";
import { Settings } from "./views/settings.js";

const h = React.createElement,
  { useState, useEffect } = React;

const SUBTITLES = {
  Dashboard: "What MARS has analysed so far.",
  "New analysis": "Give MARS a sandbox report and get an explanation an analyst can act on.",
  History: "Every stored analysis, newest first.",
  Report: "What this sample did, and what to do about it.",
  Pipeline: "What each agent did with this sample, and how long it took.",
  Prompt: "The exact text that was prepared for the model.",
  Evaluation: "Time, tokens and checks of this run.",
  "Flags & feedback": "Answers the evidence check flagged, and what readers thought of the reports.",
  Settings: "How this server is set up.",
};
const GROUPS = [
  ["Analyses", ["Dashboard", "New analysis", "History"]],
  ["Open analysis", ["Report", "Pipeline", "Prompt", "Evaluation"]],
  ["Team", ["Flags & feedback", "Settings"]],
];

/** The line at the top that moves while the server is asked for something. */
function LoadLine() {
  const [on, setOn] = useState(false);
  useEffect(() => watchActivity(setOn), []);
  return h("div", { className: "loadline" + (on ? " on" : ""), "aria-hidden": true });
}

function ThemeButton() {
  const [theme, setTheme] = useState(window.marsTheme.current());
  const next = theme === "dark" ? "light" : "dark";
  return h(
    "button",
    {
      type: "button",
      className: "btn btn-small btn-ghost",
      onClick: () => {
        window.marsTheme.set(next);
        setTheme(next);
      },
    },
    h(Icon, { name: next === "dark" ? "moon" : "sun", size: 16 }),
    next === "dark" ? "Dark" : "Light",
  );
}

function App() {
  const route = useRoute(),
    [user, setUser] = useState(null), // null: not known yet; false: sign-in needed
    [ended, setEnded] = useState(false), // the session ran out while the page was open
    [preview, setPreview] = useState(false), // a team member looking at the analyst view
    [run, setRun] = useState(null), // the analysis that is open
    [runError, setRunError] = useState(""),
    [opening, setOpening] = useState(null), // ID of the analysis that is being fetched
    [runs, setRuns] = useState(null), // null: not loaded yet
    [cfg, setCfg] = useState(null),
    [conf, setConf] = useState(null),
    [adm, setAdm] = useState(null),
    [models, setModels] = useState({ list: [], default: "rules" }),
    [severity, setSeverity] = useState(null), // filter of the History page
    [err, setErr] = useState("");
  const team = !!user && user.role === "team" && !preview;
  const fail = (e) => setErr(e.message);

  const refresh = () => {
    if (!user) return;
    api("/api/runs").then(setRuns).catch(fail);
    if (team) {
      api("/api/admin").then(setAdm).catch(fail);
      api("/api/config").then(setConf).catch(fail);
    }
  };
  const open = (id) => go("Report", id);
  const analysis = useAnalysis(models.default, (id) => {
    toast("The analysis is done.");
    open(id);
    refresh();
  });

  // A 401 from any call brings back the sign-in form.
  useEffect(() => {
    whenSignedOut(() =>
      setUser((now) => {
        if (now) setEnded(true);
        return false;
      }),
    );
    api("/api/me")
      .then(setUser)
      .catch(() => setUser(false));
  }, []);
  useEffect(() => {
    if (!user) return;
    api("/api/settings").then(setCfg).catch(fail);
    api("/api/models").then(setModels).catch(fail);
  }, [user]);
  // The lists are fetched again on every change of page, so they are never older than the last click.
  useEffect(refresh, [user, team, route.tab]);

  // The address names the analysis to show; it is fetched when it is not the one already open.
  useEffect(() => {
    if (!user || !route.runId || (run && run.id === route.runId)) return;
    let stale = false;
    setRunError("");
    setOpening(route.runId);
    api("/api/runs/" + route.runId)
      .then((d) => !stale && setRun(d))
      .catch((e) => !stale && setRunError(e.message))
      .finally(() => !stale && setOpening(null));
    return () => {
      stale = true;
    };
  }, [user, route.runId]);

  useEffect(() => {
    setErr("");
    window.scrollTo(0, 0);
    document.title = route.tab + " – MARS";
  }, [route.tab, route.runId]);
  // A page of the team role is not shown to an analyst (or in the analyst preview).
  useEffect(() => {
    if (user && route.page.team && !team) go("Dashboard");
  }, [user, team, route.tab]);

  const signIn = async (username, password) => {
    setUser(await postJson("/api/login", { username, password }));
    setEnded(false);
  };
  const signOut = async () => {
    await fetch("/api/logout", { method: "POST" });
    setRun(null);
    setRuns(null);
    setAdm(null);
    go("Dashboard");
    setUser(false);
  };
  const review = async (id) => {
    try {
      await api("/api/runs/" + id + "/review", { method: "POST" });
      toast("Run " + id + " is marked as reviewed.");
      refresh();
    } catch (e) {
      fail(e);
    }
  };

  if (user === null) return h(Boot, null);
  if (user === false) return h(SignIn, { signIn, ended });

  const tab = route.tab,
    current = run && (!route.runId || run.id === route.runId) ? run : null;
  let body;
  if (tab === "Dashboard")
    body = h(Dashboard, {
      runs,
      open,
      opening,
      showSeverity: (s) => {
        setSeverity(s);
        go("History");
      },
    });
  else if (tab === "New analysis") body = h(NewAnalysis, { analysis, cfg, models });
  else if (tab === "History") body = h(History, { runs, open, opening, severity, setSeverity });
  else if (tab === "Settings") body = h(Settings, { cfg, conf, user, team });
  else if (tab === "Flags & feedback") body = h(Flags, { adm, open, review });
  else if (runError)
    body = Card(
      tab,
      h(
        Empty,
        { icon: "alert", title: "This analysis could not be opened", actions: h("a", { className: "btn", href: href("History") }, "Go to History") },
        runError,
      ),
    );
  else if (!current && opening) body = Card(tab, h(Loading, { what: "Opening the analysis", lines: 7 }));
  else if (!current)
    body = Card(
      tab,
      h(
        Empty,
        {
          icon: "report",
          title: "No analysis is open",
          actions: [
            h("a", { key: 1, className: "btn btn-primary", href: href("New analysis") }, h(Icon, { name: "plus" }), "Start an analysis"),
            h("a", { key: 2, className: "btn", href: href("History") }, "Choose one from History"),
          ],
        },
        "Run or open an analysis first.",
      ),
    );
  else if (tab === "Report") body = h(Report, { key: current.id, run: current });
  else if (tab === "Pipeline") body = h(Pipeline, { run: current });
  else if (tab === "Prompt") body = h(Prompt, { run: current });
  else body = h(Evaluation, { run: current });

  const waiting = adm ? adm.flagged.filter((f) => !f.reviewed).length : 0;
  const link = (p) =>
    h(
      "a",
      { key: p.tab, className: "nav-link", href: href(p.tab, run && run.id), "aria-current": p.tab === tab ? "page" : undefined },
      h(Icon, { name: p.icon }),
      p.tab,
      p.tab === "New analysis" && analysis.busy && h("span", { className: "nav-busy", title: "An analysis is running" }, h(Spinner, null)),
      p.tab === "Flags & feedback" && waiting > 0 && h("span", { className: "nav-count", title: waiting + " flagged reports wait for a review" }, waiting),
    );

  return h(
    "div",
    { className: "shell" },
    h(LoadLine, null),
    h("a", { className: "skip", href: "#main", onClick: (e) => (e.preventDefault(), document.getElementById("main").focus()) }, "Skip to the page"),
    h(
      "nav",
      { className: "rail", "aria-label": "Pages" },
      h(Brand, { link: true }),
      GROUPS.map(([label, tabs]) => {
        const pages = PAGES.filter((p) => tabs.includes(p.tab) && (team || !p.team));
        return [
          h("p", { key: label, className: "nav-group", title: label === "Open analysis" && run ? run.filename : undefined }, label === "Open analysis" && run ? run.filename : label === "Team" && !team ? "Server" : label),
          ...pages.map(link),
        ];
      }),
      h(
        "div",
        { className: "rail-foot" },
        h(
          "div",
          { className: "who" },
          h("span", { className: "who-initial", "aria-hidden": true }, (user.login ? user.user : "L").slice(0, 1)),
          h(
            "div",
            { style: { minWidth: 0 } },
            h("div", { className: "who-name" }, user.login ? capitalize(user.user) : "Local demo"),
            h("div", { className: "who-role" }, user.login ? user.role + " role" : "Login is off"),
          ),
        ),
        user.role === "team" &&
          h(
            "button",
            {
              type: "button",
              className: "btn btn-small",
              "aria-pressed": preview,
              onClick: () => {
                setPreview(!preview);
                go("Dashboard");
              },
            },
            h(Icon, { name: "eye", size: 16 }),
            preview ? "Back to team view" : "Preview analyst view",
          ),
        h(
          "div",
          { className: "rail-actions" },
          h(ThemeButton, null),
          user.login && h("button", { type: "button", className: "btn btn-small btn-ghost", onClick: signOut }, h(Icon, { name: "signout", size: 16 }), "Sign out"),
        ),
      ),
    ),
    h(
      "main",
      { className: "page", id: "main", tabIndex: -1 },
      h(
        "header",
        { className: "page-head" },
        h(
          "div",
          null,
          h("h1", { className: "page-title" }, tab),
          h("p", { className: "page-sub" }, SUBTITLES[tab]),
        ),
        tab === "Dashboard" && h("a", { className: "btn btn-primary push", href: href("New analysis") }, h(Icon, { name: "plus" }), "New analysis"),
        route.page.needsRun &&
          current &&
          h("div", { className: "push row" }, h("span", { className: "chip" }, "Run " + current.id), h("span", { className: "sev tone-" + tone(current.report.severity) }, current.report.threat_type)),
      ),
      err && h(Banner, { kind: "error", title: "Something did not load", onClose: () => setErr("") }, err),
      h("div", { className: "view", key: tab + ":" + (current ? current.id : "") }, body),
    ),
    h(Toasts, null),
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(h(App));
