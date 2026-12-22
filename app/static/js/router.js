// The pages of MARS and their addresses. The part of the address after # names the page
// (and the analysis that is open), so the back button, a reload and a saved link all work.
const { useState, useEffect } = React;

// team: the page needs the team role. The server refuses its data to an analyst; hiding it is only tidiness.
// needsRun: the page shows the analysis that is open.
export const PAGES = [
  { tab: "Dashboard", slug: "dashboard", icon: "dashboard" },
  { tab: "New analysis", slug: "new", icon: "plus" },
  { tab: "History", slug: "history", icon: "history" },
  { tab: "Report", slug: "report", icon: "report", needsRun: true },
  { tab: "Pipeline", slug: "pipeline", icon: "pipeline", needsRun: true, team: true },
  { tab: "Prompt", slug: "prompt", icon: "prompt", needsRun: true, team: true },
  { tab: "Evaluation", slug: "evaluation", icon: "evaluation", needsRun: true, team: true },
  { tab: "Flags & feedback", slug: "flags", icon: "flag", team: true },
  { tab: "Settings", slug: "settings", icon: "settings" },
];

const page = (tab) => PAGES.find((p) => p.tab === tab) || PAGES[0];

export function parse(hash) {
  const [slug, id] = hash.replace(/^#\/?/, "").split("/");
  const found = PAGES.find((p) => p.slug === slug) || PAGES[0];
  return { tab: found.tab, page: found, runId: found.needsRun && /^\d+$/.test(id || "") ? Number(id) : null };
}

export const href = (tab, runId) => {
  const p = page(tab);
  return "#/" + p.slug + (p.needsRun && runId ? "/" + runId : "");
};

export const go = (tab, runId) => {
  const target = href(tab, runId);
  if (location.hash !== target) location.hash = target;
};

export function useRoute() {
  const [route, setRoute] = useState(() => parse(location.hash));
  useEffect(() => {
    const changed = () => setRoute(parse(location.hash));
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  return route;
}
