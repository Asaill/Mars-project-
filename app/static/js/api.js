// Every call to the server goes through here.
// A failed call throws an Error whose message can be shown to the user as it is.

let signedOut = () => {};
let pending = 0;
const watchers = new Set();

/** Called when the server answers 401: the session ended, so the sign-in form must come back. */
export const whenSignedOut = (fn) => {
  signedOut = fn;
};

/** Tells the listener whether any call is under way (for the progress line at the top). */
export const watchActivity = (fn) => {
  watchers.add(fn);
  return () => watchers.delete(fn);
};

const count = (step) => {
  pending += step;
  watchers.forEach((fn) => fn(pending > 0));
};

/** quiet: do not move the progress line (used for the status checks that repeat while an analysis runs). */
export async function api(url, options, quiet = false) {
  if (!quiet) count(1);
  try {
    let r;
    try {
      r = await fetch(url, options);
    } catch {
      throw Error("The server did not answer. Check that MARS is running and that this computer can reach it, then try again.");
    }
    let d = null;
    try {
      d = await r.json();
    } catch {}
    if (r.status === 401 && url !== "/api/login") signedOut();
    if (!r.ok) throw Error(d && typeof d.detail === "string" ? d.detail : "The request failed (" + r.status + ").");
    return d;
  } finally {
    if (!quiet) count(-1);
  }
}

export const postJson = (url, body) =>
  api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
