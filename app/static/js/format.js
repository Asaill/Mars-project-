// Small helpers that turn values into the text shown on the page.

export const SEVERITIES = ["Low", "Medium", "High", "Critical"];

/** Name of the colour set of a severity (see .tone-* in components.css). */
export const tone = (severity) => (SEVERITIES.includes(severity) ? severity.toLowerCase() : "unknown");

export const methodName = (method) => (method === "offline-rules" ? "Rules" : method);

export const shortHash = (sha) => sha.slice(0, 16) + "…";

export const scalar = (v) => (typeof v === "boolean" ? (v ? "Yes" : "No") : v === null || v === undefined ? "None" : String(v));

export const plural = (n, one, many) => n + " " + (n === 1 ? one : many);

export const fileSize = (bytes) =>
  bytes < 1024 ? bytes + " B" : bytes < 1048576 ? (bytes / 1024).toFixed(1) + " kB" : (bytes / 1048576).toFixed(1) + " MB";

/** "2026-12-21 10:22:11" (UTC, as the server stores it) as "5 min ago". */
export function ago(at) {
  const then = Date.parse(String(at).replace(" ", "T") + "Z");
  if (Number.isNaN(then)) return "";
  const minutes = Math.round((Date.now() - then) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return minutes + " min ago";
  if (minutes < 1440) return Math.round(minutes / 60) + " h ago";
  return plural(Math.round(minutes / 1440), "day", "days") + " ago";
}

export const isSha256 = (text) => /^[a-fA-F0-9]{64}$/.test(text.trim());

/** A user name as shown on the page: first letter in capitals ("ethar" becomes "Ethar"). The name used to sign in is not changed. */
export const capitalize = (name) => (name ? name.charAt(0).toUpperCase() + name.slice(1) : name);
