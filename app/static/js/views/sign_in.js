// The sign-in form and the screen shown while the page starts.
import { Banner, Field, Spinner } from "../ui.js";

const h = React.createElement,
  { useState } = React;

export const Brand = ({ link }) =>
  h(
    link ? "a" : "div",
    { className: "brand", href: link ? "#/dashboard" : undefined },
    h("span", { className: "brand-mark", "aria-hidden": true }),
    h("span", { className: "brand-name" }, "MARS", h("span", { className: "brand-sub" }, "Malware report explainer")),
  );

export const Boot = () =>
  h(
    "main",
    { className: "stage" },
    h("div", { className: "boot", role: "status" }, h("span", { className: "brand-mark", "aria-hidden": true }), "Loading…"),
  );

/** signIn(name, password) returns a promise that fails with a message for the user. */
export function SignIn({ signIn, ended }) {
  const [name, setName] = useState(""),
    [pass, setPass] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const submit = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await signIn(name, pass);
    } catch (e) {
      setError(e.message);
      setPass("");
      setBusy(false);
    }
  };
  return h(
    "main",
    { className: "stage" },
    h(
      "form",
      { className: "signin", onSubmit: submit },
      h(Brand, null),
      h("h1", null, "Sign in"),
      h("p", { className: "muted small", style: { marginBottom: "1.25rem" } }, "Use the account your team gave you."),
      ended && !error && h(Banner, { kind: "info" }, "Your session ended. Sign in again to continue."),
      error && h(Banner, { kind: "error", title: "Sign-in did not work" }, error),
      Field("user", "User name", { value: name, autoComplete: "username", autoFocus: true, onChange: (e) => setName(e.target.value) }),
      Field("pass", "Password", { type: "password", value: pass, autoComplete: "current-password", onChange: (e) => setPass(e.target.value) }),
      h(
        "button",
        { type: "submit", disabled: !name || !pass || busy, className: "btn btn-primary btn-large", style: { width: "100%" } },
        busy && h(Spinner, null),
        busy ? "Signing in…" : "Sign in",
      ),
    ),
  );
}
