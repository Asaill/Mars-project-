// One analysis from the form to the finished report.
// The state lives outside the form, so an analysis keeps running while the user looks at another page.
import { api } from "./api.js";

const { useState, useEffect } = React;
const pause = (ms) => new Promise((done) => setTimeout(done, ms));

export function useAnalysis(defaultMethod, onDone) {
  const [file, setFile] = useState(null),
    [sha, setSha] = useState(""),
    [method, setMethod] = useState(""),
    [busy, setBusy] = useState(false),
    [job, setJob] = useState(null),
    [error, setError] = useState("");
  useEffect(() => setMethod(defaultMethod), [defaultMethod]);

  // The server answers at once with an analysis ID. The status address is then asked until the
  // analysis is done, and the stage it reports is shown.
  const start = async () => {
    setBusy(true);
    setError("");
    setJob(null);
    const f = new FormData();
    file ? f.append("file", file) : f.append("sha256", sha);
    f.append("model", method);
    try {
      const accepted = await api("/api/analyze", { method: "POST", body: f });
      let s;
      for (;;) {
        s = await api(accepted.status_url, undefined, true);
        setJob(s);
        if (s.state === "done" || s.state === "failed") break;
        await pause(700);
      }
      if (s.state === "failed") throw Error(s.error ? s.error.detail : "The analysis failed.");
      setFile(null);
      setSha("");
      onDone(s.run_id);
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  };

  return {
    file,
    sha,
    method,
    busy,
    job,
    error,
    start,
    setMethod,
    clearError: () => setError(""),
    chooseFile: (f) => {
      setFile(f || null);
      if (f) setSha("");
      setError("");
    },
    chooseHash: (text) => {
      setSha(text);
      setError("");
    },
  };
}
