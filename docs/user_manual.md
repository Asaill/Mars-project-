# User manual

> **Public repository note:** Raw CAPE reports, development report archives, generated results, and private study records are not distributed in this snapshot. Use the synthetic examples in `examples/` for a local demo; workflows requiring the original research datasets need authorized local access.

## Signing in

If login is switched on, the page asks for a user name and a password. Your name and role are shown at the foot of the menu: an **analyst** sees Dashboard, New analysis, Report, History and Settings; the **team** also sees Pipeline, Prompt, Evaluation and Flags & feedback. A team member can use "Preview analyst view" to see the page as an analyst does.

## Finding your way

- The menu on the left has three groups: the analyses, the analysis that is open (its file name is the heading of the group), and the server. On a narrow screen the menu is a bar at the top that scrolls sideways.
- Every page has its own address, for example `#/report/12` for the report of run 12. The back button of the browser, a reload and a saved link all work.
- A line at the top of the page moves while the server is asked for something; lists show grey placeholder lines until their data is there.
- **Dark** or **Light** at the foot of the menu switches the theme. The choice is kept in the browser; without one the setting of the computer decides.
- A message that something failed says what happened and can be closed. Short confirmations ("The analysis is done.") appear at the bottom right and leave by themselves.

## Starting an analysis

1. Open **New analysis**.
2. Give one of:
   - a **CAPE report** (a `.json` file), dropped on the marked area or chosen with **Choose file**,
   - a **sample file** (only its SHA-256 is used unless a CAPE server is configured; the file is never run),
   - a **SHA-256**, typed or chosen from the buttons of the stored reports.
3. Choose the **analysis method**: "Without a model (rules only)" or one of the local models.
4. Press **Analyze**. The six stages are listed under **Progress** and the running one is marked; a local model can take a few minutes. You can open another page meanwhile: the menu shows that an analysis is running. When the last stage is done the report opens.

## Reading the report

| Part | What it tells you |
|---|---|
| Verdict | Severity, threat type and confidence, and a short explanation in plain English. The planet is lit in the colour of the severity and the arc around it is the confidence. Notes appear when the evidence is limited, when the model's answer had to be replaced, or when the rules were used because the model gave no valid answer |
| Threat type by the model / by the rules | Shown when a model was used. If they differ and the model's type is not supported by the evidence, the rules' type is shown |
| Family label in the sandbox report | The malware family that CAPE or the antivirus labels name, for comparison only. The verdict does not use it |
| Observed behaviour | The behaviour patterns found in the trace, each with the evidence, the process and how often it was seen |
| MITRE ATT&CK | The techniques that the evidence supports, with the evidence lines. The ID opens the technique's page at MITRE |
| Evidence for each threat type | The points each type collected and the reasons. A type is met (✓) when it has the points it needs from at least two kinds of evidence |
| Key findings | Things that are easy to miss in long lists |
| Recommended actions | Three to five concrete steps, taken from the supported techniques |
| Indicators | Hashes, addresses, domains, URLs, files, registry keys, mutexes and commands. "URLs found as text" were seen in the report but not requested |

**Confidence** says how well the evidence supports the threat type, from 0 to 100. It is computed from the evidence table and is not the model's own number. It is capped at 50 when the answer contained unsupported statements.

The bar above the verdict jumps to a part of the report and marks the part that is on screen. **Copy** beside the SHA-256 and **Copy all** on each indicator card put the values on the clipboard. Kinds of indicator without any value are named together in the last card.

**Download report** saves the report as Markdown.

**History** lists every stored analysis. The search field looks in the name, the hash, the threat type, the method and the run number, and the buttons beside it show one severity. A click on a severity on the Dashboard opens History with that filter.

**Was this report useful?** Yes or No, with an optional comment, is stored with your user name.

## What the report cannot tell you

- "Benign" means that this trace shows nothing suspicious. It does not prove that the file is safe: malware can stay quiet in a sandbox.
- A URL in a report is not proof of a connection, which is why contacted and merely seen URLs are listed apart.
- Rules can miss behaviour, and a model can word things wrongly in ways the checks do not catch. Check important statements against the evidence lines.

## For the team

| Tab | Content |
|---|---|
| Pipeline | Seconds per stage; what the preprocessor removed, by filter group; the most frequent and the security-relevant API calls; network evidence by source; YARA matches; sandbox signatures; weak hints that were not reported |
| Prompt | The exact text sent to the model, its size in tokens, and what was trimmed to fit the budget |
| Evaluation | Time, tokens, cost, retries, unsupported statements, the repair round, the model's parsed answer and its raw reply |
| Flags & feedback | Runs with unsupported statements (mark them as reviewed here), ratings per threat type, comments, measurements per method |
| Settings | Every setting with its current value |

## Messages

| Message | Meaning and what to do |
|---|---|
| No CAPE report exists for this hash | The hash is not among the stored reports and no sandbox is configured. Upload the CAPE JSON |
| Invalid CAPE JSON | The file is JSON but not a CAPE report. It needs a `behavior` object |
| The file is too large | The upload is over the limit shown under the Analyze button |
| CAPE unavailable / CAPE analysis timed out | The sandbox did not answer or did not finish in time. Try again later |
| Database unavailable | The server cannot reach its database. Tell the administrator |
| LLM produced no valid output ... Rules used instead | The model did not return valid JSON in the allowed number of attempts. The report is the rule-based one and says so |
