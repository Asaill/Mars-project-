# The evidence check

A language model can state things that the sandbox never observed. Before an answer is shown, `agent_five/evidence_check.py` compares it with the evidence summary and returns one **flag** for every statement it cannot support.

## What is checked

| # | Kind of statement | Supported when |
|---|---|---|
| 1 | An indicator in the text or in the `iocs` list: URL, IP address (with or without port), domain, file path, file name, registry key, hash, e-mail address, CVE number | the same value occurs in the summary as a whole item. Indicators written in a "defanged" form (`hxxp://`, `example[.]com`) are read as the real ones |
| 2 | A mutex name (a name that follows the word "mutex") | the summary lists that mutex |
| 3 | An ATT&CK technique id, in the list or in the text | the technique passes the evidence rule of `techniques.json` |
| 4 | A behaviour named in the explanation | the table `claims.json` lists 37 claim rules: the behaviour, the words that name it and its evidence (a supported technique, a behaviour pattern, a sandbox signature, a threat type that is met, or a filled part of the summary). The table is printed in [claim_rules.md](claim_rules.md) |
| 5 | A Windows program said to have been run (`netsh`, `vssadmin`, `schtasks` and 28 others) | the name occurs in the summary |
| 6 | A malware family name: a name of the family dictionary or of the report, or any name used the way a family name is used ("the X worm", "a variant of X") | the model was shown family names (`HIDE_FAMILY_NAMES=false`) and the report contains this one |
| 7 | The threat type | the scored evidence table gives that type at least two points; "Benign" needs a trace with nothing suspicious; "Unknown" always passes |

Details:

- Known paths, keys, URLs and command lines are taken out of the text first, so that a path with spaces (`C:\Program Files\...`) is matched whole. Only a whole item is taken out: a known folder or key that is followed by a further part is checked together with that part.
- Behaviours are looked for after the indicators are blanked out, so that a file called `keylogger.exe` is checked as a file name and not read as a claim of key logging.
- A behaviour word inside a denial ("no evidence of persistence") is not a claim. The denial is looked for in the same sentence, before the word.
- File names and program names count as indicators. A model that writes "it uses kernel32.dll" about a report that does not contain that name is flagged. The check is strict on purpose: a false alarm costs a review, a missed invention can mislead an analyst.
- Some behaviours have no evidence rule at all in MARS (for example recording from the microphone). A claim rule without evidence can never be supported, so such a statement is always flagged.

## What happens with flags

1. With `LLM_REPAIR` on, the model is shown its unsupported statements once and asked to answer again. The answer with fewer flags is kept; both are recorded.
2. If flags remain, the report shows the rule-based summary instead of the model's text, the rule-based threat type if the model's type was not supported, only the supported techniques, and a "Review needed" note. Confidence is capped at 50.
3. Every flag is stored in the `flags` table. The team sees the flagged runs with the original answer and marks them as reviewed.

## How well it works: measured

Tool: `tools/evidence_check_test.py`. A statement is given to the check as the explanation of an answer; it counts as flagged when the check returns at least one flag. "Detection rate" is the share of unsupported statements that are flagged; "false-alarm rate" is the share of supported statements that are flagged. Intervals are 95% Wilson intervals.

Three sets of statements are used:

- **A, generated.** Indicators taken from the 51 original development reports: files, registry keys, mutexes, commands and addresses. "Shown to the model" indicators are in the summary; "changed" ones have one part altered; "from another report" ones are real indicators of a different report. An indicator that is in the full report but not in the summary is counted apart: the model never saw it, so the check flags it by design.
- **B, development.** 85 hand-written statements about the five synthetic examples (`data/evidence_statements.json`). The check was measured on them once before it was changed; the statements it missed were then used to improve it.
- **C, held-out.** 100 statements about the same five examples (`data/evidence_statements_heldout.json`), written without access to the code of the check and labelled twice independently (the two labellings agreed on all 100 statements). The check was run on this set once, after its code was final, and was not changed afterwards.

| Set | Run | Detection rate | False-alarm rate |
|---|---|---|---|
| A generated (seed 2026) | first version, `results/evidence-check-20261218-201034-first` | 434/721 = 60.2% (56.6-63.7%) | 9/291 = 3.1% (1.6-5.8%) |
| A generated (seed 2026) | final version, `results/evidence-check-20261218-202956-final` | 629/721 = 87.2% (84.6-89.5%) | 0/289 = 0.0% (0.0-1.3%) |
| A generated, new sample (seed 2027) | final version, `results/evidence-check-20261218-203016-fresh-sample` | 631/721 = 87.5% (84.9-89.7%) | 0/289 = 0.0% (0.0-1.3%) |
| B development | first version | 35/54 = 64.8% (51.5-76.2%) | 0/31 = 0.0% (0.0-11.0%) |
| B development | final version | 54/54 = 100.0% (93.4-100.0%) | 0/31 = 0.0% (0.0-11.0%) |
| **C held-out** | **final version** | **52/56 = 92.9% (83.0-97.2%)** | **0/44 = 0.0% (0.0-8.0%)** |

The figure to quote for new text is the held-out one. The figures of set B after the change show only that the changes did what they were meant to do. The "shown to the model" group of set A was defined more strictly after the first run (an indicator must be a whole item of the summary, not a part of a longer one), which is why its size changed from 291 to 289.

What changed between the first and the final version: defanged indicators are read; mutex names and named programs are checked; an invented part after a known path or key is flagged; behaviours are looked for after indicators are blanked out; the list of behaviours grew from 13 fixed entries to the 37 claim rules of `claims.json`; names used as family names are flagged.

By kind of statement, held-out set: invented indicators 15 of 15, defanged invented indicators 6 of 6, family names 5 of 5, unsupported technique ids 5 of 5, unsupported threat types 3 of 3, unsupported behaviours described in words 18 of 22. No supported statement of any kind was flagged (0 of 44).

## What the check cannot do

The four held-out statements that were missed show the limits:

- "searched the local network for shared folders and encrypted the files it found on other machines" (ransomware example): encryption is supported, and the words for spreading in the table do not cover "shared folders ... on other machines".
- "The stealer also grabbed session tokens from the Discord and Telegram desktop applications" (stealer example): the only rule that matched is credential theft in general, which this report supports; the table has no rule for these two programs.
- "collected the host name, the operating system version and the installed antivirus product and reported them to its server" (loader example): no rule matched. The words for discovery expect the collected thing within four words of the verb, and "reported them to its server" is not among the words for network communication.
- "collected e-mail addresses from the address book and mailed copies of itself to them" (worm example): no rule matched. "Mailed copies of itself" is in neither the words for sending mail nor those for spreading.

In general:

- A behaviour described with words that the table does not list passes. On the held-out set this happened in 4 of 22 such statements.
- A claim is checked against a group of evidence, not against its details. When a report supports credential theft, a statement about a specific program that was not touched can pass.
- An invented argument added to a real command line is not seen (set A: 1 of 65 flagged), and an invented name that follows a space inside an otherwise real path or key is checked only up to that space.
- A family name outside the dictionary is found only when it is used the way a family name is used.
- A denial that is wrong ("it makes no network connection" about a sample that does) is not flagged.
- A sentence that is wrong without naming anything checkable, for example about the attacker's intent, passes. The check also cannot tell whether a supported statement is the important one.
- All statements of sets B and C are about synthetic reports and were not written by the model under test. The rates with a real model are measured in the model runs.
