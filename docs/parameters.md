# Why the parameters have their values

Every fixed number in MARS is a setting (`app/config.py`, listed in [configuration.md](configuration.md)) or an entry of a table (`agent_two/patterns.json`, `agent_five/threat_rules.json`). This page gives the reason for each value and what was measured when it was changed.

All measurements below are from one run: `results/sensitivity-dev-20261218-203551` (tool `tools/sensitivity.py`, the 51 original development reports, rules only, one parameter changed at a time). "Marks kept" comes from the same method as `tools/spot_check.py`: the share of signature marks of a report that are still in the summary, averaged over the reports. The development set was also used to choose the values, so these figures describe the set and are not a test on new data.

## Size of the summary

| Parameter | Default | Values tried | What changed | Reason for the default |
|---|---|---|---|---|
| `TOP_API_CALLS` | 30 | 10, 20, 30, 50, 100 | The top names cover 83.5%, 95.0%, 98.3%, 99.8% and 100% of all calls that are left after the noise filter. The summary grows from 13.7 to 14.5 kB. The threat type does not change (26 of 50 correct at every value). | The call counts are context for the reader and for the model; the rules do not use them. 30 names already cover 98.3% of the calls, and more names add almost nothing. |
| `MAX_LIST_ITEMS` | 30 | 10, 20, 30, 50, 100 | Marks kept: 84.8%, 86.5%, 88.0%, 88.7%, 91.1%. Summary size: 10.4, 12.6, 14.1, 16.4 and 21.8 kB. Reports whose evidence must be trimmed to fit the prompt: 7, 10, 17, 18, 24 of 51. | Longer lists keep a little more, but they are then cut again by the prompt budget in more reports. 30 is the point after which the gain is below one percentage point per 20 more items. |
| `PROMPT_TOKEN_BUDGET` | 3000 | 1000, 2000, 3000, 4000, 6000 | Reports that are trimmed: 38, 24, 17, 7, 0. At 1000 tokens the behaviour list itself is cut in 22 reports; from 2000 tokens on it is never cut. Mean evidence sent: 785, 1483, 1886, 2077, 2144 tokens. | The behaviour list is the part the answer depends on, so the budget must be at least 2000. 3000 leaves it whole in every report and keeps the whole prompt (instructions about 600 tokens, evidence up to 3000, reply up to 700) well inside the 8192-token context of the model. |

The first design cut the evidence at 12,000 characters. A character limit says nothing about how much of the context window is used, so the limit is now counted in tokens with the tokenizer of LiteLLM (or one token per four characters when the tokenizer of a model is not available; the method used is stored with every run).

## The model call

These values are set from the properties of the model. They were not varied; the runs of 20 December 2026 with qwen2.5:3b (three runs of the 51 original development reports, 153 analyses, 239 calls; see [evaluation.md](evaluation.md)) show whether each value was enough.

| Setting | Default | Reason |
|---|---|---|
| `LLM_NUM_CTX` | 8192 | Ollama starts a model with a much smaller context than the model supports. The largest prompt (about 600 + 3000 tokens) and the reply (700) need about 4300 tokens; 8192 is the next common size and leaves room for the repair round, which sends the first answer back. In the runs the largest prompt of a single call was 3,917 tokens as Ollama counts them, less than half of the context. |
| `LLM_MAX_TOKENS` | 700 | A complete answer in the six-field format has three sentences, at most five techniques, at most ten indicators and four actions: about 250 to 400 tokens. 700 allows that with a margin and stops a model that repeats itself. In the runs a reply that was accepted at the first call had 95 to 607 tokens (median 288). |
| `LLM_TEMPERATURE` | 0.2 | The task is to restate evidence, not to be inventive. A low value makes repeated runs more alike; it is not 0 because some small models then repeat phrases. Three runs at this value still differed: 17 to 26 first answers were flagged, and the model's own threat type was the same in all three runs for 36 of 50 reports. |
| `LLM_ATTEMPTS` | 3 | A failed reply is usually a format error that a second call fixes. Each attempt can take up to `LLM_TIMEOUT` seconds, so the number bounds the waiting time: three attempts and then the rules. In the runs 28 attempts failed and 3 of 153 analyses used all three. |
| `LLM_TIMEOUT` | 180 | Long enough for a 3-billion-parameter model on a processor without a graphics card; short enough that three failed attempts end within nine minutes. The longest single call of the runs took 16.3 s on the development machine, which has a graphics processor; the value was not reached. |
| `LLM_REPAIR` | on | One extra call in which the model sees its unsupported statements. The answer with fewer flags is kept, so the round cannot make a report worse. In the runs it lowered the flagged answers from 18, 26 and 17 to 8, 13 and 10; without it (one run) 18 stay 18. |

## Thresholds of the behaviour patterns (`agent_two/patterns.json`)

"Fires in" is the number of development reports in which the pattern is found.

| Threshold | Default | Values tried | Result | Reason |
|---|---|---|---|---|
| `mass_rename_files`: files renamed to one new extension | 20 | 5, 10, 20, 50 | Fires in 4, 2, 2, 2 reports. At 5 the threat type gets worse: 24 of 50 correct and 7 wrong specific types, against 26 and 5. | Installers rename a handful of files. From 10 upwards only the two ransomware traces remain; 20 keeps a margin. |
| `ransom_note_folders`: folders that receive the same new text file | 3 | 2, 3, 5 | Fires in 2 reports at every value. | The first design counted "four folders" without a reason. On this set any value from 2 to 5 gives the same result, so the lowest value that cannot be one accidental copy was kept. |
| `key_state_polls`: calls that ask for the state of a key | 30 | 10, 30, 100 | Fires in 1, 1, 0 reports. | A key logger asks many times per second; a program that checks a hot key asks a few times. |
| `process_listing_calls`: steps through the process list | 10 | 3, 10, 30 | Fires in 8, 8, 3 reports. | One pass over a normal process list takes more than 30 steps, so 10 means that a real listing was made. |
| `long_sleep_seconds`: one pause of at least this length | 120 | 30, 120, 600 | Fires in 17, 8, 3 reports. | The sandbox runs a sample for a few minutes. A pause of two minutes or more uses up most of that time, which is the point of the trick. At 30 seconds one report in three would be marked. |
| `many_destinations`: different addresses contacted | 20 | 5, 20, 50 | Fires in 0 reports at every value. | The development reports have no network capture, so this pattern could not be tuned on them. The value separates a scan from a program that contacts a few servers and must be checked on reports with network data. |
| `repeated_self_copies`: copies of the sample's own file | 3 | 2, 3, 5 | Fires in 3, 3, 2 reports; at 5 one worm is missed (25 of 50). | One copy is how most malware installs itself. Three or more copies is spreading behaviour. |

## The threat-type decision (`agent_five/threat_rules.json`)

| Rule | Value | Values tried | Result | Reason |
|---|---|---|---|---|
| Points a specific type needs | 4 | 3, 4, 5 | 26, 26 and 18 of 50 correct; wrong specific types 5, 5, 4. | With 5 points a third of the correct answers are lost for one error less. 3 gives the same result as 4 on this set; 4 was kept because one strong line of evidence is worth 3 points and should not decide alone. |
| Different evidence groups needed | 2 (RAT: 3) | - | Not varied. | A type must rest on two different kinds of evidence. RAT needs three because each of its signs (key logging, a connection, a startup entry) is also common in other malware. |
| Trojan | 3 points from 2 groups | - | Not varied. | "Trojan" is the general answer for a trace that is clearly malicious but fits no specific type. |

## Confidence

The confidence figure is computed from the evidence table, not taken from the model (`confidence()` in `agent_five/threat_rules.py`):

- 45 for a type that just meets its requirement;
- plus 10 for every evidence group beyond the first (at most three), and 5 for every point above the requirement (at most three);
- minus 15 when another specific type is within one point, because the evidence then fits both;
- never below 30 or above 90; "Unknown" is 25; a report that was replaced after an unsupported statement is capped at 50.

The numbers are a ranking of how much evidence there is. They are not a measured probability: whether a higher figure goes with a correct answer more often must be read from the calibration table of an evaluation run.

## Other fixed values

| Value | Where | Reason |
|---|---|---|
| Upload limit 100 MB | `MAX_UPLOAD_MB` | The development reports have a median size of 9.6 MB as JSON; 50 of the 51 are below 100 MB and the largest is 104 MB. The whole upload is held in memory and never written to disk, so the limit also bounds memory use. A larger report can be placed in `data/reports` and analysed by its hash, or the limit can be raised. |
| 2 analyses at a time | `WORKERS` | A local model answers one request at a time; more workers would only queue at the model. |
| Cache for 24 hours | `CACHE_TTL` | A second request for the same file, method and prompt version within a working day returns the stored result. |
| Poll CAPE every 10 s, give up after 600 s | `CAPE_POLL_SECONDS`, `CAPE_TIMEOUT` | A sandbox run takes a few minutes; ten minutes covers the run and the report processing. Not yet measured against a live server. |
| Login: 5 failures, then 1 minute locked | `app/auth.py` | Slows password guessing to five tries a minute without locking a user out for long. |
| Password hash: PBKDF2-SHA256, 200,000 rounds | `app/auth.py` | Uses only the Python standard library; the round count makes one guess cost about a tenth of a second. |
