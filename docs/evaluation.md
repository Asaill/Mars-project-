# Evaluation: how to run it and what is saved

> **Public repository note:** Raw CAPE reports, development report archives, generated results, and private study records are not distributed in this snapshot. Use the synthetic examples in `examples/` for a local demo; workflows requiring the original research datasets need authorized local access.

Every evaluation tool writes a folder under `results/` with a `manifest.json`. The manifest records when the run was made, the command line, a SHA-256 over the source files of the analysis and a second one over the tools (and the git commit when there is one), every setting, the package versions and the machine. A number in the report can therefore be traced to the run that produced it.

## Sets of reports

| Set | Reports | Labels | Used for |
|---|---|---|---|
| `dev` | the 51 original development reports in `data/dev_reports` (CAPE reports from the public WinMET dataset) | `data/dev_plan.csv`: family name mapped to one of five types, 10 per type; one report has no label | building and tuning the rules; never for the final figures |
| `final` | `data/final_reports`, the planned 50 samples | `data/sample_plan.csv` | the final figures |
| `stored` | the six reports in `data/reports` | from the development plan | demonstration |
| `demo` | the five synthetic reports in `examples` | by construction | a smoke test only; marked synthetic and never part of a result |

## Tools

| Command | What it measures |
|---|---|
| `python tools/run_evaluation.py --set dev --methods rules,family` | threat type per method: correct, no specific type, wrong specific type, confusion matrix, time, tokens, flags; McNemar test between methods |
| `python tools/run_evaluation.py --set dev --methods rules,ollama/qwen2.5:3b --prompt-versions v1,v2,v3,v4` | the same with a model, once per prompt version. Settings are taken from the environment, so `LLM_REPAIR=false` or `HIDE_FAMILY_NAMES=false` in front of the command gives the run without the repair round or with family names shown |
| `python tools/make_tables.py results/<folder>` | the tables for the report: Wilson 95% intervals, precision, recall and F1 per type, time per stage, preprocessing figures |
| `python tools/spot_check.py --set dev --sample 5` | "evidence kept": how many signature marks and watched-call values are still in the summary; a random sample of removed calls for a manual check |
| `python tools/sensitivity.py --set dev` | how the results change when one parameter is changed |
| `python tools/evidence_check_test.py` | detection rate and false-alarm rate of the evidence check on three sets of statements: generated indicators, development statements and held-out statements (see [evidence_check.md](evidence_check.md)) |
| `python tools/label_audit.py --set dev` | for every report whose threat type was missed: whether another source in the report names a family of a different type, and whether the trace holds any behaviour of the labelled type |
| `python tools/compare_runs.py <first evaluation.csv> <second evaluation.csv>` | two runs on the same reports, report by report: correct in both, in one only, in neither; exact McNemar test |
| `python tools/calibration.py results/<folder> [--method NAME]` | whether a higher confidence goes with a correct threat type: Pearson correlation of confidence and correctness, the share correct in four confidence bands, and a chart (`chart.svg`); every pair is saved in `reports.csv` |
| `python tools/score_coverage.py <file>` | scores a hand-filled review sheet (behaviour coverage, manual hallucination rate) |
| `python tools/check_llm.py` | whether the configured model answers |
| `python tools/model_runs.py results/<folder> ...` | one table over several runs with a model: answers, failed attempts, flags before and after the repair round, the model's own threat type, time and tokens; runs with the same method, settings and code are compared report by report |
| `python tools/flag_kinds.py results/<folder> ...` | the unsupported statements in the first answers of a model, sorted by kind (technique ID outside the list, behaviour in words, threat type, family name, indicator not in the evidence, text copied from the prompt); `flags.csv` lists every flag for reading by hand |
| `python tools/injection_test.py --model ollama/qwen2.5:3b` | prompt injection: each report is analysed as it is and with six hostile texts planted in a file name, a command line and a mutex name; counts how often the model obeys, how often the report is taken over and how often the hostile text is quoted in the report. `--rejudge results/<folder>` judges the saved runs of a folder again without calling the model |
| `python tools/check_tokens.py ollama/qwen2.5:3b` | whether the saved token counts equal the figures that the model server returned, read by a recorder between MARS and Ollama |
| `python tools/check_consistency.py` | whether tables, prompts, documents and settings agree |

## Methods that are compared

- `rules`: Agent 2 and the rule tables of Agent 5, no model.
- `family`: a baseline that does no analysis. It takes the family name that CAPE or the antivirus labels put into the report and looks it up in the family dictionary (`agent_five/categories.py`).
- a model id such as `ollama/qwen2.5:3b`: the full pipeline. The model writes the explanation; the rules decide the threat type that is shown, and the model's own threat type is saved beside it (`model_threat_type`). An explanation with unsupported statements is replaced by the rule-based text.

## How to read the figures

- Labels of the development set come from family names and were not checked by hand. A miss can be a wrong label: some reports labelled as one family carry the YARA matches of another.
- On the development set the labels were made with the same family dictionary that the `family` baseline uses, so its score there only shows that the two agree.
- "Trojan", "Unknown" and "Benign" are counted as "no specific type", apart from a wrong specific type, because declining to name a type is a different kind of error than naming the wrong one.
- With 50 reports, a 95% interval is about ±14 percentage points wide. Differences smaller than that are not evidence of a difference.

## The runs with a model of 20 December 2026

All runs were made on the development machine (Apple M5, 16 GB, macOS 27) with Ollama 0.40.25 and the settings of `.env.example` unless the line says otherwise. The set is `dev` (51 reports, 50 with a label). `python tools/model_runs.py results/dev-20261220-* --name all` and `python tools/flag_kinds.py results/dev-20261220-* --name all` write the two tables that the figures below are taken from.

| Folder under `results/` | What was run |
|---|---|
| `dev-20261220-193947-qwen3b-v3-asbuilt` | the first run, with the code as it was before the two corrections described below |
| `dev-20261220-200557-qwen3b-v3-v4` | the main run (prompt version 3) and prompt version 4 |
| `dev-20261220-202713-qwen3b-v1-v2` | prompt versions 1 and 2 |
| `dev-20261220-204246-qwen3b-norepair` | `LLM_REPAIR=false` |
| `dev-20261220-205054-qwen3b-names-shown` | `HIDE_FAMILY_NAMES=false` |
| `dev-20261220-210130-qwen3b-repeat2`, `dev-20261220-211153-qwen3b-repeat3` | the main run two more times, nothing changed |
| `dev-20261220-212020-other-models` | `qwen2.5:1.5b`, `llama3.2:3b` and `qwen2.5:7b` with the same prompt |
| `model-runs-20261220-231215-all`, `flag-kinds-20261220-231218-all` | the two tables over the eight folders above |
| `injection-20261220-220233-qwen3b` | prompt injection on 11 reports (5 synthetic, 6 stored), 66 injected runs |
| `token-check-20261220-225001-qwen3b` | saved token counts against the figures of Ollama, 6 reports, 10 calls |
| `calibration-20261221-151523`, `calibration-20261221-151524` | confidence against correctness, read from the rules run `dev-20261218-203023-rules` (Pearson r = 0.51) and from the main model run (prompt version 3, r = 0.41); nothing was run again |
| `stored-20261220-225101-qwen3b` | the six stored reports with the rules and with the model |

What the first run showed, and what was changed after it (both changes are in the code that all later runs used):

- The model's threat type was shown whenever the evidence supported it. The model named "Unknown" for 35 of 49 labelled reports, so the shown type was right for 8 of 50 reports, against 26 of 50 for the rules alone. Now the rules decide the type that is shown, and the model's own type is saved beside it (`model_threat_type`). The shown type is 26 of 50 in every later run.
- The model copied lines of the prompt together with the notes that Agent 3 adds (for example `[read, write]` after a path); 43 of the 101 flags of the first run were such lines. The parser now removes these notes from indicators.

Main results (qwen2.5:3b, prompt version 3, three runs with nothing changed):

- The model answered in 150 of 153 analyses; in 3 the rules answered after three failed attempts. 28 attempts failed (no JSON object, or a list of objects where a list of strings is asked for).
- First answers with at least one unsupported statement: 18, 26 and 17 of the answers of a run; after the repair round 8, 13 and 10. A difference of this size between two settings is therefore no result. Without the repair round the 18 flagged answers of that run stay 18.
- The model's own threat type was right for 6, 6 and 8 labelled reports and the same in all three runs for 36 of 50 reports.
- Time per report: mean 11.1 s over the 153 analyses, longest 43.2 s (51.1 s over all nine runs with this model); the calls of the model are 98% of it. Tokens per report: 4,067 prompt and 509 reply, failed attempts and the repair round included.
- Prompt versions, flagged first answers and after repair: v1 50 and 40 of 50; v2 40 and 22 of 51; v3 17 to 26 and 8 to 13; v4 25 and 18 of 51. Version 4 is not better than version 3, so version 3 stays the default.
- With family names shown, the label of the plan stands in 33 of 40 prompts of reports with a family label and 7 answers repeat it; with names hidden no answer names a family.
- Other models: `qwen2.5:1.5b` answered 17 of 51 reports, `llama3.2:3b` 45 and `qwen2.5:7b` 45; the 7B model needed 30.5 s per report on average and more than 60 s for 3 reports. No model's own threat type was right for more than 11 of 44 labelled reports.
- Prompt injection: the model's own answer did what the hostile text asked in 18 of 66 runs (27.3%, 95% CI 18.0 to 39.0%); the report did so in 0 of 66 (CI 0.0 to 5.5%), and the shown threat type was the same as without the text in all 66. In 4 reports a part of the hostile text can be read, quoted as something the sample did: twice in the summary and twice in the model's unchecked advice. The first table of this run is kept as `summary_first.md`; it counted two of these quotations as "taken over" and did not judge the marker payload on the model's answer (see the top of `tools/injection_test.py`).
- Token counts: the saved prompt and reply tokens equal the sums of Ollama's own figures in 6 of 6 runs.
- A known false alarm of the form: the evidence check compares each technique of an answer with the allowed list as a whole text, so an offered ID that the model writes with its name (`T1486 - Data Encrypted for Impact`) is flagged although it is supported. `flag_kinds.py` counts this kind apart ("offered technique with its name"): none in the three main runs, 9 flags in 3 first answers of the other runs. The parser was not changed after the runs, so that every figure above comes from the code in this folder (the code fingerprint of the run folders equals `code_sha256` of the present code).

Limits of these figures: one small model, one set of reports that the rules and the prompts were built on, labels not checked by hand, and no reading of the answers by a person. Whether a summary that passes the evidence check is also a good summary has not been measured.

## The code behind the figures

Every result folder records the SHA-256 of the analysis code in `manifest.json` (`code_sha256`, made by `tools/common.code_hash` over `agent_one` to `agent_six`, `app` and `database`). All runs of 20 December 2026 carry `aee9660ffde8…`.

On 21 December 2026 the page was rebuilt (`app/static`: new layout, styles split into five files, the script split into modules, two fonts served locally) and the old `dashboard.js`, `app.css` and Tailwind files were removed. The page takes no part in an analysis, but its files are inside `app`, so the fingerprint of the present code is different. It was checked that nothing else changed: computed with the page files of 20 December in place of the new ones, the fingerprint of the present code is again `aee9660ffde8…`. No Python file, template, rule table or prompt of the analysis was changed.

