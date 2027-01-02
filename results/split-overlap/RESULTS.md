# Old split overlap audit

**13 of 329 stored group keys cross splits.** All 13 are benign `opencode.exe` groups. The stored keys flag **37 of 275 benign Test 1 sessions**: 24 share a key with training, 13 with calibration and zero with both. Capture evidence adds **one more training overlap** across two stored keys, giving **38 exclusions** for the sensitivity check.

The original split has one row per session ID. It keys emulators and look-alikes by `emulator:<run_id>` and other agents by `<collection>:process:<executable>:<PID>`. Emulator splits follow run starts. Ordinary benign splits follow window starts. No emulator run ID crosses splits. All 60 look-alike rows are in the pool's test split: L1 has 13 rows across 3 runs, L2 has 17 across 2, and L3 has 30 across 5. Ordinary Test 1 excludes these rows. The demo model was fitted on all 60.

Windows can reuse PIDs. For each crossed key I checked the window span, gaps and socket observations inside the span. The log showed only OpenCode for those PIDs in those spans. Some gaps were hours long and several split sides had no fresh observations. The historical log records sockets, so it cannot establish process creation, exit or continuity across every gap. The 37 matches are therefore a conservative exclusion set based on stored keys. Each test row is removed once even if both fit splits flag it.

I also compared same-name/PID rows across collection keys. For PID 44028, the `extra` test window starts at 02:23 UTC on 8 Dec and the first training window starts at 02:24 UTC. Two TCP tuples tied to that PID in the process log have packets on both sides of the boundary. I removed the extra test row. PID 40372 also appears in a second collection, 12 hours 39 minutes after the start of its last window in the first collection, with different connections and no process lifetime evidence linking the two. I kept those four later test rows. The audit cannot establish an exhaustive count of Windows process instances.

## The 13 stored groups

All keys are `<collection>:process:opencode.exe:<PID>`. Times are UTC and give the start time of the first and last minute windows.

| Collection | PID | Train | Calibration | Test | First window | Last window |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| 20261206-172531 | 40372 | 0 | 1 | 4 | Dec 6 12:08 | Dec 6 12:12 |
| 20261206-172531 | 44600 | 4 | 2 | 0 | Dec 6 12:02 | Dec 6 12:07 |
| 20261206-215124 | 12084 | 3 | 0 | 5 | Dec 6 18:16 | Dec 7 00:39 |
| 20261206-215124 | 16232 | 4 | 0 | 6 | Dec 6 20:49 | Dec 7 01:27 |
| 20261206-215124 | 17308 | 0 | 2 | 1 | Dec 6 23:50 | Dec 6 23:52 |
| 20261206-215124 | 24052 | 4 | 0 | 3 | Dec 6 21:17 | Dec 7 01:57 |
| 20261206-215124 | 33868 | 0 | 5 | 3 | Dec 6 23:36 | Dec 7 00:09 |
| 20261206-215124 | 38704 | 3 | 1 | 0 | Dec 6 22:19 | Dec 6 22:22 |
| 20261206-215124 | 43572 | 3 | 0 | 6 | Dec 6 18:31 | Dec 7 01:27 |
| 20261208-075314 | 31684 | 6 | 0 | 1 | Dec 8 03:13 | Dec 8 08:24 |
| 20261208-075314 | 44340 | 4 | 0 | 3 | Dec 8 05:35 | Dec 8 09:41 |
| 20261208-075314 | 57784 | 81 | 15 | 0 | Dec 8 05:51 | Dec 8 07:26 |
| 20261208-075314 | 7872 | 0 | 4 | 5 | Dec 8 08:09 | Dec 8 09:24 |

## Hosted rows added by the demo model

`stage_i_hosted` reproduced the Stage I counts from the 10 Dec recording using the read-only database, the 31 original sanitized captures and the socket log. Two score-exact windows crossed the time cuts and were excluded. The 22:15 process inventory records creation times before the respective retained traffic, and the same four processes appear in training, calibration and the hosted holdout.

| Client | PID | Train | Calibration | Hosted holdout |
| --- | ---: | ---: | ---: | ---: |
| Claude Code | 9980 | 18 | 3 | 6 |
| Codex CLI | 55712 | 18 | 4 | 7 |
| Codex VS Code | 19264 | 4 | 1 | 1 |
| Codex app | 33584 | 4 | 1 | 1 |
| **Total** | | **44** | **9** | **15** |

The 53 fit rows share zero session IDs with the old pool. The only common numeric PID is 55712. In P4 it belongs to an earlier `python.exe` A run used for training. The inventory identifies the later `codex.exe` instance as created on 10 Dec at 19:09 IST. These hosted additions contribute no Test 1 removals.

## Frozen Test 1 scores

Both models score the same 450 ordinary sessions before filtering (275 benign, 175 attacks). The after columns remove the 38 flagged benign sessions (237 benign, 175 attacks remain). The evaluation bundle reproduces P4 and P6's published final macro-F1, false alarms and undecided rate and P6's top-label scores. The demo bundle reproduces the original Stage I candidate's Test 1 results.

| Metric | P4 standard before | P4 standard after | Stage I demo before | Stage I demo after |
| --- | ---: | ---: | ---: | ---: |
| Final macro-F1 | 0.88010 | 0.88047 | 0.86953 | 0.87138 |
| Top-label macro-F1 | 0.90431 | 0.90568 | 0.88742 | 0.88869 |
| Final false alarms | 1/275 (0.36%) | 1/237 (0.42%) | 2/275 (0.73%) | 1/237 (0.42%) |
| Top-label false alarms | 2/275 (0.73%) | 1/237 (0.42%) | 3/275 (1.09%) | 2/237 (0.84%) |
| Final undecided | 48/450 (10.67%) | 45/412 (10.92%) | 46/450 (10.22%) | 44/412 (10.68%) |
| Attacks called benign, final | 0/175 (0.00%) | 0/175 (0.00%) | 2/175 (1.14%) | 2/175 (1.14%) |
| Attacks called benign, top label | 5/175 (2.86%) | 5/175 (2.86%) | 5/175 (2.86%) | 5/175 (2.86%) |

Using only the 37 stored-key matches leaves 413 sessions (238 benign). Final/top macro-F1 are 0.88050/0.90570 for P4 and 0.87141/0.88870 for the demo. The rate numerators match the after table, with benign denominators of 238 and undecided denominators of 413.

`g_hosted_candidate.test1` scores final decisions as in P4, including the unknown override before the conformal verdict. `p6_stage_l.top_label_report` scores the most probable class before either filter. Macro-F1 averages four class scores, each `2TP/(2TP+FP+FN)` with zero for a zero denominator. The class count fractions below are in order benign/A/B/C.

| Model | Before | After |
| --- | --- | --- |
| P4 standard, final | 516/533, 140/161, 54/76, 70/72 | 446/460, 140/161, 54/76, 70/72 |
| P4 standard, top label | 546/553, 146/165, 84/107, 72/75 | 472/478, 146/164, 84/107, 72/75 |
| Stage I demo, final | 524/539, 142/164, 54/76, 66/71 | 454/466, 142/163, 54/76, 66/71 |
| Stage I demo, top label | 544/552, 144/166, 84/108, 68/74 | 470/477, 144/165, 84/108, 68/74 |

False alarms count true benign rows called A, B or C divided by all true benign rows. Undecided counts final `undecided` decisions divided by all sessions. Attacks called benign counts true A/B/C rows assigned benign divided by all true A/B/C rows. Removing benign rows can change false alarms, aggregate abstention and class F1, while every attack prediction, attack recall and attack-as-benign count stays fixed.

## Wording audit

| File and line | Exact wording | Assessment | Suggested wording |
| --- | --- | --- | --- |
| `docs/EVALUATION.md:8` | “**No leakage.** Splits are by time, and for generalisation by framework, provider or model. Never random.” | Valid as a goal. Time-based assignment alone fails to enforce process separation in P4 and Stage I hosted. | “Use chronological splits. Where evaluation requires independent processes or runs, check identity across the assigned splits. P4 and Stage I hosted have benign process overlap.” |
| `docs/ML_SPEC.md:72` | “Train, calibration and test sets are disjoint **by time** and, for generalisation protocols, by framework or provider.” | Too broad for P4. Cuts are per collection, runs follow their start, and look-alike test windows can precede training windows. | “P4 uses collection-specific time cuts and assigns each emulator run as a unit. Benign processes can cross splits. Framework/provider holdouts apply to their respective generalisation protocols.” |
| `docs/ARCHITECTURE.md:79` | “Splits: per class, chronological 60/20/20 into train / calibration / test (`chrono_split`). Leave-one-framework-out and other protocols are in EVALUATION.md.” | Generic pipeline description. P4 uses different cuts and run-start assignment. | “The generic pipeline uses `chrono_split`. P4 applies collection-local 60% and 75% elapsed-time cuts, with emulator run starts and window starts for other benign sessions.” |
| `README.md:11` | “The P4 later-time Test 1 reported **macro-F1 0.880** for the HistGradientBoosting evaluation model.” | Score verified. “Later-time” describes the design within collections, with the P4 exceptions above. | “P4 Test 1 reported **macro-F1 0.880** for the HistGradientBoosting evaluation model. The historical split includes benign OpenCode overlap.” |
| `results/p4/RESULTS.md:9` | “Emulator sessions are assigned together using their scheduler run start, even when a run crosses a split boundary. Other benign sessions use session-window start.” | True for the historical rule. A run may straddle a time cut while its rows receive one split. | Keep and add “Ordinary benign windows from one process can receive different splits.” |
| `results/p4/RESULTS.md:76` | “Emulator runs and benign process groups do not cross folds.” | True for the grouped single-feature cross-validation folds described there. | “The training-only cross-validation keeps each stored group key intact within a fold.” |
| `results/p4/RESULTS.md:109` | “Raw pcaps and labels remain under ignored `data/`; the run-grouped mapping is saved at `data/p4/split-assignments.csv` for later stages.” | “Run-grouped” is accurate for emulator run IDs. Ordinary benign rows are assigned per window. | “The mapping retains emulator run IDs and collection-local benign process keys. Emulator runs are assigned together.” |
| `results/p4/RESULTS.md:113,266,458,650` | “This intentionally allows look-alike test windows earlier in time than other training windows; their emulator runs remain disjoint.” | True for the P4 pool. The demo model later used all look-alike rows for training. | “All P4 look-alike run IDs are test-only. The demo bundle uses them in training.” |
| `results/p4/RESULTS.md:865` | “The L test runs are disjoint from L training runs.” | Applies to the separate run-based three-draw look-alike experiment. | “Within each look-alike experiment draw, the L run IDs are assigned to either L train or L test.” |
| `results/p6/RESULTS.md:134` | “Here the split is by time and neighbouring windows are correlated, so exchangeability is doubtful.” | True in intent. The correlation concern also includes ordinary benign process overlap. | “P4 assigns rows using collection-local time cuts. Some benign groups cross splits, and neighbouring windows are correlated, so exchangeability is doubtful.” |
| `results/docker-candidate/PLAN.md:38` | “Never used for training, calibration or choosing: Test 1, the Test 2 rehearsals, the feasibility recording of 1 January, the solo recording of 10 December, other hosted recordings.” | True of the Test 1 rows audited here. Excluding their IDs does not enforce process separation. The other cohorts are outside this audit. | “Exclude Test 1 session IDs from fitting, calibration and selection. Some historical fit rows share OpenCode group keys or connections with Test 1.” |
| `results/docker-candidate/PLAN.md:95` | “Old rows: the stored `group` value in `stage2-pool.csv` (the emulator run, or the agent process when there is no run id), taken separately for training and calibration because 13 of 329 groups appear in more than one split.” | The stored-key count is correct. An agent process can have two keys and Windows can reuse PIDs. | “Old rows use the stored emulator run ID or collection/executable/PID key. Thirteen keys cross splits, and one further overlap connects two keys.” |
| `results/stage-i/NOTES.md:7` | “All held-out counts are small and observations are time-adjacent; they do not establish general performance.” | True. Each of the four hosted holdout processes also contributes training and calibration windows. | “The 15 hosted holdout sessions are later windows from the same four processes represented in both fit splits.” |
| `results/m1/AI_FLOW_RULE.md:30` | “From the 10 December recording only the `test` split is held out.” | True by row. The Stage I hosted holdout shares process lifetimes with its fit rows. | “Only the later Stage I hosted test windows are held out by row. The same four processes occur in training and calibration.” |

The source search covered repository documentation, result Markdown, README, explainer and dashboard text. The explainer and dashboard make no process-disjoint split claims. The paper draft is absent from the checkout. P6 contains a numbers audit and a CSV of paper values.

## Reproduce

From the checkout root, with the project venv and this checkout's `src` on `PYTHONPATH`:

```powershell
python -m scripts.split_overlap --data-root 'C:\My_projects_1\AIML_Proj\data'
```

Add `--out <new-directory>` to write the two CSVs. They contain lab group keys, timing and counts, and session IDs made from executable, PID and window start. They contain no user identifiers, endpoints or captured content.

The focused test passed. The five full-suite shards passed 418 tests, and the isolated overnight test passed both PowerShell cases, for 420 total.
