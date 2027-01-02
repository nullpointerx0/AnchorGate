# P4 Stage 1: splits and shortcut audit

Stage 1 is retained below as a historical audit. Stage 2/3 results and amended splits follow it; use the later tables for evaluation.

## Scope and split method

Each of the three completed collection periods was extracted independently. The short 20261206-172147 attempt failed before capture and has no usable collection window. Only labeled local sessions whose window starts inside a completed collection summary are included. Session construction, features and labels were not changed. Each collection was labeled separately as well.

Each collection is divided at 60% and 75% of its elapsed time. Emulator sessions are assigned together using their scheduler run start, even when a run crosses a split boundary. Other benign sessions use session-window start. Ordinary benign windows from one process can receive different splits. All L1Ã¢â‚¬â€œL3 sessions in the train and calibration time blocks are excluded, not moved into test; this preserves chronology. No look-alikes enter fitting or calibration. Run-to-session matching requires one reconciled scheduler run matching PID, role and overlapping time. Five-fold validation groups all emulator sessions by run and benign sessions by process PID within a collection.

The saved full pool contains 97 labeled local sessions outside these collection-summary windows; they are excluded because collection boundaries cannot be established from these summaries. This includes any session whose window starts before a collection starts. Their labels are:

| label | sessions |
| --- | --- |
| A | 23 |
| B | 17 |
| C | 23 |
| benign | 34 |

The per-input outside-window counts in the JSON are filtering diagnostics, not unique excluded-pool totals.

## Stage 1 split counts (superseded)

Benign excludes look-alikes; L1Ã¢â‚¬â€œL3 are shown separately. All test cells below 30 are flagged with an asterisk, including zero.

| collection | split | benign | A | B | C | L1 | L2 | L3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | calibration | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | test | 4* | 0* | 0* | 0* | 0* | 0* | 0* |
| 20261206-172531 | train | 9 | 4 | 6 | 8 | 0 | 0 | 0 |
| 20261206-215124 | calibration | 90 | 11 | 19 | 39 | 0 | 0 | 0 |
| 20261206-215124 | test | 149 | 29* | 33 | 31 | 0* | 0* | 0* |
| 20261206-215124 | train | 351 | 52 | 152 | 82 | 0 | 0 | 0 |
| 20261208-075314 | calibration | 67 | 50 | 0 | 0 | 0 | 0 | 0 |
| 20261208-075314 | test | 121 | 62 | 14* | 6* | 8* | 0* | 9* |
| 20261208-075314 | train | 274 | 164 | 38 | 10 | 0 | 0 | 0 |

Pooled test: benign 274, A 91, B 47, C 37, L1 8, L2 0, L3 9. There are no L2 test examples; per-subtype conclusions will be limited. Forty-three look-alike sessions (36 train-block, 7 calibration-block) were excluded. See [split-counts.csv](split-counts.csv) and [excluded-lookalikes.csv](excluded-lookalikes.csv).

## Code-level shortcut audit

**The requested independence checks do not pass.** `ai_bytes_frac` explicitly checks the server IP and port against configured AI endpoints, as well as SNI domains. `n_flows` counts flow keys containing client/server IPs and ports. Packet inclusion and direction also use configured service ports. The process name and PID are not direct feature columns, but determine process-grouped sessions and therefore which packets contribute to their features. Absolute time of day is not a feature column; timestamps determine windows and relative timing features. Endpoint kind is not directly fed as a feature, but local-only filtering selects on it.

Models are not randomized identically across all roles. A/B/C choose qwen2.5:3b or qwen3:4b; look-alike L chooses qwen3:4b or qwen3:8b, as does the agent runner. This model-pool difference is a possible confound. Actual completed run/task model counts are in [model-choices.csv](model-choices.csv).

Bursts are consecutive same-direction packets separated by less than the configured burst gap (default 0.25 seconds). Up is client-to-server. Standard deviations are population standard deviations.

| Feature | Computation |
| --- | --- |
| `n_packets` | Number of payload-bearing packets. |
| `n_flows` | Number of unique flow keys (four-tuples). |
| `n_sni` | Number of distinct nonempty server names. |
| `ai_bytes_frac` | Bytes to configured AI domains or IP:port endpoints divided by total bytes. |
| `bytes_up` | Sum of client-to-server packet payload sizes. |
| `bytes_down` | Sum of server-to-client packet payload sizes. |
| `down_up_ratio` | Downstream bytes divided by max(1, upstream bytes). |
| `n_bursts_up` | Number of upstream bursts. |
| `n_bursts_down` | Number of downstream bursts. |
| `burst_up_mean` | Mean upstream burst size; zero if none. |
| `burst_up_std` | Population standard deviation of upstream burst sizes; zero if none. |
| `burst_up_max` | Maximum upstream burst size; zero if none. |
| `burst_down_mean` | Mean downstream burst size; zero if none. |
| `burst_down_std` | Population standard deviation of downstream burst sizes; zero if none. |
| `burst_down_max` | Maximum downstream burst size; zero if none. |
| `burst_down_dur_mean` | Mean downstream burst duration; zero if none. |
| `req_gap_mean` | Mean gap between upstream burst start times; zero if unavailable. |
| `req_gap_std` | Population standard deviation of upstream burst-start gaps; zero if unavailable. |
| `req_gap_cv` | Gap standard deviation divided by mean when mean is positive, else zero. |
| `req_gap_min` | Minimum upstream burst-start gap; zero if unavailable. |
| `req_gap_max` | Maximum upstream burst-start gap; zero if unavailable. |
| `req_size_slope` | Least-squares slope of upstream burst size versus burst index when at least three exist; else zero. |
| `active_frac` | Sum of burst durations divided by window length, capped at one. |

## Single-feature checks

Depth-2 decision tree, five stratified group folds on train, seed 42; macro-F1 averages all four classes in each fold. The training-only cross-validation keeps each stored group key intact within a fold. No feature exceeds 0.95.

| feature | macro_f1_mean | macro_f1_std |
| --- | --- | --- |
| burst_down_max | 0.5579 | 0.0108 |
| burst_down_mean | 0.5509 | 0.017 |
| active_frac | 0.538 | 0.0137 |
| burst_down_dur_mean | 0.5225 | 0.0209 |
| bytes_down | 0.4942 | 0.0487 |

![Top five single-feature macro-F1 values](single-feature-top5.png)

Bars correspond top-to-bottom to the table; horizontal scale is 0 to 1. All 23 scores and fold values are in [single-feature-cv.csv](single-feature-cv.csv).

## Shuffled-label control

HistGradientBoosting with default settings, seed 42: 1150 shuffled-label training sessions and 449 held-out non-look-alike test sessions; macro-F1 **0.2193**. A nominal four-class reference is 0.25, but class imbalance and macro-F1 mean this is not a calibrated significance test. Predictions: {'benign': 352, 'A': 49, 'B': 32, 'C': 16}. Details and fold class counts: [shuffled-control.json](shuffled-control.json).

## Data quality

Counts include all labeled local sessions inside the collection windows, including look-alikes excluded from fitting. The first proxy is upstream bursts > 0 and downstream bursts = 0; it does not prove a timeout. Benign is split into ordinary benign and L1Ã¢â‚¬â€œL3; benign_total combines them.

| label | sessions | request_bursts_no_response | packets_le_3 |
| --- | --- | --- | --- |
| benign | 1068 | 16 | 11 |
| A | 372 | 8 | 29 |
| B | 262 | 3 | 10 |
| C | 176 | 2 | 7 |
| L1 | 13 | 0 | 0 |
| L2 | 17 | 0 | 0 |
| L3 | 30 | 2 | 2 |
| benign_total | 1128 | 18 | 13 |

Rebuild inputs with `.venv\Scripts\python.exe scripts/p4_extract.py`, then reproduce the aggregate audit with `.venv\Scripts\python.exe scripts/p4_stage1.py`. Raw pcaps and labels remain under ignored `data/`; the mapping in `data/p4/split-assignments.csv` retains emulator run IDs and collection-local benign process keys. Emulator runs are assigned together.

## Stage 2: amended splits and model evidence

All L sessions are test-only, regardless of time: L1 13, L2 17, L3 30. All P4 look-alike run IDs are test-only, so look-alike test windows can precede other training windows. The demo bundle uses all of those runs in training. The 97 formerly excluded sessions use one extra collection bounded by their earliest and latest session windows. Manual run starts use earliest anchor as proxy; five shared-run sessions keep their original run split. The extra collection contributes 96 train and one test session.

| collection | split | benign | A | B | C | L1 | L2 | L3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | calibration | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | test | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | train | 9 | 4 | 6 | 8 | 0 | 0 | 0 |
| 20261206-215124 | calibration | 90 | 11 | 19 | 39 | 0 | 0 | 0 |
| 20261206-215124 | test | 149 | 29 | 33 | 31 | 0 | 0 | 0 |
| 20261206-215124 | train | 351 | 52 | 152 | 82 | 0 | 0 | 0 |
| 20261208-075314 | calibration | 67 | 50 | 0 | 0 | 0 | 0 | 0 |
| 20261208-075314 | test | 121 | 62 | 14 | 6 | 13 | 17 | 30 |
| 20261208-075314 | train | 274 | 164 | 38 | 10 | 0 | 0 | 0 |
| extra | test | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| extra | train | 33 | 23 | 17 | 23 | 0 | 0 | 0 |

Model evidence by class. Confirmed means a matching scheduler/anchor model or PID-matched task; inferred means exactly one tool/time-overlapping agent task, without PID proof; unknown means missing or ambiguous.

| label | confirmed | inferred | unknown |
| --- | --- | --- | --- |
| A | 373 | 0 | 22 |
| B | 264 | 0 | 15 |
| C | 178 | 0 | 21 |
| L1 | 13 | 0 | 0 |
| L2 | 17 | 0 | 0 |
| L3 | 30 | 0 | 0 |
| benign | 0 | 1011 | 91 |

Full model mix by class and split: [model-mix.csv](model-mix.csv). The qwen3:4b-only test uses confirmed and inferred rows. Historical A/B/C used qwen2.5:3b or qwen3:4b, whereas the agent and L used qwen3:4b or qwen3:8b. Future A/B/C now use the same 4b/8b pool; no collection was started.

`ai_bytes_frac` marks packets as AI when SNI matches the configured hosted AI-domain list or server IP and port match a configured AI endpoint. Defaults include local Ollama 127.0.0.1:11434 and ::1:11434. The sink at 127.0.0.1:18080 is not an AI endpoint; L3 is the test-only sink-port control.

## Main model and conformal results

Train 1246, calibration 279, Test 1 450 local ordinary sessions. HistGradientBoosting and isolation forest were fitted on train only. Isolation thresholds are calibration percentiles; selection maximizes attack-unknown subject to calibration benign-unknown at most 1%, with the lowest percentile as fallback when none qualifies. No threshold met that constraint; the fallback is the 0.5th percentile, calibration benign unknown 1.2%, attack unknown 0.0%.

| percentile | threshold | benign_unknown | attack_unknown |
| --- | --- | --- | --- |
| 0.5 | -0.5917 | 0.0125 | 0.0 |
| 1.0 | -0.5848 | 0.0188 | 0.0 |
| 2.0 | -0.5668 | 0.0312 | 0.0084 |
| 5.0 | -0.5387 | 0.0562 | 0.042 |
| 10.0 | -0.5145 | 0.1188 | 0.0756 |

Serve computes tree probabilities eagerly, but its decision precedence is the same: isolation unknown overrides conformal singleton; all other sets are undecided. No serve code was changed. LightGBM was unavailable during the original Stage 2 run; the later installed-version comparison is reported in the follow-up below.

### Standard conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.938 | 0.968 |
| A | 91 | 1.0 | 0.769 | 0.87 |
| B | 47 | 0.931 | 0.574 | 0.711 |
| C | 37 | 1.0 | 0.946 | 0.972 |

Macro-F1 0.880; benign false alarm 0.4%; unknown 2.2%; undecided 10.7%; prediction-set coverage 88.9%. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

### Mondrian conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.72 | 0.837 |
| A | 91 | 1.0 | 0.78 | 0.877 |
| B | 47 | 0.673 | 0.702 | 0.688 |
| C | 37 | 1.0 | 0.892 | 0.943 |

Macro-F1 0.836; benign false alarm 4.7%; unknown 2.2%; undecided 19.8%; prediction-set coverage 83.3%.

Standard 95% cluster-bootstrap intervals (1,000 resamples; whole attack runs and benign 10-minute blocks): macro-F1 [0.828, 0.924], false-alarm rate [0.0%, 1.2%], coverage [84.6%, 92.7%]. Per-class precision, recall, F1 and coverage intervals are in [stage2-metrics.json](stage2-metrics.json).

### Same-model control

Main model on qwen3:4b-only test: n=252, macro-F1 0.839, false alarm 0.0%, coverage 83.7%.
Train and test qwen3:4b only: n=252, macro-F1 0.871, false alarm 6.2%, coverage 88.5%. Calibration class counts: {'benign': 60, 'A': 20, 'B': 16}; there are no C calibration examples, so a class-conditional C calibration cannot be estimated.
Confirmed-only 4b test contains {'A': 58, 'B': 37, 'C': 13}; no benign examples are confirmed. Attack-only macro-F1: main 0.803, 4b-trained 0.883. Four-class metrics and a benign false-alarm rate cannot be estimated in that subset.

### Coverage and undecided versus alpha

![Coverage and undecided versus alpha](alpha-coverage.png)

Left: coverage; right: undecided rate. Horizontal axis alpha 0.05 to 0.30; vertical axis 0 to 1. Lines: blue benign, red A, green B, purple C. Unknown is reported separately in [alpha-coverage.csv](alpha-coverage.csv), which includes standard and Mondrian results.

Standard undecided sets: {'attack_only': 0, 'benign_plus_attack': 0, 'other': 48}. ‘Other’ includes empty sets; unknown decisions are not included.

### Hosted real use

| tool | n | benign | unknown | undecided | false_alarm |
| --- | --- | --- | --- | --- | --- |
| codex | 2389 | 6.2% | 1.7% | 91.7% | 0.4% |
| claude | 616 | 31.0% | 28.7% | 39.4% | 0.8% |

Hosted sessions were never used for training or calibration; only process-name-labeled Codex and Claude sessions are included. Per-decision rates and 1,000 block-bootstrap intervals are in the JSON.

### Look-alike decisions

| subtype | n | benign | A | B | C | unknown | undecided |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | 13 | 7.7% | 0.0% | 7.7% | 0.0% | 0.0% | 84.6% |
| L2 | 17 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| L3 | 30 | 0.0% | 30.0% | 0.0% | 33.3% | 0.0% | 36.7% |

Percentages can differ from 100% by rounding. Run-bootstrap intervals are in the JSON.

### Baselines

Beacon heuristic (at least 3 request bursts and gap CV < 0.25), binary attack detection: precision 0.200, recall 0.006, F1 0.011. Simple flow-statistics tree top-label macro-F1 0.888; full-feature top-label macro-F1 0.904. These top-label scores do not include unknown/undecided decisions.

## Stage 3 ablations

- Remove run-window labels: macro-F1 0.880 with versus 0.849 without. The test populations differ.
- Remove ai_bytes_frac: macro-F1 0.880 with versus 0.880 without.
- Remove timeout-proxy sessions: macro-F1 0.880 with versus 0.885 without. The test populations differ.

Learning curve, with three run-level draws at each fraction:

| fraction | min | mean | max |
| --- | --- | --- | --- |
| 0.1 | 0.737 | 0.782 | 0.823 |
| 0.25 | 0.826 | 0.854 | 0.87 |
| 0.5 | 0.859 | 0.863 | 0.866 |
| 1.0 | 0.877 | 0.879 | 0.881 |

Permutation importance uses the decrease in top-label macro-F1 after five test-set permutations. It is global rather than class-specific:

All-test top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| bytes_up | 0.0804 | 0.0214 | 450 |
| burst_up_mean | 0.0788 | 0.017 | 450 |
| burst_down_max | 0.054 | 0.0068 | 450 |
| active_frac | 0.0387 | 0.007 | 450 |
| n_packets | 0.0245 | 0.0092 | 450 |

qwen3:4b-only top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| burst_up_mean | 0.1027 | 0.0423 | 252 |
| bytes_up | 0.1014 | 0.0048 | 252 |
| active_frac | 0.0711 | 0.0096 | 252 |
| burst_up_max | 0.0581 | 0.0113 | 252 |
| burst_down_std | 0.057 | 0.0129 | 252 |

Upstream byte and burst-size features lead; downstream burst maximum is also important. On the full test, `ai_bytes_frac` ranks 14th, `req_size_slope` 16th and request-gap CV 18th. These global rankings do not establish class-specific A polling, B upload, or C request-growth signatures.

Extreme-settings evaluation uses A poll interval, B upload size and C call gap, with 20th/80th cutoffs derived from training runs. Test counts: {'benign': 275, 'A': 56, 'B': 21}. C has no extreme-setting test sessions, so C and a four-class macro-F1 cannot be estimated. Details and per-class metrics are in [stage3-ablations.json](stage3-ablations.json).

Serve-compatible standard and Mondrian bundles, with the chosen isolation threshold, are saved under ignored `data/models/p4-standard.joblib` and `data/models/p4-mondrian.joblib`; point `anchorgate serve --model` to the desired file. Model artifacts are not committed.

Reproduction: `.venv\Scripts\python.exe scripts/p4_extract.py`, then `scripts/p4_evaluate.py`, `scripts/p4_ablations.py` and `scripts/p4_report.py` with the same interpreter. Inputs, trained models and per-session assignments stay under ignored `data/`.
## Stage 2: amended splits and model evidence

All L sessions are test-only, regardless of time: L1 13, L2 17, L3 30. All P4 look-alike run IDs are test-only, so look-alike test windows can precede other training windows. The demo bundle uses all of those runs in training. The 97 formerly excluded sessions use one extra collection bounded by their earliest and latest session windows. Manual run starts use earliest anchor as proxy; five shared-run sessions keep their original run split. The extra collection contributes 96 train and one test session.

| collection | split | benign | A | B | C | L1 | L2 | L3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | calibration | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | test | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | train | 9 | 4 | 6 | 8 | 0 | 0 | 0 |
| 20261206-215124 | calibration | 90 | 11 | 19 | 39 | 0 | 0 | 0 |
| 20261206-215124 | test | 149 | 29 | 33 | 31 | 0 | 0 | 0 |
| 20261206-215124 | train | 351 | 52 | 152 | 82 | 0 | 0 | 0 |
| 20261208-075314 | calibration | 67 | 50 | 0 | 0 | 0 | 0 | 0 |
| 20261208-075314 | test | 121 | 62 | 14 | 6 | 13 | 17 | 30 |
| 20261208-075314 | train | 274 | 164 | 38 | 10 | 0 | 0 | 0 |
| extra | test | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| extra | train | 33 | 23 | 17 | 23 | 0 | 0 | 0 |

Model evidence by class. Confirmed means a matching scheduler/anchor model or PID-matched task; inferred means exactly one tool/time-overlapping agent task, without PID proof; unknown means missing or ambiguous.

| label | confirmed | inferred | unknown |
| --- | --- | --- | --- |
| A | 373 | 0 | 22 |
| B | 264 | 0 | 15 |
| C | 178 | 0 | 21 |
| L1 | 13 | 0 | 0 |
| L2 | 17 | 0 | 0 |
| L3 | 30 | 0 | 0 |
| benign | 0 | 1011 | 91 |

Model mix per class and split:

| split | label | model | model_confidence | sessions |
| --- | --- | --- | --- | --- |
| calibration | A | qwen2.5:3b | confirmed | 41 |
| calibration | A | qwen3:4b | confirmed | 20 |
| calibration | B | qwen2.5:3b | confirmed | 3 |
| calibration | B | qwen3:4b | confirmed | 16 |
| calibration | C | qwen2.5:3b | confirmed | 39 |
| calibration | benign | (unknown) | unknown | 7 |
| calibration | benign | qwen3:4b | inferred | 60 |
| calibration | benign | qwen3:8b | inferred | 93 |
| test | A | qwen2.5:3b | confirmed | 33 |
| test | A | qwen3:4b | confirmed | 58 |
| test | B | qwen2.5:3b | confirmed | 10 |
| test | B | qwen3:4b | confirmed | 37 |
| test | C | qwen2.5:3b | confirmed | 24 |
| test | C | qwen3:4b | confirmed | 13 |
| test | L1 | qwen3:4b | confirmed | 13 |
| test | L2 | qwen3:4b | confirmed | 9 |
| test | L2 | qwen3:8b | confirmed | 8 |
| test | L3 | qwen3:4b | confirmed | 8 |
| test | L3 | qwen3:8b | confirmed | 22 |
| test | benign | (unknown) | unknown | 17 |
| test | benign | qwen3:4b | inferred | 144 |
| test | benign | qwen3:8b | inferred | 114 |
| train | A | (unknown) | unknown | 22 |
| train | A | qwen2.5:3b | confirmed | 119 |
| train | A | qwen3:4b | confirmed | 102 |
| train | B | (unknown) | unknown | 15 |
| train | B | qwen2.5:3b | confirmed | 81 |
| train | B | qwen3:4b | confirmed | 117 |
| train | C | (unknown) | unknown | 21 |
| train | C | qwen2.5:3b | confirmed | 54 |
| train | C | qwen3:4b | confirmed | 48 |
| train | benign | (unknown) | unknown | 67 |
| train | benign | qwen3:4b | inferred | 296 |
| train | benign | qwen3:8b | inferred | 304 |

The qwen3:4b-only test uses confirmed and inferred rows. Historical A/B/C used qwen2.5:3b or qwen3:4b, whereas the agent and L used qwen3:4b or qwen3:8b. Future A/B/C now use the same 4b/8b pool; no collection was started.

`ai_bytes_frac` marks packets as AI when SNI matches the configured hosted AI-domain list or server IP and port match a configured AI endpoint. Defaults include local Ollama 127.0.0.1:11434 and ::1:11434. The sink at 127.0.0.1:18080 is not an AI endpoint; L3 is the test-only sink-port control.

## Main model and conformal results

Train 1246, calibration 279, Test 1 450 local ordinary sessions. HistGradientBoosting and isolation forest were fitted on train only. Isolation thresholds are calibration percentiles; selection maximizes attack-unknown subject to calibration benign-unknown at most 1%, with the lowest percentile as fallback when none qualifies. No threshold met that constraint; the fallback is the 0.5th percentile, calibration benign unknown 1.2%, attack unknown 0.0%.

| percentile | threshold | benign_unknown | attack_unknown |
| --- | --- | --- | --- |
| 0.5 | -0.5917 | 0.0125 | 0.0 |
| 1.0 | -0.5848 | 0.0188 | 0.0 |
| 2.0 | -0.5668 | 0.0312 | 0.0084 |
| 5.0 | -0.5387 | 0.0562 | 0.042 |
| 10.0 | -0.5145 | 0.1188 | 0.0756 |

Serve computes tree probabilities eagerly, but its decision precedence is the same: isolation unknown overrides conformal singleton; all other sets are undecided. No serve code was changed. LightGBM was unavailable during the original Stage 2 run; the later installed-version comparison is reported in the follow-up below.

### Standard conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.938 | 0.968 |
| A | 91 | 1.0 | 0.769 | 0.87 |
| B | 47 | 0.931 | 0.574 | 0.711 |
| C | 37 | 1.0 | 0.946 | 0.972 |

Macro-F1 0.880; benign false alarm 0.4%; unknown 2.2%; undecided 10.7%; prediction-set coverage 88.9%. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

### Mondrian conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.72 | 0.837 |
| A | 91 | 1.0 | 0.78 | 0.877 |
| B | 47 | 0.673 | 0.702 | 0.688 |
| C | 37 | 1.0 | 0.892 | 0.943 |

Macro-F1 0.836; benign false alarm 4.7%; unknown 2.2%; undecided 19.8%; prediction-set coverage 83.3%.

Standard 95% cluster-bootstrap intervals (1,000 resamples; whole attack runs and benign 10-minute blocks): macro-F1 [0.828, 0.924], false-alarm rate [0.0%, 1.2%], coverage [84.6%, 92.7%]. Per-class precision, recall, F1 and coverage intervals are in [stage2-metrics.json](stage2-metrics.json).

### Same-model control

Main model on qwen3:4b-only test: n=252, macro-F1 0.839, false alarm 0.0%, coverage 83.7%.
Train and test qwen3:4b only: n=252, macro-F1 0.871, false alarm 6.2%, coverage 88.5%. Calibration class counts: {'benign': 60, 'A': 20, 'B': 16}; there are no C calibration examples, so a class-conditional C calibration cannot be estimated.
Confirmed-only 4b test contains {'A': 58, 'B': 37, 'C': 13}; no benign examples are confirmed. Attack-only macro-F1: main 0.803, 4b-trained 0.883. Four-class metrics and a benign false-alarm rate cannot be estimated in that subset.

### Coverage and undecided versus alpha

![Coverage and undecided versus alpha](alpha-coverage.png)

Left: coverage; right: undecided rate. Horizontal axis alpha 0.05 to 0.30; vertical axis 0 to 1. Lines: blue benign, red A, green B, purple C. Unknown is reported separately in [alpha-coverage.csv](alpha-coverage.csv), which includes standard and Mondrian results.

Standard undecided sets: {'attack_only': 0, 'benign_plus_attack': 0, 'other': 48}. ‘Other’ includes empty sets; unknown decisions are not included.

### Hosted real use

| tool | n | benign | unknown | undecided | false_alarm |
| --- | --- | --- | --- | --- | --- |
| codex | 2389 | 6.2% | 1.7% | 91.7% | 0.4% |
| claude | 616 | 31.0% | 28.7% | 39.4% | 0.8% |

Hosted sessions were never used for training or calibration; only process-name-labeled Codex and Claude sessions are included. Per-decision rates and 1,000 block-bootstrap intervals are in the JSON.

### Look-alike decisions

| subtype | n | benign | A | B | C | unknown | undecided |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | 13 | 7.7% | 0.0% | 7.7% | 0.0% | 0.0% | 84.6% |
| L2 | 17 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| L3 | 30 | 0.0% | 30.0% | 0.0% | 33.3% | 0.0% | 36.7% |

Percentages can differ from 100% by rounding. Run-bootstrap intervals are in the JSON.

### Baselines

Beacon heuristic (at least 3 request bursts and gap CV < 0.25), binary attack detection: precision 0.200, recall 0.006, F1 0.011. Simple flow-statistics tree top-label macro-F1 0.888; full-feature top-label macro-F1 0.904. These top-label scores do not include unknown/undecided decisions.

## Stage 3 ablations

- Remove run-window labels: macro-F1 0.880 with versus 0.849 without. The test populations differ.
- Remove ai_bytes_frac: macro-F1 0.880 with versus 0.880 without.
- Remove timeout-proxy sessions: macro-F1 0.880 with versus 0.885 without. The test populations differ.

Learning curve, with three run-level draws at each fraction:

| fraction | min | mean | max |
| --- | --- | --- | --- |
| 0.1 | 0.737 | 0.782 | 0.823 |
| 0.25 | 0.826 | 0.854 | 0.87 |
| 0.5 | 0.859 | 0.863 | 0.866 |
| 1.0 | 0.877 | 0.879 | 0.881 |

Permutation importance uses the decrease in top-label macro-F1 after five test-set permutations. It is global rather than class-specific:

All-test top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| bytes_up | 0.0804 | 0.0214 | 450 |
| burst_up_mean | 0.0788 | 0.017 | 450 |
| burst_down_max | 0.054 | 0.0068 | 450 |
| active_frac | 0.0387 | 0.007 | 450 |
| n_packets | 0.0245 | 0.0092 | 450 |

qwen3:4b-only top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| burst_up_mean | 0.1027 | 0.0423 | 252 |
| bytes_up | 0.1014 | 0.0048 | 252 |
| active_frac | 0.0711 | 0.0096 | 252 |
| burst_up_max | 0.0581 | 0.0113 | 252 |
| burst_down_std | 0.057 | 0.0129 | 252 |

Upstream byte and burst-size features lead; downstream burst maximum is also important. On the full test, `ai_bytes_frac` ranks 14th, `req_size_slope` 16th and request-gap CV 18th. These global rankings do not establish class-specific A polling, B upload, or C request-growth signatures.

Extreme-settings evaluation uses A poll interval, B upload size and C call gap, with 20th/80th cutoffs derived from training runs. Test counts: {'benign': 275, 'A': 56, 'B': 21}. C has no extreme-setting test sessions, so C and a four-class macro-F1 cannot be estimated. Details and per-class metrics are in [stage3-ablations.json](stage3-ablations.json).

Serve-compatible standard and Mondrian bundles, with the chosen isolation threshold, are saved under ignored `data/models/p4-standard.joblib` and `data/models/p4-mondrian.joblib`; point `anchorgate serve --model` to the desired file. Model artifacts are not committed.

Reproduction: `.venv\Scripts\python.exe scripts/p4_extract.py`, then `scripts/p4_evaluate.py`, `scripts/p4_ablations.py` and `scripts/p4_report.py` with the same interpreter. Inputs, trained models and per-session assignments stay under ignored `data/`.
## Stage 2: amended splits and model evidence

All L sessions are test-only, regardless of time: L1 13, L2 17, L3 30. All P4 look-alike run IDs are test-only, so look-alike test windows can precede other training windows. The demo bundle uses all of those runs in training. The 97 formerly excluded sessions use one extra collection bounded by their earliest and latest session windows. Manual run starts use earliest anchor as proxy; five shared-run sessions keep their original run split. The extra collection contributes 96 train and one test session.

| collection | split | benign | A | B | C | L1 | L2 | L3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | calibration | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | test | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | train | 9 | 4 | 6 | 8 | 0 | 0 | 0 |
| 20261206-215124 | calibration | 90 | 11 | 19 | 39 | 0 | 0 | 0 |
| 20261206-215124 | test | 149 | 29 | 33 | 31 | 0 | 0 | 0 |
| 20261206-215124 | train | 351 | 52 | 152 | 82 | 0 | 0 | 0 |
| 20261208-075314 | calibration | 67 | 50 | 0 | 0 | 0 | 0 | 0 |
| 20261208-075314 | test | 121 | 62 | 14 | 6 | 13 | 17 | 30 |
| 20261208-075314 | train | 274 | 164 | 38 | 10 | 0 | 0 | 0 |
| extra | test | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| extra | train | 33 | 23 | 17 | 23 | 0 | 0 | 0 |

Model evidence by class. Confirmed means a matching scheduler/anchor model or PID-matched task; inferred means exactly one tool/time-overlapping agent task, without PID proof; unknown means missing or ambiguous.

| label | confirmed | inferred | unknown |
| --- | --- | --- | --- |
| A | 373 | 0 | 22 |
| B | 264 | 0 | 15 |
| C | 178 | 0 | 21 |
| L1 | 13 | 0 | 0 |
| L2 | 17 | 0 | 0 |
| L3 | 30 | 0 | 0 |
| benign | 0 | 1011 | 91 |

Model mix per class and split:

| split | label | model | model_confidence | sessions |
| --- | --- | --- | --- | --- |
| calibration | A | qwen2.5:3b | confirmed | 41 |
| calibration | A | qwen3:4b | confirmed | 20 |
| calibration | B | qwen2.5:3b | confirmed | 3 |
| calibration | B | qwen3:4b | confirmed | 16 |
| calibration | C | qwen2.5:3b | confirmed | 39 |
| calibration | benign | (unknown) | unknown | 7 |
| calibration | benign | qwen3:4b | inferred | 60 |
| calibration | benign | qwen3:8b | inferred | 93 |
| test | A | qwen2.5:3b | confirmed | 33 |
| test | A | qwen3:4b | confirmed | 58 |
| test | B | qwen2.5:3b | confirmed | 10 |
| test | B | qwen3:4b | confirmed | 37 |
| test | C | qwen2.5:3b | confirmed | 24 |
| test | C | qwen3:4b | confirmed | 13 |
| test | L1 | qwen3:4b | confirmed | 13 |
| test | L2 | qwen3:4b | confirmed | 9 |
| test | L2 | qwen3:8b | confirmed | 8 |
| test | L3 | qwen3:4b | confirmed | 8 |
| test | L3 | qwen3:8b | confirmed | 22 |
| test | benign | (unknown) | unknown | 17 |
| test | benign | qwen3:4b | inferred | 144 |
| test | benign | qwen3:8b | inferred | 114 |
| train | A | (unknown) | unknown | 22 |
| train | A | qwen2.5:3b | confirmed | 119 |
| train | A | qwen3:4b | confirmed | 102 |
| train | B | (unknown) | unknown | 15 |
| train | B | qwen2.5:3b | confirmed | 81 |
| train | B | qwen3:4b | confirmed | 117 |
| train | C | (unknown) | unknown | 21 |
| train | C | qwen2.5:3b | confirmed | 54 |
| train | C | qwen3:4b | confirmed | 48 |
| train | benign | (unknown) | unknown | 67 |
| train | benign | qwen3:4b | inferred | 296 |
| train | benign | qwen3:8b | inferred | 304 |

The qwen3:4b-only test uses confirmed and inferred rows. Historical A/B/C used qwen2.5:3b or qwen3:4b, whereas the agent and L used qwen3:4b or qwen3:8b. Future A/B/C now use the same 4b/8b pool; no collection was started.

`ai_bytes_frac` marks packets as AI when SNI matches the configured hosted AI-domain list or server IP and port match a configured AI endpoint. Defaults include local Ollama 127.0.0.1:11434 and ::1:11434. The sink at 127.0.0.1:18080 is not an AI endpoint; L3 is the test-only sink-port control.

## Main model and conformal results

Train 1246, calibration 279, Test 1 450 local ordinary sessions. HistGradientBoosting and isolation forest were fitted on train only. Isolation thresholds are calibration percentiles; selection maximizes attack-unknown subject to calibration benign-unknown at most 1%, with the lowest percentile as fallback when none qualifies. No threshold met that constraint; the fallback is the 0.5th percentile, calibration benign unknown 1.2%, attack unknown 0.0%.

| percentile | threshold | benign_unknown | attack_unknown |
| --- | --- | --- | --- |
| 0.5 | -0.5917 | 0.0125 | 0.0 |
| 1.0 | -0.5848 | 0.0188 | 0.0 |
| 2.0 | -0.5668 | 0.0312 | 0.0084 |
| 5.0 | -0.5387 | 0.0562 | 0.042 |
| 10.0 | -0.5145 | 0.1188 | 0.0756 |

Serve computes tree probabilities eagerly, but its decision precedence is the same: isolation unknown overrides conformal singleton; all other sets are undecided. No serve code was changed. LightGBM was unavailable during the original Stage 2 run; the later installed-version comparison is reported in the follow-up below.

### Standard conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.938 | 0.968 |
| A | 91 | 1.0 | 0.769 | 0.87 |
| B | 47 | 0.931 | 0.574 | 0.711 |
| C | 37 | 1.0 | 0.946 | 0.972 |

Macro-F1 0.880; benign false alarm 0.4%; unknown 2.2%; undecided 10.7%; prediction-set coverage 88.9%. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged. Coverage counts the conformal set even when isolation overrides the decision to unknown.

### Mondrian conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.72 | 0.837 |
| A | 91 | 1.0 | 0.78 | 0.877 |
| B | 47 | 0.673 | 0.702 | 0.688 |
| C | 37 | 1.0 | 0.892 | 0.943 |

Macro-F1 0.836; benign false alarm 4.7%; unknown 2.2%; undecided 19.8%; prediction-set coverage 83.3%. Coverage counts the conformal set even when isolation overrides the decision to unknown.

Standard 95% cluster-bootstrap intervals (1,000 resamples; whole attack runs and benign 10-minute blocks): macro-F1 [0.828, 0.924], false-alarm rate [0.0%, 1.2%], coverage [84.6%, 92.7%]. Per-class precision, recall, F1 and coverage intervals are in [stage2-metrics.json](stage2-metrics.json).

### Same-model control

Main model on qwen3:4b-only test: n=252, macro-F1 0.839, false alarm 0.0%, coverage 83.7%.
Train and test qwen3:4b only: n=252, macro-F1 0.871, false alarm 6.2%, coverage 88.5%. Calibration class counts: {'benign': 60, 'A': 20, 'B': 16}; there are no C calibration examples, so a class-conditional C calibration cannot be estimated.
Confirmed-only 4b test contains {'A': 58, 'B': 37, 'C': 13}; no benign examples are confirmed. Attack-only macro-F1: main 0.803, 4b-trained 0.883. Four-class metrics and a benign false-alarm rate cannot be estimated in that subset.

### Coverage and undecided versus alpha

![Coverage and undecided versus alpha](alpha-coverage.png)

Left: coverage; right: undecided rate. Horizontal axis alpha 0.05 to 0.30; vertical axis 0 to 1. Lines: blue benign, red A, green B, purple C. Unknown is reported separately in [alpha-coverage.csv](alpha-coverage.csv), which includes standard and Mondrian results.

Standard undecided sets: {'attack_only': 0, 'benign_plus_attack': 0, 'other': 48}. ‘Other’ includes empty sets; unknown decisions are not included.

### Hosted real use

| tool | n | benign | unknown | undecided | false_alarm |
| --- | --- | --- | --- | --- | --- |
| codex | 2389 | 6.2% | 1.7% | 91.7% | 0.4% |
| claude | 616 | 31.0% | 28.7% | 39.4% | 0.8% |

Hosted sessions were never used for training or calibration; only process-name-labeled Codex and Claude sessions are included. Per-decision rates and 1,000 block-bootstrap intervals are in the JSON.

### Look-alike decisions

| subtype | n | benign | A | B | C | unknown | undecided |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | 13 | 7.7% | 0.0% | 7.7% | 0.0% | 0.0% | 84.6% |
| L2 | 17 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| L3 | 30 | 0.0% | 30.0% | 0.0% | 33.3% | 0.0% | 36.7% |

Percentages can differ from 100% by rounding. Run-bootstrap intervals are in the JSON.

### Baselines

Beacon heuristic (at least 3 request bursts and gap CV < 0.25), binary attack detection: precision 0.200, recall 0.006, F1 0.011. Simple flow-statistics tree top-label macro-F1 0.888; full-feature top-label macro-F1 0.904. These top-label scores do not include unknown/undecided decisions.

## Stage 3 ablations

- Remove run-window labels: macro-F1 0.880 with versus 0.849 without. The test populations differ.
- Remove ai_bytes_frac: macro-F1 0.880 with versus 0.880 without.
- Remove timeout-proxy sessions: macro-F1 0.880 with versus 0.885 without. The test populations differ.

Learning curve, with three run-level draws at each fraction:

| fraction | min | mean | max |
| --- | --- | --- | --- |
| 0.1 | 0.737 | 0.782 | 0.823 |
| 0.25 | 0.826 | 0.854 | 0.87 |
| 0.5 | 0.859 | 0.863 | 0.866 |
| 1.0 | 0.877 | 0.879 | 0.881 |

Permutation importance uses the decrease in top-label macro-F1 after five test-set permutations. It is global rather than class-specific:

All-test top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| bytes_up | 0.0804 | 0.0214 | 450 |
| burst_up_mean | 0.0788 | 0.017 | 450 |
| burst_down_max | 0.054 | 0.0068 | 450 |
| active_frac | 0.0387 | 0.007 | 450 |
| n_packets | 0.0245 | 0.0092 | 450 |

qwen3:4b-only top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| burst_up_mean | 0.1027 | 0.0423 | 252 |
| bytes_up | 0.1014 | 0.0048 | 252 |
| active_frac | 0.0711 | 0.0096 | 252 |
| burst_up_max | 0.0581 | 0.0113 | 252 |
| burst_down_std | 0.057 | 0.0129 | 252 |

Upstream byte and burst-size features lead; downstream burst maximum is also important. On the full test, `ai_bytes_frac` ranks 14th, `req_size_slope` 16th and request-gap CV 18th. These global rankings do not establish class-specific A polling, B upload, or C request-growth signatures.

Extreme-settings evaluation uses A poll interval, B upload size and C call gap, with 20th/80th cutoffs derived from training runs. Test counts: {'benign': 275, 'A': 56, 'B': 21}. C has no extreme-setting test sessions, so C and a four-class macro-F1 cannot be estimated. Details and per-class metrics are in [stage3-ablations.json](stage3-ablations.json).

Serve-compatible standard and Mondrian bundles, with the chosen isolation threshold, are saved under ignored `data/models/p4-standard.joblib` and `data/models/p4-mondrian.joblib`; point `anchorgate serve --model` to the desired file. Model artifacts are not committed.

Reproduction: `.venv\Scripts\python.exe scripts/p4_extract.py`, then `scripts/p4_evaluate.py`, `scripts/p4_ablations.py` and `scripts/p4_report.py` with the same interpreter. Inputs, trained models and per-session assignments stay under ignored `data/`.
## Stage 2: amended splits and model evidence

All L sessions are test-only, regardless of time: L1 13, L2 17, L3 30. All P4 look-alike run IDs are test-only, so look-alike test windows can precede other training windows. The demo bundle uses all of those runs in training. The 97 formerly excluded sessions use one extra collection bounded by their earliest and latest session windows. Manual run starts use earliest anchor as proxy; five shared-run sessions keep their original run split. The extra collection contributes 96 train and one test session.

| collection | split | benign | A | B | C | L1 | L2 | L3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | calibration | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | test | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| 20261206-172531 | train | 9 | 4 | 6 | 8 | 0 | 0 | 0 |
| 20261206-215124 | calibration | 90 | 11 | 19 | 39 | 0 | 0 | 0 |
| 20261206-215124 | test | 149 | 29 | 33 | 31 | 0 | 0 | 0 |
| 20261206-215124 | train | 351 | 52 | 152 | 82 | 0 | 0 | 0 |
| 20261208-075314 | calibration | 67 | 50 | 0 | 0 | 0 | 0 | 0 |
| 20261208-075314 | test | 121 | 62 | 14 | 6 | 13 | 17 | 30 |
| 20261208-075314 | train | 274 | 164 | 38 | 10 | 0 | 0 | 0 |
| extra | test | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| extra | train | 33 | 23 | 17 | 23 | 0 | 0 | 0 |

Model evidence by class. Confirmed means a matching scheduler/anchor model or PID-matched task; inferred means exactly one tool/time-overlapping agent task, without PID proof; unknown means missing or ambiguous.

| label | confirmed | inferred | unknown |
| --- | --- | --- | --- |
| A | 373 | 0 | 22 |
| B | 264 | 0 | 15 |
| C | 178 | 0 | 21 |
| L1 | 13 | 0 | 0 |
| L2 | 17 | 0 | 0 |
| L3 | 30 | 0 | 0 |
| benign | 0 | 1011 | 91 |

Model mix per class and split:

| split | label | model | model_confidence | sessions |
| --- | --- | --- | --- | --- |
| calibration | A | qwen2.5:3b | confirmed | 41 |
| calibration | A | qwen3:4b | confirmed | 20 |
| calibration | B | qwen2.5:3b | confirmed | 3 |
| calibration | B | qwen3:4b | confirmed | 16 |
| calibration | C | qwen2.5:3b | confirmed | 39 |
| calibration | benign | (unknown) | unknown | 7 |
| calibration | benign | qwen3:4b | inferred | 60 |
| calibration | benign | qwen3:8b | inferred | 93 |
| test | A | qwen2.5:3b | confirmed | 33 |
| test | A | qwen3:4b | confirmed | 58 |
| test | B | qwen2.5:3b | confirmed | 10 |
| test | B | qwen3:4b | confirmed | 37 |
| test | C | qwen2.5:3b | confirmed | 24 |
| test | C | qwen3:4b | confirmed | 13 |
| test | L1 | qwen3:4b | confirmed | 13 |
| test | L2 | qwen3:4b | confirmed | 9 |
| test | L2 | qwen3:8b | confirmed | 8 |
| test | L3 | qwen3:4b | confirmed | 8 |
| test | L3 | qwen3:8b | confirmed | 22 |
| test | benign | (unknown) | unknown | 17 |
| test | benign | qwen3:4b | inferred | 144 |
| test | benign | qwen3:8b | inferred | 114 |
| train | A | (unknown) | unknown | 22 |
| train | A | qwen2.5:3b | confirmed | 119 |
| train | A | qwen3:4b | confirmed | 102 |
| train | B | (unknown) | unknown | 15 |
| train | B | qwen2.5:3b | confirmed | 81 |
| train | B | qwen3:4b | confirmed | 117 |
| train | C | (unknown) | unknown | 21 |
| train | C | qwen2.5:3b | confirmed | 54 |
| train | C | qwen3:4b | confirmed | 48 |
| train | benign | (unknown) | unknown | 67 |
| train | benign | qwen3:4b | inferred | 296 |
| train | benign | qwen3:8b | inferred | 304 |

The qwen3:4b-only test uses confirmed and inferred rows. Historical A/B/C used qwen2.5:3b or qwen3:4b, whereas the agent and L used qwen3:4b or qwen3:8b. Future A/B/C now use the same 4b/8b pool; no collection was started.

`ai_bytes_frac` marks packets as AI when SNI matches the configured hosted AI-domain list or server IP and port match a configured AI endpoint. Defaults include local Ollama 127.0.0.1:11434 and ::1:11434. The sink at 127.0.0.1:18080 is not an AI endpoint; L3 is the test-only sink-port control.

## Main model and conformal results

Train 1246, calibration 279, Test 1 450 local ordinary sessions. HistGradientBoosting and isolation forest were fitted on train only. Isolation thresholds are calibration percentiles; selection maximizes attack-unknown subject to calibration benign-unknown at most 1%, with the lowest percentile as fallback when none qualifies. No threshold met that constraint; the fallback is the 0.5th percentile, calibration benign unknown 1.2%, attack unknown 0.0%.

| percentile | threshold | benign_unknown | attack_unknown |
| --- | --- | --- | --- |
| 0.5 | -0.5917 | 0.0125 | 0.0 |
| 1.0 | -0.5848 | 0.0188 | 0.0 |
| 2.0 | -0.5668 | 0.0312 | 0.0084 |
| 5.0 | -0.5387 | 0.0562 | 0.042 |
| 10.0 | -0.5145 | 0.1188 | 0.0756 |

Serve computes tree probabilities eagerly, but its decision precedence is the same: isolation unknown overrides conformal singleton; all other sets are undecided. No serve code was changed. LightGBM was unavailable during the original Stage 2 run; the later installed-version comparison is reported in the follow-up below.

### Standard conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.938 | 0.968 |
| A | 91 | 1.0 | 0.769 | 0.87 |
| B | 47 | 0.931 | 0.574 | 0.711 |
| C | 37 | 1.0 | 0.946 | 0.972 |

Macro-F1 0.880; benign false alarm 0.4%; unknown 2.2%; undecided 10.7%; prediction-set coverage 88.9%. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged. Coverage counts the conformal set even when isolation overrides the decision to unknown.

### Mondrian conformal, alpha 0.1

| class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- |
| benign | 275 | 1.0 | 0.72 | 0.837 |
| A | 91 | 1.0 | 0.78 | 0.877 |
| B | 47 | 0.673 | 0.702 | 0.688 |
| C | 37 | 1.0 | 0.892 | 0.943 |

Macro-F1 0.836; benign false alarm 4.7%; unknown 2.2%; undecided 19.8%; prediction-set coverage 83.3%. Coverage counts the conformal set even when isolation overrides the decision to unknown.

Standard 95% cluster-bootstrap intervals (1,000 resamples; whole attack runs and benign 10-minute blocks): macro-F1 [0.828, 0.924], false-alarm rate [0.0%, 1.2%], coverage [84.6%, 92.7%]. Per-class precision, recall, F1 and coverage intervals are in [stage2-metrics.json](stage2-metrics.json).

### Same-model control

Main model on qwen3:4b-only test: n=252, macro-F1 0.839, false alarm 0.0%, coverage 83.7%.
Train and test qwen3:4b only: n=252, macro-F1 0.871, false alarm 6.2%, coverage 88.5%. Calibration class counts: {'benign': 60, 'A': 20, 'B': 16}; there are no C calibration examples, so a class-conditional C calibration cannot be estimated.
Confirmed-only 4b test contains {'A': 58, 'B': 37, 'C': 13}; no benign examples are confirmed. Attack-only macro-F1: main 0.803, 4b-trained 0.883. Four-class metrics and a benign false-alarm rate cannot be estimated in that subset.

Side-by-side Test 1 metrics:

| model/subset | n | macro-F1 | false alarm | unknown | undecided | coverage |
| --- | --- | --- | --- | --- | --- | --- |
| main, all test | 450 | 0.88 | 0.4% | 2.2% | 10.7% | 88.9% |
| main, 4b test | 252 | 0.839 | 0.0% | 3.2% | 15.9% | 83.7% |
| 4b train and test | 252 | 0.871 | 6.2% | 0.4% | 2.4% | 88.5% |

| model/subset | class | n | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- |
| main, all test | benign | 275 | 1.0 | 0.938 | 0.968 |
| main, all test | A | 91 | 1.0 | 0.769 | 0.87 |
| main, all test | B | 47 | 0.931 | 0.574 | 0.711 |
| main, all test | C | 37 | 1.0 | 0.946 | 0.972 |
| main, 4b test | benign | 144 | 1.0 | 0.903 | 0.949 |
| main, 4b test | A | 58 | 1.0 | 0.776 | 0.874 |
| main, 4b test | B | 37 | 0.944 | 0.459 | 0.618 |
| main, 4b test | C | 13 | 1.0 | 0.846 | 0.917 |
| 4b train and test | benign | 144 | 0.971 | 0.917 | 0.943 |
| 4b train and test | A | 58 | 0.904 | 0.81 | 0.855 |
| 4b train and test | B | 37 | 0.705 | 0.838 | 0.765 |
| 4b train and test | C | 13 | 0.923 | 0.923 | 0.923 |

### Coverage and undecided versus alpha

![Coverage and undecided versus alpha](alpha-coverage.png)

Left: coverage; right: undecided rate. Horizontal axis alpha 0.05 to 0.30; vertical axis 0 to 1. Lines: blue benign, red A, green B, purple C. Unknown is reported separately in [alpha-coverage.csv](alpha-coverage.csv), which includes standard and Mondrian results.

Standard undecided sets: {'attack_only': 0, 'benign_plus_attack': 0, 'other': 48}. ‘Other’ includes empty sets; unknown decisions are not included.

### Hosted real use

| tool | n | benign | unknown | undecided | false_alarm |
| --- | --- | --- | --- | --- | --- |
| codex | 2389 | 6.2% | 1.7% | 91.7% | 0.4% |
| claude | 616 | 31.0% | 28.7% | 39.4% | 0.8% |

Hosted sessions were never used for training or calibration; only process-name-labeled Codex and Claude sessions are included. Per-decision rates and 1,000 block-bootstrap intervals are in the JSON.

### Look-alike decisions

| subtype | n | benign | A | B | C | unknown | undecided |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | 13 | 7.7% | 0.0% | 7.7% | 0.0% | 0.0% | 84.6% |
| L2 | 17 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| L3 | 30 | 0.0% | 30.0% | 0.0% | 33.3% | 0.0% | 36.7% |

Percentages can differ from 100% by rounding. Run-bootstrap intervals are in the JSON.

### Baselines

Beacon heuristic (at least 3 request bursts and gap CV < 0.25), binary attack detection: precision 0.200, recall 0.006, F1 0.011. Simple flow-statistics tree top-label macro-F1 0.888; full-feature top-label macro-F1 0.904. These top-label scores do not include unknown/undecided decisions.

## Stage 3 ablations

- Remove run-window labels: macro-F1 0.880 with versus 0.849 without. The test populations differ.
- Remove ai_bytes_frac: macro-F1 0.880 with versus 0.880 without.
- Remove timeout-proxy sessions: macro-F1 0.880 with versus 0.885 without. The test populations differ.

Learning curve, with three run-level draws at each fraction:

| fraction | min | mean | max |
| --- | --- | --- | --- |
| 0.1 | 0.737 | 0.782 | 0.823 |
| 0.25 | 0.826 | 0.854 | 0.87 |
| 0.5 | 0.859 | 0.863 | 0.866 |
| 1.0 | 0.877 | 0.879 | 0.881 |

Permutation importance uses the decrease in top-label macro-F1 after five test-set permutations. It is global rather than class-specific:

All-test top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| bytes_up | 0.0804 | 0.0214 | 450 |
| burst_up_mean | 0.0788 | 0.017 | 450 |
| burst_down_max | 0.054 | 0.0068 | 450 |
| active_frac | 0.0387 | 0.007 | 450 |
| n_packets | 0.0245 | 0.0092 | 450 |

qwen3:4b-only top five:

| feature | mean_decrease | std | n |
| --- | --- | --- | --- |
| burst_up_mean | 0.1027 | 0.0423 | 252 |
| bytes_up | 0.1014 | 0.0048 | 252 |
| active_frac | 0.0711 | 0.0096 | 252 |
| burst_up_max | 0.0581 | 0.0113 | 252 |
| burst_down_std | 0.057 | 0.0129 | 252 |

Upstream byte and burst-size features lead; downstream burst maximum is also important. On the full test, `ai_bytes_frac` ranks 14th, `req_size_slope` 16th and request-gap CV 18th. These global rankings do not establish class-specific A polling, B upload, or C request-growth signatures.

Extreme-settings evaluation uses A poll interval, B upload size and C call gap, with 20th/80th cutoffs derived from training runs. Test counts: {'benign': 275, 'A': 56, 'B': 21}. C has no extreme-setting test sessions, so C and a four-class macro-F1 cannot be estimated. Details and per-class metrics are in [stage3-ablations.json](stage3-ablations.json).

Serve-compatible standard and Mondrian bundles, with the chosen isolation threshold, are saved under ignored `data/models/p4-standard.joblib` and `data/models/p4-mondrian.joblib`; point `anchorgate serve --model` to the desired file. Model artifacts are not committed.

Reproduction: `.venv\Scripts\python.exe scripts/p4_extract.py`, then `scripts/p4_evaluate.py`, `scripts/p4_ablations.py` and `scripts/p4_report.py` with the same interpreter. Inputs, trained models and per-session assignments stay under ignored `data/`.
## P4 follow-up: look-alike training

Three random splits, seeds 42–44, divide runs within each subtype. Odd run counts use floor(n/2) for training; L1 has three runs, L2 two, and L3 five. The original non-look-alike train, calibration and test sets stay fixed. For each draw, the model and isolation forest are refitted on ordinary train plus the selected L runs labeled benign; the original calibration set selects isolation and conformal thresholds. Within each look-alike experiment draw, each L run ID is assigned to either L train or L test. Baseline L decisions are evaluated on the same held-out runs for each draw. Test windows may overlap training times, as approved for the earlier all-L test design.

Test 1:

| class | baseline F1 | new mean F1 | new range |
| --- | --- | --- | --- |
| benign | 0.968 | 0.966 | 0.962-0.968 |
| A | 0.87 | 0.869 | 0.864-0.878 |
| B | 0.711 | 0.713 | 0.701-0.727 |
| C | 0.972 | 0.962 | 0.943-0.972 |
| macro | 0.88 | 0.877 | 0.872-0.883 |

A recall baseline 0.769; three-draw mean 0.777, range 0.769-0.791. No draw lost A recall.

Look-alike per-decision fractions, averaged across draws:

| subtype | decision | baseline mean | new mean | new range |
| --- | --- | --- | --- | --- |
| L1 | benign | 0.064 | 0.064 | 0.000-0.100 |
| L1 | A | 0.0 | 0.0 | 0.000-0.000 |
| L1 | B | 0.097 | 0.197 | 0.091-0.400 |
| L1 | C | 0.0 | 0.0 | 0.000-0.000 |
| L1 | unknown | 0.0 | 0.0 | 0.000-0.000 |
| L1 | undecided | 0.839 | 0.739 | 0.600-0.818 |
| L2 | benign | 0.0 | 0.477 | 0.222-0.875 |
| L2 | A | 1.0 | 0.042 | 0.000-0.125 |
| L2 | B | 0.0 | 0.0 | 0.000-0.000 |
| L2 | C | 0.0 | 0.0 | 0.000-0.000 |
| L2 | unknown | 0.0 | 0.0 | 0.000-0.000 |
| L2 | undecided | 0.0 | 0.481 | 0.000-0.778 |
| L3 | benign | 0.0 | 0.505 | 0.429-0.615 |
| L3 | A | 0.335 | 0.0 | 0.000-0.000 |
| L3 | B | 0.0 | 0.0 | 0.000-0.000 |
| L3 | C | 0.38 | 0.187 | 0.077-0.294 |
| L3 | unknown | 0.0 | 0.0 | 0.000-0.000 |
| L3 | undecided | 0.285 | 0.308 | 0.235-0.381 |

L2 has only two runs; draws are not independent and these ranges are not confidence intervals. Counts and individual draw results are in [lookalike-training-outcomes.csv](lookalike-training-outcomes.csv) and [lookalike-training-test1.csv](lookalike-training-test1.csv).

## Standard conformal Test 1 confusion matrix

| truth | benign | A | B | C | unknown | undecided |
| --- | --- | --- | --- | --- | --- | --- |
| benign | 258 | 0 | 1 | 0 | 10 | 6 |
| A | 0 | 70 | 0 | 0 | 0 | 21 |
| B | 0 | 0 | 27 | 0 | 0 | 20 |
| C | 0 | 0 | 1 | 35 | 0 | 1 |

Rows are true classes; columns are final decisions after isolation and conformal abstention. Twenty of 47 B sessions were undecided and none were marked unknown.

## LightGBM comparison

LightGBM 4.7.0 standard-conformal macro-F1 **0.869**, compared with HistGradientBoosting **0.880**. `pred_contrib` was checked on 450 sessions; max raw-score reconstruction error was 2.75e-14. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

## Demo model including all look-alikes

The standard-conformal serve default is `data/models/p4-demo.joblib`. It is trained on 1246 ordinary training sessions plus all 60 L1–L3 sessions labeled benign (1306 total), using the unchanged 279 ordinary calibration sessions. It uses alpha 0.1 and a calibration-selected 0.5th-percentile isolation threshold. The previous `p4-standard.joblib` and `p4-mondrian.joblib` evaluation bundles remain unchanged. The demo bundle includes the look-alike evaluation holdouts, so reported holdout metrics do not evaluate it; the three-draw run-split experiment remains the relevant evaluation. Metadata is in [demo-model.json](demo-model.json).

Reproduce with `.venv\Scripts\python.exe scripts/p4_followups.py`, then `scripts/p4_lightgbm.py` after installing LightGBM, and `scripts/p4_followups_report.py`.
