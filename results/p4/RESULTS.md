# P4 Stage 1: splits and shortcut audit

Status: review requested. Stage 2 has not been run.

## Scope and split method

Each of the three completed collection periods was extracted independently. The short 20261206-172147 attempt failed before capture and has no usable collection window. Only labeled local sessions whose window starts inside a completed collection summary are included. Session construction, features and labels were not changed. Each collection was labeled separately as well.

Each collection is divided at 60% and 75% of its elapsed time. Emulator sessions are assigned together using their scheduler run start, even when a run crosses a split boundary. Other benign sessions use session-window start. All L1Ã¢â‚¬â€œL3 sessions in the train and calibration time blocks are excluded, not moved into test; this preserves chronology. No look-alikes enter fitting or calibration. Run-to-session matching requires one reconciled scheduler run matching PID, role and overlapping time. Five-fold validation groups all emulator sessions by run and benign sessions by process PID within a collection.

The saved full pool contains 97 labeled local sessions outside these collection-summary windows; they are excluded because collection boundaries cannot be established from these summaries. This includes any session whose window starts before a collection starts. Their labels are:

| label | sessions |
| --- | --- |
| A | 23 |
| B | 17 |
| C | 23 |
| benign | 34 |

The per-input outside-window counts in the JSON are filtering diagnostics, not unique excluded-pool totals.

## Split counts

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

Depth-2 decision tree, five stratified group folds on train, seed 42; macro-F1 averages all four classes in each fold. Emulator runs and benign process groups do not cross folds. No feature exceeds 0.95.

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

Rebuild inputs with `.venv\Scripts\python.exe scripts/p4_extract.py`, then reproduce the aggregate audit with `.venv\Scripts\python.exe scripts/p4_stage1.py`. Raw pcaps and labels remain under ignored `data/`; the run-grouped mapping is saved at `data/p4/split-assignments.csv` for later stages.
