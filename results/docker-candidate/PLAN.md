# Plan for the Docker recording and the candidate demo model

Written and committed on 1 January 2027, before the overnight recording. Later changes go in a section "Changes" at the end, with the reason and time. The rules above it stay as written.

## Recording

- Eight clients in the Docker demo setup, one at a time, 10 minutes each: A, B, C, L1, L2, L3, OpenCode, plain prompts. New random order in every cycle, seed stored in the plan of the recording.
- Each cycle is its own recording: the stack starts, runs eight clients, drains, is verified and archived. Target 6 cycles, about 8 hours.
- Emulators run with the same default settings as in the demo. L1, L2 and L3 draw their interval as the emulator code already does. So train and test cycles share these settings: the test shows performance in this setup, not on other attack settings.
- Ollama 0.40.26, qwen3:4b, attribution `both` recorded and `legacy` used for every verdict, as in the demo.

## Split, by whole cycles in time order

A cycle counts if its recording was verified and at least six of its eight runs succeeded. With n counted cycles: the last 2 are test, the one before is calibration, the rest train. For n = 6: cycles 1 to 3 train, 4 calibration, 5 and 6 test. With n below 4 there is no candidate; only the current models are tested.

## Labels

As before: the anchor label when an anchor of that device overlaps the window; otherwise the run label when the whole window lies inside the run (5 s grace at the end). OpenCode and plain prompts have no anchors and are labelled benign by device and program name. L1, L2 and L3 are benign. Sessions without a label are never used for training or calibration.

In tests, the main count is **every session of the client**, because that is what the dashboard shows. Labelled sessions alone are the second count.

## Models

| Name | File | Use |
|---|---|---|
| Evaluation model | `data/models/p4-standard.joblib` | frozen, tested only |
| Demo model | `data/models/stage-i-hosted-candidate.joblib` | frozen, tested only |
| Candidate (a), plain | `data/models/docker-candidate-a.joblib` | new |
| Candidate (b), reply-size shift | `data/models/docker-candidate-b.joblib` | new |

Step 5: the evaluation model and the demo model score the **whole** recording before any training. It is reported as a new-environment test and committed whatever it shows.

Candidates:

- Training rows: the demo model's own training rows (1,306 local and 44 hosted) plus the new training cycles. Calibration rows: the demo model's own (279 local and 9 hosted) plus the new calibration cycle.
- Same learner settings, 23 features, 60 s window, burst gap, alpha 0.1 and threshold selection as the demo model (`scripts/stage_i_candidate.py`).
- Sanity check first: the same code on the old rows only must reproduce the demo model's decisions on Test 1. If it does not, stop.
- Never used for training, calibration or choosing: Test 1, the Test 2 rehearsals, the feasibility recording of 1 January, the solo recording of 10 December, other hosted recordings.

Reply-size shift:

- A shift of s bytes is added to each reply packet from Ollama (port 11434, server to client) with 1 < size < 1400, and the result is never below 2. This changes a short reply once and a streamed reply once per chunk, as a longer reply id does. Full segments, keep-alive probes, requests, uploads and hosted traffic are not changed. Features are then rebuilt from the packets.
- Candidate (b): each training run and each calibration run gets one s, drawn uniformly from the whole numbers -48 to 48 with a fixed seed. Same rows and classes as (a), no extra copies.
- Old rows whose packets cannot be rebuilt exactly keep their stored features. Their number is reported.

## Choosing between (a) and (b), calibration cycle only

Both score the new calibration cycle at shifts -40, -23, 0, +23 and +40. Lower is better, in this order:

1. wrong-way errors summed over the five shifts: attacks called benign plus harmless sessions called an attack;
2. sessions without the right final decision, averaged over clients and then over the five shifts.

On a tie, (a).

The calibration cycle also sets the thresholds, so these numbers are optimistic and are used only for this choice.

## Checks, demo model, evaluation model and chosen candidate side by side

The test cycles are scored by the candidate once, after the choice is committed.

1. Test cycles: verdict counts per client, attacks called benign, harmless clients called an attack.
2. Feasibility recording of 1 January and solo recording of 10 December.
3. Checks 1 and 2 with reply sizes shifted by -40, -23, 0, +23 and +40.
4. Test 1 (450 sessions), regression only: macro-F1, false alarms, undecided, attacks called benign.
5. Hosted Claude and Codex sessions not used in training: the held-out part of the 10 December recording, the 20:22 recording, the hosted sessions in the solo recording and the P3 cohort.

## "Clearly better"

The candidate is recommended only if all of these hold against the demo model:

- Test cycles at shift 0: not more attacks called benign, not more harmless sessions called an attack, more sessions with the right final decision, and at least half of A's sessions called `A`.
- Test cycles at every other shift: the first two conditions hold.
- Feasibility and solo recordings at shift 0: the first two conditions hold.
- Test 1: macro-F1 at most 0.01 lower, not more attacks called benign, not more false alarms.
- Hosted: not more false alarms, and the benign share of Claude and of Codex at most 5 points lower in the P3 cohort.

If one fails, the report says which, and the recommendation is to keep the demo model. The user decides in every case. No candidate is installed.

Sessions from one run are not independent. Counts are given with the number of runs, and small differences are not called improvements.

## Changes

2 January 2027, after the split overlap audit:

- The exclusions apply to Test 1 session IDs. Old rows use the stored emulator run ID or collection/executable/PID key. Some historical fit rows share OpenCode keys or connections with Test 1. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

1 January 2027, 20:20, before any recording:

- The dry run uses all eight clients for about 80 to 90 s each. It is never used for training, calibration or testing.
- A run succeeded if the client ended cleanly or at its planned time and at least one of its sessions has the right label. L1 and L3 wait 120 to 600 s between requests, so few sessions are expected from them. Their settings are not changed.
- Run labels match on cycle, device and process id. Process ids repeat between containers. The existing rule for Windows recordings is unchanged.
- The reply-size shift applies to packets of 50 to 1,399 bytes instead of 2 to 1,399. Smaller packets, such as the 5-byte end marker of a streamed reply, hold no reply data.
- After the recording and before step 5, a file with the counted cycles, their role in the split and the hashes of their files is committed. Training reads only the cycles in that file.
- Step 5 shows how the current models do on the test cycles. The candidate procedure is therefore frozen from that commit on.
- The sanity refit on old rows only is also training, so it runs after step 5.

1 January 2027, 20:35, before any recording:

- What "one run" means for the reply-size shift of candidate (b). New rows: one client slot of one cycle. Old rows: the stored `group` value in `stage2-pool.csv` (the emulator run, or the agent process when there is no run id), taken separately for training and calibration because 13 of 329 groups appear in more than one split. Hosted rows are not shifted.

2 January 2027, 05:43, after the recording and before any scoring:

- Cycle 6 is not counted. All eight runs succeeded, but its replay check failed: the live database has one session more than the replay (79 against 78). The extra row is an OpenCode session that the live check saved under the program name `unknown` 1.4 s after its window ended, because the process record had not arrived yet. The same 20 packets are also stored under the right process. Packets, features and labels are not affected. The rule is still applied as written, so the cycle stays out.
- With five counted cycles the split is: cycles 1 and 2 train, 3 calibration, 4 and 5 test.
- The plan says the two frozen models score the whole recording. Cycle 6 is therefore scored by them too, in a separate table marked as not counted. It is not used for training, calibration, choosing or the candidate's test.
