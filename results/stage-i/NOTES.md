# Stage I hosted candidate — 2026-12-10

The user authorized training a demo-only candidate on hosted traffic and using a live process inventory captured at 22:15 to label the 21:24–21:54 recording. The inventory identifies PID 55712 (child of npm Codex PID 38676) as Codex CLI, PID 33584 as Codex app, PID 19264 as the Codex VS Code extension, and PID 9980 as Claude Code. The database contains 31, 6, 6 and 28 sessions respectively; 29 unattributed sessions were excluded. Claude Code began at 21:24:41; the first connection observation is 21:24:42, within a window starting 21:24:00. PID 25048 in the earlier database is not in the inventory and was excluded as an unverified client at the user's instruction.

Reconstruction used only the selected 31 sanitized network pcaps and existing process log. Of the 71 attributed sessions, 70 reproduce the stored isolation score within absolute tolerance 1e-10; one was excluded. Fixed elapsed-time cuts at 21:42 and 21:46:30 IST produce 44 training, 9 calibration and 15 test sessions. Two sessions crossing the second cutoff were excluded; complete minute windows remain intact. The candidate uses the current model's 1,306 original training sessions plus the 44 hosted training sessions for both models. Conformal and isolation calibration use 279 original calibration sessions plus the 9 hosted calibration sessions. The existing calibration sweep's fallback chose its 0.5th percentile, since none met its 1% benign-unknown target; this candidate's calibration benign-unknown was 1.18% (2/169). No test data were used in threshold selection.

The large P3 hosted set contains 3,005 sessions from 6 to 8 December. The demo model called 610 of 616 Claude sessions and 2,385 of 2,389 Codex sessions benign. It called none an attack. The smaller hosted sets are weak evidence of generalisation. Of their 60 sessions, 49 come from the same four processes as the hosted training and calibration rows (15 of 15 in the Stage I holdout, 10 of 10 in the 20:22 recording and 24 of 35 in the solo recording).

The 20:22 extra check includes 10 attributable, score-exact sessions: five CLI, four app, one VS Code. Of its other two sessions, the unverified Claude PID was excluded, and one Codex session failed score-exact reconstruction. The 15 hosted holdout sessions are later windows from the same four processes represented in training and calibration. Current-vs-candidate metrics and the calibration sweep are in metrics.json. Test 1 uses final decisions for macro-F1 and recall, so unknown and undecided count as misses. Prior P4 results are not independent for look-alike sessions because the current demo model already trained on all look-alikes.

The gate passes on the evaluated data: macro-F1 0.8655 to 0.8695; final benign attack decisions 2 to 2; A and B recall unchanged. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

For the small sets, the hosted holdout had 14/15 benign decisions with the Stage I model versus 5/15 with the previous demo model, with no false alarms in either model. The extra 20:22 check improves from 0/10 to 8/10 benign with no false alarms. The recommendation is eligible for switching under the requested gates, subject to the small samples and excluded sessions. The default model was not changed. Candidate: data/models/stage-i-hosted-candidate.joblib. Never train on break-glass data.

## Solo regression gate, 2026-12-10

The separately recorded built-in-Wi-Fi solo database `demo-20261210-220847.sqlite` was reconstructed from its processed sanitized pcaps and process log. All 84 sessions reproduce the stored current-model isolation scores to absolute tolerance 1e-10; the emulator PIDs were checked against the solo anchor logs. The solo session IDs were excluded from training and calibration. Of the 35 hosted sessions, 24 share a process with the hosted fit rows. Counts below are final decisions.

| Group | Current | Stage I candidate |
|---|---|---|
| A, n=16 | A 16 | A 16 |
| B, n=15 | B 11, undecided 4 | B 11, undecided 4 |
| L2, n=15 | benign 15 | benign 15 |
| Codex, n=25 | benign 23, unknown 1, undecided 1 | benign 24, undecided 1 |
| Claude, n=10 | benign 9, undecided 1 | benign 9, undecided 1 |

Gate PASS: no hosted A/B/C decisions were introduced. The hosted groups reproduce the process-name counts specified for this check; they include the Codex and Claude desktop processes alongside CLI processes. The run is not independent of the prior look-alike training population, although this specific solo recording was held out. `scripts/stage_i_solo_check.py` reproduces the comparison locally when the ignored capture files, database, and both models are present.
