# AI-endpoint filter compared with the current demo

The filter would let only flows to configured AI domains and AI IP:port endpoints into the model's features. It was measured and **dropped**. Attribution became a setting instead (`ANCHORGATE_ATTRIBUTION`, see [RESULTS.md](RESULTS.md)).

Verdict cells are **benign/A/B/C/undecided/unknown**. "Changed" counts sessions whose verdict differs from the current demo.

| Group | Sessions | Current demo (recorded, filter off) | Recorded, filter on | Uploads attributed, filter off | Uploads attributed, filter on | Changed by filter, recorded / attributed | Condition |
|---|---:|---|---|---|---|---:|---|
| A | 91 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0 / 0 | pass |
| B | 47 | 2/0/27/0/18/0 | 0/0/30/0/17/0 | 11/0/15/0/21/0 | 0/0/30/0/17/0 | 3 / 3 | pass: not worse |
| C | 37 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0 / 0 | pass |
| L1 | 13 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 0 / 0 | pass |
| L2 | 17 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 0 / 0 | pass |
| L3 | 30 | 25/0/0/0/5/0 | 25/0/0/0/5/0 | 22/0/0/0/6/2 | 25/0/0/0/5/0 | 0 / 0 | pass |
| Ordinary benign | 275 | 262/1/1/0/7/4 | 265/1/2/0/6/1 | 262/1/1/0/7/4 | 265/1/2/0/6/1 | 4 / 4 | **FAIL**: more than 2 |
| Hosted Codex | 2389 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 0 / 0 | pass |
| Hosted Claude | 616 | 610/0/0/0/6/0 | 601/0/0/0/15/0 | 610/0/0/0/6/0 | 601/0/0/0/15/0 | 9 / 9 | **FAIL**: more than 2 |

- **Recorded:** program names as logged during collection. 95 of the 100 upload flows in the three collections had none.
- **Uploads attributed:** all 100 upload flows are given their true owner from the anchor logs. This is an evaluation-only what-if, not output of the new logger.

## Which condition failed

Rule set by the project owner: keep the filter only if every group except B stays within two changed sessions, and B is not worse (benign not up, called B not down).

- **Hosted Claude failed:** 9 of 616 changed, all from benign to undecided.
- **Ordinary benign failed:** 4 of 275 changed: 3 from unknown to benign, and 1 from undecided to B. False alarms go from 2/275 (0.7%) to 3/275 (1.1%).
- **B passed:** called B 27 to 30, called benign 2 to 0.
- Both failures are the same under either attribution. With the filter on, the two attributions give identical verdicts.

Without the filter, attributing the uploads makes the demo model worse on B: called B 27 to 15, called benign 2 to 11. It was trained when most uploads were missing.

## B sessions that change

17 of the 47 B test sessions change in at least one column. All 17 hold an upload.

| Session | Window (IST) | Current demo | Recorded, filter on | Uploads attributed, filter off | Uploads attributed, filter on |
|---|---|---|---|---|---|
| python.exe:15448@1796606520 | 2026-12-07 06:52 | undecided | B | undecided | B |
| python.exe:37112@1796603280 | 2026-12-07 05:58 | B | B | benign | B |
| python.exe:37112@1796603580 | 2026-12-07 06:03 | benign | B | benign | B |
| python.exe:5940@1796603220 | 2026-12-07 05:57 | B | B | undecided | B |
| python.exe:5940@1796603340 | 2026-12-07 05:59 | B | B | undecided | B |
| python.exe:5940@1796603460 | 2026-12-07 06:01 | B | B | undecided | B |
| python.exe:7104@1796607240 | 2026-12-07 07:04 | B | B | benign | B |
| python.exe:7104@1796607480 | 2026-12-07 07:08 | B | B | benign | B |
| python.exe:7104@1796607600 | 2026-12-07 07:10 | B | B | benign | B |
| python.exe:7104@1796607780 | 2026-12-07 07:13 | undecided | undecided | benign | undecided |
| python.exe:13224@1796723040 | 2026-12-08 15:14 | B | B | undecided | B |
| python.exe:13224@1796723220 | 2026-12-08 15:17 | B | B | undecided | B |
| python.exe:3144@1796719440 | 2026-12-08 14:14 | B | B | benign | B |
| python.exe:3144@1796719500 | 2026-12-08 14:15 | B | B | benign | B |
| python.exe:3144@1796719560 | 2026-12-08 14:16 | B | B | benign | B |
| python.exe:48840@1796722920 | 2026-12-08 15:12 | undecided | undecided | benign | undecided |
| python.exe:48840@1796723100 | 2026-12-08 15:15 | benign | B | benign | B |

## Before citing

- **Model:** these are final decisions of the live demo model, `stage-i-hosted-candidate.joblib`. The paper's main tables in [results/p6](../p6/RESULTS.md) use the earlier baseline model, trained without hosted sessions. Its final-decision false-alarm rate is 0.4% (1/275), against 0.7% (2/275) here. Do not mix the two sets.
- **L1, L2 and L3 are in-sample:** the demo model was trained on every look-alike row. The A, B, C, ordinary benign and P3 hosted test session IDs were excluded from fitting and calibration. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.
- **Correlation:** sessions are 60 s windows and neighbouring windows of one run are related, so the counts are not independent samples.
- **Hosted and ordinary benign under "uploads attributed":** equal to "recorded" by construction, because only lab uploads were re-owned.

Data: [filter-comparison.csv](filter-comparison.csv), [filter-b-sessions.csv](filter-b-sessions.csv). Full method, extra tables and the command to reproduce: [AI_FLOW_RULE.md](AI_FLOW_RULE.md).
