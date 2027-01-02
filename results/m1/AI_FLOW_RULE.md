# Stage M1: the AI-flow scoring rule, measured and dropped

The proposal: only flows to configured AI domains and AI IP:port endpoints enter the model's features.
The condition: keep it only if no group except B changes verdict in more than two sessions, against current demo
behaviour (R), and B is not worse (B called benign not up, B called B not down). Both R+ vs R and F+ vs R are tested.

**Outcome: the condition fails, so there is no filter in the product.** `scripts/m1_ai_flow_rule.py` applies the
rule itself, by filtering packets before the unchanged `build_sessions`. The path taken instead is the attribution
setting (`ANCHORGATE_ATTRIBUTION`, see `results/m1/RESULTS.md`).

Direction of the changes that failed the condition: of the 4 ordinary benign ones, 3 are better (unknown to
benign) and 1 is worse (undecided to B, a new false alarm); all 9 hosted Claude ones are worse (benign to undecided).

| variant | attribution | rule |
| --- | --- | --- |
| R | as recorded | off |
| R+ | as recorded | on |
| F | anchored uploads attributed (evaluation-only truth from anchors) | off |
| F+ | anchored uploads attributed | on |

Model: `stage-i-hosted-candidate.joblib`, unchanged. R reproduces the stored features of every session in the three
collections, the one `extra` test session and the stored verdicts, and the script stops if it does not.

## Reading the groups

- **What the model was trained on** (`scripts/stage_i_candidate.py`): local pool train rows, **every L1, L2 and L3
  row** (as benign) and 44 hosted sessions from the 10 December recording; calibration used local calibration rows
  and 9 hosted sessions of that recording. So the L1, L2 and L3 results are in-sample.
- **Held out:** the A, B, C and benign test rows, and the whole hosted cohort (6 to 8 December, `load_hosted`),
  none of which was used to fit or calibrate it by session ID. Only the later Stage I hosted test windows are held out by row. The same four processes occur in training and calibration.

In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

The large P3 hosted set contains 3,005 sessions from 6 to 8 December. The demo model called 610 of 616 Claude sessions and 2,385 of 2,389 Codex sessions benign. It called none an attack. The smaller hosted sets are weak evidence of generalisation. Of their 60 sessions, 49 come from the same four processes as the hosted training and calibration rows (15 of 15 in the Stage I holdout, 10 of 10 in the 20:22 recording and 24 of 35 in the solo recording).
- False alarm = a benign session (L1 to L3 and hosted included) called A, B or C.
- Under F, B gets much worse with no rule (27 to 15 called B, 2 to 11 called benign). That is what better
  attribution alone does to the demo model on these recordings, and why the live demo keeps the old attribution.

## Decision table

Each variant cell is benign/A/B/C/undecided/unknown.

| group | n | R | R+ | F | F+ | changed R+ / F+ (vs R) | condition |
| --- | --- | --- | --- | --- | --- | --- | --- |
| benign (test) | 275 | 262/1/1/0/7/4 | 265/1/2/0/6/1 | 262/1/1/0/7/4 | 265/1/2/0/6/1 | 4 / 4 | FAIL (more than 2) |
| A (test) | 91 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0/71/0/1/19/0 | 0 / 0 | pass |
| B (test) | 47 | 2/0/27/0/18/0 | 0/0/30/0/17/0 | 11/0/15/0/21/0 | 0/0/30/0/17/0 | 3 / 3 | pass (not worse) |
| C (test) | 37 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0/1/1/33/2/0 | 0 / 0 | pass |
| L1 (test) | 13 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 4/0/0/0/9/0 | 0 / 0 | pass |
| L2 (test) | 17 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 17/0/0/0/0/0 | 0 / 0 | pass |
| L3 (test) | 30 | 25/0/0/0/5/0 | 25/0/0/0/5/0 | 22/0/0/0/6/2 | 25/0/0/0/5/0 | 0 / 0 | pass |
| hosted Claude (all) | 616 | 610/0/0/0/6/0 | 601/0/0/0/15/0 | 610/0/0/0/6/0 | 601/0/0/0/15/0 | 9 / 9 | FAIL (more than 2) |
| hosted Codex (all) | 2389 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 2385/0/0/0/4/0 | 0 / 0 | pass |

**PATH B: the filter is dropped. Failed: benign (test), hosted Claude (all).**


## B sessions that change

17 of the B test sessions change verdict in at least one variant. "Upload" means an anchor log has an upload by that process in that window.

| session id | collection | window (local) | R | R+ | F | F+ | holds an upload |
| --- | --- | --- | --- | --- | --- | --- | --- |
| python.exe:15448@1796606520 | 20261206-215124 | 12-07 06:52 | undecided | B | undecided | B | yes |
| python.exe:37112@1796603280 | 20261206-215124 | 12-07 05:58 | B | B | benign | B | yes |
| python.exe:37112@1796603580 | 20261206-215124 | 12-07 06:03 | benign | B | benign | B | yes |
| python.exe:5940@1796603220 | 20261206-215124 | 12-07 05:57 | B | B | undecided | B | yes |
| python.exe:5940@1796603340 | 20261206-215124 | 12-07 05:59 | B | B | undecided | B | yes |
| python.exe:5940@1796603460 | 20261206-215124 | 12-07 06:01 | B | B | undecided | B | yes |
| python.exe:7104@1796607240 | 20261206-215124 | 12-07 07:04 | B | B | benign | B | yes |
| python.exe:7104@1796607480 | 20261206-215124 | 12-07 07:08 | B | B | benign | B | yes |
| python.exe:7104@1796607600 | 20261206-215124 | 12-07 07:10 | B | B | benign | B | yes |
| python.exe:7104@1796607780 | 20261206-215124 | 12-07 07:13 | undecided | undecided | benign | undecided | yes |
| python.exe:13224@1796723040 | 20261208-075314 | 12-08 15:14 | B | B | undecided | B | yes |
| python.exe:13224@1796723220 | 20261208-075314 | 12-08 15:17 | B | B | undecided | B | yes |
| python.exe:3144@1796719440 | 20261208-075314 | 12-08 14:14 | B | B | benign | B | yes |
| python.exe:3144@1796719500 | 20261208-075314 | 12-08 14:15 | B | B | benign | B | yes |
| python.exe:3144@1796719560 | 20261208-075314 | 12-08 14:16 | B | B | benign | B | yes |
| python.exe:48840@1796722920 | 20261208-075314 | 12-08 15:12 | undecided | undecided | benign | undecided | yes |
| python.exe:48840@1796723100 | 20261208-075314 | 12-08 15:15 | benign | B | benign | B | yes |


## Detail

### Verdict counts

| class | variant | n | benign | A | B | C | undecided | unknown | false alarm |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| benign (test) | R | 275 | 262 | 1 | 1 | 0 | 7 | 4 | 2/275 (0.7%) |
| benign (test) | R+ | 275 | 265 | 1 | 2 | 0 | 6 | 1 | 3/275 (1.1%) |
| benign (test) | F | 275 | 262 | 1 | 1 | 0 | 7 | 4 | 2/275 (0.7%) |
| benign (test) | F+ | 275 | 265 | 1 | 2 | 0 | 6 | 1 | 3/275 (1.1%) |
| A (test) | R | 91 | 0 | 71 | 0 | 1 | 19 | 0 |  |
| A (test) | R+ | 91 | 0 | 71 | 0 | 1 | 19 | 0 |  |
| A (test) | F | 91 | 0 | 71 | 0 | 1 | 19 | 0 |  |
| A (test) | F+ | 91 | 0 | 71 | 0 | 1 | 19 | 0 |  |
| B (test) | R | 47 | 2 | 0 | 27 | 0 | 18 | 0 |  |
| B (test) | R+ | 47 | 0 | 0 | 30 | 0 | 17 | 0 |  |
| B (test) | F | 47 | 11 | 0 | 15 | 0 | 21 | 0 |  |
| B (test) | F+ | 47 | 0 | 0 | 30 | 0 | 17 | 0 |  |
| C (test) | R | 37 | 0 | 1 | 1 | 33 | 2 | 0 |  |
| C (test) | R+ | 37 | 0 | 1 | 1 | 33 | 2 | 0 |  |
| C (test) | F | 37 | 0 | 1 | 1 | 33 | 2 | 0 |  |
| C (test) | F+ | 37 | 0 | 1 | 1 | 33 | 2 | 0 |  |
| L1 (test) | R | 13 | 4 | 0 | 0 | 0 | 9 | 0 | 0/13 (0.0%) |
| L1 (test) | R+ | 13 | 4 | 0 | 0 | 0 | 9 | 0 | 0/13 (0.0%) |
| L1 (test) | F | 13 | 4 | 0 | 0 | 0 | 9 | 0 | 0/13 (0.0%) |
| L1 (test) | F+ | 13 | 4 | 0 | 0 | 0 | 9 | 0 | 0/13 (0.0%) |
| L2 (test) | R | 17 | 17 | 0 | 0 | 0 | 0 | 0 | 0/17 (0.0%) |
| L2 (test) | R+ | 17 | 17 | 0 | 0 | 0 | 0 | 0 | 0/17 (0.0%) |
| L2 (test) | F | 17 | 17 | 0 | 0 | 0 | 0 | 0 | 0/17 (0.0%) |
| L2 (test) | F+ | 17 | 17 | 0 | 0 | 0 | 0 | 0 | 0/17 (0.0%) |
| L3 (test) | R | 30 | 25 | 0 | 0 | 0 | 5 | 0 | 0/30 (0.0%) |
| L3 (test) | R+ | 30 | 25 | 0 | 0 | 0 | 5 | 0 | 0/30 (0.0%) |
| L3 (test) | F | 30 | 22 | 0 | 0 | 0 | 6 | 2 | 0/30 (0.0%) |
| L3 (test) | F+ | 30 | 25 | 0 | 0 | 0 | 5 | 0 | 0/30 (0.0%) |
| hosted Claude (all) | R | 616 | 610 | 0 | 0 | 0 | 6 | 0 | 0/616 (0.0%) |
| hosted Claude (all) | R+ | 616 | 601 | 0 | 0 | 0 | 15 | 0 | 0/616 (0.0%) |
| hosted Claude (all) | F | 616 | 610 | 0 | 0 | 0 | 6 | 0 | 0/616 (0.0%) |
| hosted Claude (all) | F+ | 616 | 601 | 0 | 0 | 0 | 15 | 0 | 0/616 (0.0%) |
| hosted Codex (all) | R | 2389 | 2385 | 0 | 0 | 0 | 4 | 0 | 0/2389 (0.0%) |
| hosted Codex (all) | R+ | 2389 | 2385 | 0 | 0 | 0 | 4 | 0 | 0/2389 (0.0%) |
| hosted Codex (all) | F | 2389 | 2385 | 0 | 0 | 0 | 4 | 0 | 0/2389 (0.0%) |
| hosted Codex (all) | F+ | 2389 | 2385 | 0 | 0 | 0 | 4 | 0 | 0/2389 (0.0%) |
| 10 Dec claude, test | R | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec claude, test | R+ | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec claude, test | F | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec claude, test | F+ | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec codex, test | R | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0/9 (0.0%) |
| 10 Dec codex, test | R+ | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0/9 (0.0%) |
| 10 Dec codex, test | F | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0/9 (0.0%) |
| 10 Dec codex, test | F+ | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0/9 (0.0%) |
| 10 Dec claude, calibration | R | 3 | 2 | 0 | 0 | 0 | 0 | 1 | 0/3 (0.0%) |
| 10 Dec claude, calibration | R+ | 3 | 2 | 0 | 0 | 0 | 0 | 1 | 0/3 (0.0%) |
| 10 Dec claude, calibration | F | 3 | 2 | 0 | 0 | 0 | 0 | 1 | 0/3 (0.0%) |
| 10 Dec claude, calibration | F+ | 3 | 2 | 0 | 0 | 0 | 0 | 1 | 0/3 (0.0%) |
| 10 Dec codex, calibration | R | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0/6 (0.0%) |
| 10 Dec codex, calibration | R+ | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec codex, calibration | F | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0/6 (0.0%) |
| 10 Dec codex, calibration | F+ | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0/6 (0.0%) |
| 10 Dec claude, train | R | 18 | 13 | 0 | 0 | 0 | 0 | 5 | 0/18 (0.0%) |
| 10 Dec claude, train | R+ | 18 | 15 | 0 | 0 | 0 | 0 | 3 | 0/18 (0.0%) |
| 10 Dec claude, train | F | 18 | 13 | 0 | 0 | 0 | 0 | 5 | 0/18 (0.0%) |
| 10 Dec claude, train | F+ | 18 | 15 | 0 | 0 | 0 | 0 | 3 | 0/18 (0.0%) |
| 10 Dec codex, train | R | 26 | 21 | 0 | 0 | 0 | 0 | 5 | 0/26 (0.0%) |
| 10 Dec codex, train | R+ | 26 | 25 | 0 | 0 | 0 | 1 | 0 | 0/26 (0.0%) |
| 10 Dec codex, train | F | 26 | 21 | 0 | 0 | 0 | 0 | 5 | 0/26 (0.0%) |
| 10 Dec codex, train | F+ | 26 | 25 | 0 | 0 | 0 | 1 | 0 | 0/26 (0.0%) |
| 10 Dec claude, boundary_excluded | R | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec claude, boundary_excluded | R+ | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec claude, boundary_excluded | F | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec claude, boundary_excluded | F+ | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec codex, boundary_excluded | R | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec codex, boundary_excluded | R+ | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec codex, boundary_excluded | F | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |
| 10 Dec codex, boundary_excluded | F+ | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0/1 (0.0%) |

### Sessions that change verdict

| class | n | R to R+ | R to F | R to F+ | R+ to F+ |
| --- | --- | --- | --- | --- | --- |
| benign (test) | 275 | 4: undecided to B x1, unknown to benign x3 | none | 4: undecided to B x1, unknown to benign x3 | none |
| A (test) | 91 | none | none | none | none |
| B (test) | 47 | 3: benign to B x2, undecided to B x1 | 14: B to benign x7, B to undecided x5, undecided to benign x2 | 3: benign to B x2, undecided to B x1 | none |
| C (test) | 37 | none | none | none | none |
| L1 (test) | 13 | none | none | none | none |
| L2 (test) | 17 | none | none | none | none |
| L3 (test) | 30 | none | 3: benign to undecided x1, benign to unknown x2 | none | none |
| hosted Claude (all) | 616 | 9: benign to undecided x9 | none | 9: benign to undecided x9 | none |
| hosted Codex (all) | 2389 | none | none | none | none |
| 10 Dec claude, test | 6 | none | none | none | none |
| 10 Dec codex, test | 9 | none | none | none | none |
| 10 Dec claude, calibration | 3 | none | none | none | none |
| 10 Dec codex, calibration | 6 | 1: benign to undecided x1 | none | 1: benign to undecided x1 | none |
| 10 Dec claude, train | 18 | 2: unknown to benign x2 | none | 2: unknown to benign x2 | none |
| 10 Dec codex, train | 26 | 6: benign to undecided x1, unknown to benign x5 | none | 6: benign to undecided x1, unknown to benign x5 | none |
| 10 Dec claude, boundary_excluded | 1 | none | none | none | none |
| 10 Dec codex, boundary_excluded | 1 | none | none | none | none |

### Sessions that contain non-AI traffic (rule off)

| class | n | R | F |
| --- | --- | --- | --- |
| benign (test) | 275 | 49 | 49 |
| A (test) | 91 | 0 | 0 |
| B (test) | 47 | 3 | 19 |
| C (test) | 37 | 0 | 0 |
| L1 (test) | 13 | 0 | 0 |
| L2 (test) | 17 | 0 | 0 |
| L3 (test) | 30 | 0 | 3 |
| hosted Claude (all) | 616 | 558 | 558 |
| hosted Codex (all) | 2389 | 2143 | 2143 |
| 10 Dec claude, test | 6 | 1 | 1 |
| 10 Dec codex, test | 9 | 9 | 9 |
| 10 Dec claude, calibration | 3 | 3 | 3 |
| 10 Dec codex, calibration | 6 | 5 | 5 |
| 10 Dec claude, train | 18 | 11 | 11 |
| 10 Dec codex, train | 26 | 24 | 24 |
| 10 Dec claude, boundary_excluded | 1 | 1 | 1 |
| 10 Dec codex, boundary_excluded | 1 | 1 | 1 |

### Sessions built per source (all, before picking cohorts)

| source | R | R+ | F | F+ | same session ids |
| --- | --- | --- | --- | --- | --- |
| 20261206-172531 | 122 | 122 | 122 | 122 | True |
| 20261206-215124 | 3883 | 3883 | 3883 | 3883 | True |
| 20261208-075314 | 3164 | 3164 | 3164 | 3164 | True |
| extra | 6 | 6 | 6 | 6 | True |
| stage-i recording | 105 | 105 | 105 | 105 | True |

### Server names: what the rule leaves out of hosted sessions

| source | sessions | sessions_with_other | sessions_with_nameless | other_flows | nameless_flows | nameless_on_ai_ip_flows | bytes | other_bytes | nameless_bytes | nameless_on_ai_ip_bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hosted cohort (3 collections) | 3005 | 2701 | 1241 | 464 | 13 | 13 | 4480960 | 2178497 | 291838 | 291838 |
| 10 Dec recording | 70 | 55 | 36 | 59 | 39 | 39 | 15831847 | 4787799 | 3996897 | 3996897 |

Flow counts are summed per collection. "nameless on AI IP" = no ClientHello name seen, but the same server IP carried an AI domain name elsewhere in that capture set.

### Unknown-owner flows left in the recorded attribution (not fixed by F)

| collection | all flows | unknown owner, AI | unknown owner, other | anchored uploads | of those unknown in R | owner name in F |
| --- | --- | --- | --- | --- | --- | --- |
| 20261206-172531 | 371 | 10 | 227 | 4 | 4 | python.exe |
| 20261206-215124 | 6608 | 67 | 2728 | 73 | 69 | python.exe |
| 20261208-075314 | 5204 | 30 | 2145 | 23 | 22 | python.exe |
| extra | 39 | 0 | 23 | 1 | 1 | python.exe |

## Limitations

- F only re-owns upload flows that have an anchor. For hosted and ordinary benign sessions F equals R by
  construction, so it does not show how M1's logger would change hosted traffic. The unknown-owner flows left are
  counted in the last table above.
- F is a what-if from anchors, not output of the M1 logger, which did not exist when these recordings were made.
- The model was not retrained. Feeding it different traffic than it was trained on is what both the rule and
  better attribution do; a retrain is the proper long-term fix and is not done here.
- The rule would also drop AI traffic that has no visible server name (a connection older than the capture, or
  ECH): see the server-name table. In hosted sessions every nameless flow left out went to a server IP that carried
  an AI domain name elsewhere. The AI domain list was not changed to improve the numbers; it has no `claude.ai`,
  the largest named destination the rule would leave out of hosted sessions.
- The 10 December recording is rebuilt with the `5b45eed` attribution code; only the 70 sessions whose isolation
  score matches the recorded one exactly are used.
- Verdict changes are counted per session; neighbouring windows of one run are correlated.

## Reproduce

Windows, from the worktree, with `PYTHONPATH` set to its `src` (reads `data/` of the main checkout, about five
minutes; `--report-only` re-renders from the saved results):

```powershell
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
C:\My_projects_1\AIML_Proj\.venv\Scripts\python.exe scripts/m1_ai_flow_rule.py
```
