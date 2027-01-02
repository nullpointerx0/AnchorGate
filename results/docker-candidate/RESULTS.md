# Docker candidate b

**Recommend candidate b.** The user decides.

Counts include partial windows. Sessions from the same run are related.

Hosted overlap with the demo training and calibration rows was zero in each cohort.

## Recommendation conditions

| condition | candidate | demo | rule | result |
|---|---|---|---|---|
| test -40 attack_as_benign | 0 | 0 | <= | PASS |
| test -40 benign_as_attack | 0 | 0 | <= | PASS |
| test -23 attack_as_benign | 0 | 0 | <= | PASS |
| test -23 benign_as_attack | 0 | 0 | <= | PASS |
| test +0 attack_as_benign | 0 | 0 | <= | PASS |
| test +0 benign_as_attack | 0 | 0 | <= | PASS |
| Test cycles right decisions | 160 | 130 | > | PASS |
| Test cycles A sessions called A | 19 | 20 | >= half | PASS |
| test +23 attack_as_benign | 0 | 0 | <= | PASS |
| test +23 benign_as_attack | 0 | 0 | <= | PASS |
| test +40 attack_as_benign | 0 | 0 | <= | PASS |
| test +40 benign_as_attack | 0 | 0 | <= | PASS |
| feasibility +0 attack_as_benign | 0 | 0 | <= | PASS |
| feasibility +0 benign_as_attack | 0 | 1 | <= | PASS |
| solo +0 attack_as_benign | 0 | 0 | <= | PASS |
| solo +0 benign_as_attack | 0 | 0 | <= | PASS |
| Test 1 macro-F1 | 0.874669 | 0.869532 | >= demo - .01 | PASS |
| Test 1 attack_as_benign | 2 | 2 | <= | PASS |
| Test 1 benign_as_attack | 2 | 2 | <= | PASS |
| Hosted false alarms | 0 | 0 | <= | PASS |
| P3 claude benign share | 0.99026 | 0.99026 | >= demo - .05 | PASS |
| P3 codex benign share | 0.992465 | 0.998326 | >= demo - .05 | PASS |

## Test 1

| model | macro_f1 | sessions | benign | A | B | C | undecided | unknown | attack_as_benign | benign_as_attack | right |
|---|---|---|---|---|---|---|---|---|---|---|---|
| evaluation | 0.880105 | 450 | 258 | 70 | 29 | 35 | 48 | 10 | 0 | 1 | 390 |
| demo | 0.869532 | 450 | 264 | 73 | 29 | 34 | 46 | 4 | 2 | 2 | 393 |
| candidate | 0.874669 | 450 | 266 | 73 | 30 | 34 | 44 | 3 | 2 | 2 | 396 |

## Held-out hosted sessions

| model | cohort | client | sessions | benign | A | B | C | undecided | unknown | attack_as_benign | benign_as_attack | right |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| evaluation | Stage I holdout | Claude Code | 6 | 1 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 1 |
| evaluation | Stage I holdout | Codex CLI | 7 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 |
| evaluation | Stage I holdout | Codex VS Code | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| evaluation | Stage I holdout | Codex app | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| evaluation | 20:22 | Codex CLI | 5 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| evaluation | 20:22 | Codex VS Code | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| evaluation | 20:22 | Codex app | 4 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 0 | 0 |
| evaluation | solo hosted | Claude | 10 | 1 | 0 | 1 | 0 | 8 | 0 | 0 | 1 | 1 |
| evaluation | solo hosted | Codex | 25 | 5 | 0 | 0 | 0 | 18 | 2 | 0 | 0 | 5 |
| evaluation | P3 | claude | 616 | 191 | 0 | 5 | 0 | 243 | 177 | 0 | 5 | 191 |
| evaluation | P3 | codex | 2389 | 148 | 9 | 0 | 0 | 2191 | 41 | 0 | 9 | 148 |
| demo | Stage I holdout | Claude Code | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 5 |
| demo | Stage I holdout | Codex CLI | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 |
| demo | Stage I holdout | Codex VS Code | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| demo | Stage I holdout | Codex app | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| demo | 20:22 | Codex CLI | 5 | 3 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 3 |
| demo | 20:22 | Codex VS Code | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| demo | 20:22 | Codex app | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| demo | solo hosted | Claude | 10 | 9 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| demo | solo hosted | Codex | 25 | 24 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 24 |
| demo | P3 | claude | 616 | 610 | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 610 |
| demo | P3 | codex | 2389 | 2385 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 2385 |
| candidate | Stage I holdout | Claude Code | 6 | 5 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 5 |
| candidate | Stage I holdout | Codex CLI | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 |
| candidate | Stage I holdout | Codex VS Code | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| candidate | Stage I holdout | Codex app | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| candidate | 20:22 | Codex CLI | 5 | 3 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 3 |
| candidate | 20:22 | Codex VS Code | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| candidate | 20:22 | Codex app | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| candidate | solo hosted | Claude | 10 | 9 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| candidate | solo hosted | Codex | 25 | 24 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 24 |
| candidate | P3 | claude | 616 | 610 | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 610 |
| candidate | P3 | codex | 2389 | 2371 | 0 | 0 | 0 | 18 | 0 | 0 | 0 | 2371 |

## Docker test cycles and reference recordings

| cohort | cycle | model | shift | client | scope | runs | sessions | benign | A | B | C | undecided | unknown | attack_as_benign | benign_as_attack | right |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| test | cycle-04 | evaluation | -40 | A | all | 1 | 10 | 0 | 2 | 0 | 0 | 8 | 0 | 0 | 0 | 2 |
| test | cycle-04 | evaluation | -40 | A | labelled | 1 | 10 | 0 | 2 | 0 | 0 | 8 | 0 | 0 | 0 | 2 |
| test | cycle-04 | evaluation | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | -40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -40 | L2 | all | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-04 | evaluation | -40 | L2 | labelled | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-04 | evaluation | -40 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -40 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | -40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | -40 | plain prompts | all | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | evaluation | -40 | plain prompts | labelled | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | demo | -40 | A | all | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -40 | A | labelled | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | -40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | -40 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | demo | -40 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | -40 | A | all | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -40 | A | labelled | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -40 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -40 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | -40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | -40 | L3 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -40 | L3 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | -40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | -40 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | -40 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | evaluation | -23 | A | all | 1 | 10 | 0 | 2 | 0 | 0 | 8 | 0 | 0 | 0 | 2 |
| test | cycle-04 | evaluation | -23 | A | labelled | 1 | 10 | 0 | 2 | 0 | 0 | 8 | 0 | 0 | 0 | 2 |
| test | cycle-04 | evaluation | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | -23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -23 | L2 | all | 1 | 11 | 0 | 10 | 0 | 0 | 1 | 0 | 0 | 10 | 0 |
| test | cycle-04 | evaluation | -23 | L2 | labelled | 1 | 11 | 0 | 10 | 0 | 0 | 1 | 0 | 0 | 10 | 0 |
| test | cycle-04 | evaluation | -23 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -23 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | -23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | -23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | -23 | plain prompts | all | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | evaluation | -23 | plain prompts | labelled | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | demo | -23 | A | all | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | A | labelled | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -23 | L2 | all | 1 | 11 | 10 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | L2 | labelled | 1 | 11 | 10 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | -23 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -23 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | -23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | -23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | -23 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | demo | -23 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | -23 | A | all | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -23 | A | labelled | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | -23 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -23 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | -23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | -23 | L3 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -23 | L3 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | -23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | -23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | -23 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | -23 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | evaluation | 0 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 0 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 0 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 0 | plain prompts | all | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | evaluation | 0 | plain prompts | labelled | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | demo | 0 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 0 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 0 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 0 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | demo | 0 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 0 | A | all | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 0 | A | labelled | 1 | 10 | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 0 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 0 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 0 | L3 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 0 | L3 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 0 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 0 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 0 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 0 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | evaluation | 23 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 23 | plain prompts | all | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | evaluation | 23 | plain prompts | labelled | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | demo | 23 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 23 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 23 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | demo | 23 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 23 | A | all | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-04 | candidate | 23 | A | labelled | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-04 | candidate | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 23 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 23 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 23 | L3 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 23 | L3 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 23 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 23 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 23 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 23 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | evaluation | 40 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | evaluation | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | evaluation | 40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | evaluation | 40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | evaluation | 40 | plain prompts | all | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | evaluation | 40 | plain prompts | labelled | 1 | 19 | 18 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 18 |
| test | cycle-04 | demo | 40 | A | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | A | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | demo | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | demo | 40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | demo | 40 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-04 | demo | 40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | demo | 40 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | demo | 40 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 40 | A | all | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-04 | candidate | 40 | A | labelled | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-04 | candidate | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-04 | candidate | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 10 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-04 | candidate | 40 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 40 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-04 | candidate | 40 | L3 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 40 | L3 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-04 | candidate | 40 | OpenCode | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 40 | OpenCode | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| test | cycle-04 | candidate | 40 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-04 | candidate | 40 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| test | cycle-05 | evaluation | -40 | A | all | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-05 | evaluation | -40 | A | labelled | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-05 | evaluation | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | -40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -40 | L2 | all | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-05 | evaluation | -40 | L2 | labelled | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-05 | evaluation | -40 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -40 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | -40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | -40 | plain prompts | all | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | evaluation | -40 | plain prompts | labelled | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | demo | -40 | A | all | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | demo | -40 | A | labelled | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | demo | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | -40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | -40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | -40 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | demo | -40 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | -40 | A | all | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | -40 | A | labelled | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | -40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -40 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | -40 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | -40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -40 | L3 | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | -40 | L3 | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | -40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | -40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | -40 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | -40 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | evaluation | -23 | A | all | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-05 | evaluation | -23 | A | labelled | 1 | 10 | 0 | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 5 |
| test | cycle-05 | evaluation | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | -23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -23 | L2 | all | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-05 | evaluation | -23 | L2 | labelled | 1 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 11 | 0 |
| test | cycle-05 | evaluation | -23 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -23 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | -23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | -23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | -23 | plain prompts | all | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | evaluation | -23 | plain prompts | labelled | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | demo | -23 | A | all | 1 | 10 | 0 | 7 | 0 | 0 | 3 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -23 | A | labelled | 1 | 10 | 0 | 7 | 0 | 0 | 3 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | -23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -23 | L2 | all | 1 | 11 | 10 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-05 | demo | -23 | L2 | labelled | 1 | 11 | 10 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 10 |
| test | cycle-05 | demo | -23 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -23 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | -23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | -23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | -23 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | demo | -23 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | -23 | A | all | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | -23 | A | labelled | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | -23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -23 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | -23 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | -23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | -23 | L3 | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | -23 | L3 | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | -23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | -23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | -23 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | -23 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | evaluation | 0 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 0 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 0 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 0 | plain prompts | all | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | evaluation | 0 | plain prompts | labelled | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | demo | 0 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 0 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 0 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 0 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 0 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | demo | 0 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 0 | A | all | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | 0 | A | labelled | 1 | 10 | 0 | 9 | 0 | 0 | 1 | 0 | 0 | 0 | 9 |
| test | cycle-05 | candidate | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 0 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 0 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 0 | L3 | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 0 | L3 | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 0 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 0 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 0 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 0 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | evaluation | 23 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 23 | plain prompts | all | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | evaluation | 23 | plain prompts | labelled | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | demo | 23 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 23 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 23 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 23 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | demo | 23 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 23 | A | all | 1 | 10 | 0 | 7 | 0 | 0 | 3 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 23 | A | labelled | 1 | 10 | 0 | 7 | 0 | 0 | 3 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 23 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 23 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 23 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 23 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 23 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 23 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 23 | L3 | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 23 | L3 | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 23 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 23 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 23 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 23 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | evaluation | 40 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | evaluation | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | evaluation | 40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | evaluation | 40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | evaluation | 40 | plain prompts | all | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | evaluation | 40 | plain prompts | labelled | 1 | 23 | 22 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 22 |
| test | cycle-05 | demo | 40 | A | all | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | A | labelled | 1 | 10 | 0 | 0 | 0 | 3 | 7 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | demo | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 40 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | demo | 40 | L3 | all | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | L3 | labelled | 1 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 | 0 |
| test | cycle-05 | demo | 40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | demo | 40 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | demo | 40 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 40 | A | all | 1 | 10 | 0 | 1 | 0 | 0 | 9 | 0 | 0 | 0 | 1 |
| test | cycle-05 | candidate | 40 | A | labelled | 1 | 10 | 0 | 1 | 0 | 0 | 9 | 0 | 0 | 0 | 1 |
| test | cycle-05 | candidate | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| test | cycle-05 | candidate | 40 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 40 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 40 | L1 | all | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 40 | L1 | labelled | 1 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| test | cycle-05 | candidate | 40 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 40 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| test | cycle-05 | candidate | 40 | L3 | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 40 | L3 | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| test | cycle-05 | candidate | 40 | OpenCode | all | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 40 | OpenCode | labelled | 1 | 16 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| test | cycle-05 | candidate | 40 | plain prompts | all | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| test | cycle-05 | candidate | 40 | plain prompts | labelled | 1 | 23 | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 23 |
| feasibility | feasibility | evaluation | -40 | A | all | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | A | labelled | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | L2 | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 8 | 0 |
| feasibility | feasibility | evaluation | -40 | L2 | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 8 | 0 |
| feasibility | feasibility | evaluation | -40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | -40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | -40 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -40 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | A | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | -40 | A | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | C | all | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | C | labelled | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | L2 | all | 1 | 8 | 0 | 1 | 0 | 0 | 7 | 0 | 0 | 1 | 0 |
| feasibility | feasibility | demo | -40 | L2 | labelled | 1 | 8 | 0 | 1 | 0 | 0 | 7 | 0 | 0 | 1 | 0 |
| feasibility | feasibility | demo | -40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | -40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | -40 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -40 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -40 | A | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -40 | A | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -40 | C | all | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -40 | C | labelled | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -40 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -40 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | -40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | -40 | plain prompts | all | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | candidate | -40 | plain prompts | labelled | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | evaluation | -23 | A | all | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | A | labelled | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | L2 | all | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 7 | 0 |
| feasibility | feasibility | evaluation | -23 | L2 | labelled | 1 | 8 | 0 | 7 | 0 | 0 | 1 | 0 | 0 | 7 | 0 |
| feasibility | feasibility | evaluation | -23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | -23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | -23 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | -23 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -23 | A | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | -23 | A | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -23 | C | all | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -23 | C | labelled | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | -23 | L2 | all | 1 | 8 | 2 | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 2 |
| feasibility | feasibility | demo | -23 | L2 | labelled | 1 | 8 | 2 | 0 | 0 | 0 | 6 | 0 | 0 | 0 | 2 |
| feasibility | feasibility | demo | -23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | -23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | -23 | plain prompts | all | 1 | 9 | 8 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | -23 | plain prompts | labelled | 1 | 9 | 8 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -23 | A | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -23 | A | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -23 | C | all | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -23 | C | labelled | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | -23 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -23 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | -23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | -23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | -23 | plain prompts | all | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | candidate | -23 | plain prompts | labelled | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | evaluation | 0 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 0 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 0 | C | all | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 0 | C | labelled | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 0 | L2 | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 0 | L2 | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 0 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 0 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 0 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 0 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 0 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 0 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 0 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 0 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 0 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 0 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 0 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 0 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 0 | plain prompts | all | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | demo | 0 | plain prompts | labelled | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | candidate | 0 | A | all | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 0 | A | labelled | 1 | 8 | 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 0 | C | all | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 0 | C | labelled | 1 | 8 | 0 | 1 | 0 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 0 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 0 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 0 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 0 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 0 | plain prompts | all | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | candidate | 0 | plain prompts | labelled | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | evaluation | 23 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 23 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 23 | C | all | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 23 | C | labelled | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 23 | L2 | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 23 | L2 | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 23 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 23 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 23 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 23 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 23 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 23 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 23 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 23 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 23 | plain prompts | all | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | demo | 23 | plain prompts | labelled | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | candidate | 23 | A | all | 1 | 8 | 0 | 4 | 0 | 0 | 4 | 0 | 0 | 0 | 4 |
| feasibility | feasibility | candidate | 23 | A | labelled | 1 | 8 | 0 | 4 | 0 | 0 | 4 | 0 | 0 | 0 | 4 |
| feasibility | feasibility | candidate | 23 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 23 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 23 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 23 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 23 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 23 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 23 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 23 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 23 | plain prompts | all | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | candidate | 23 | plain prompts | labelled | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | evaluation | 40 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 40 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 40 | C | all | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 40 | C | labelled | 1 | 8 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 40 | L2 | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 40 | L2 | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | evaluation | 40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | evaluation | 40 | plain prompts | all | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | evaluation | 40 | plain prompts | labelled | 1 | 9 | 7 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 40 | A | all | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 40 | A | labelled | 1 | 8 | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0 |
| feasibility | feasibility | demo | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 40 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 40 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | demo | 40 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 40 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | demo | 40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | demo | 40 | plain prompts | all | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | demo | 40 | plain prompts | labelled | 1 | 9 | 8 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 8 |
| feasibility | feasibility | candidate | 40 | A | all | 1 | 8 | 0 | 1 | 0 | 0 | 7 | 0 | 0 | 0 | 1 |
| feasibility | feasibility | candidate | 40 | A | labelled | 1 | 8 | 0 | 1 | 0 | 0 | 7 | 0 | 0 | 0 | 1 |
| feasibility | feasibility | candidate | 40 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 40 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 40 | C | all | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 40 | C | labelled | 1 | 8 | 0 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 7 |
| feasibility | feasibility | candidate | 40 | L2 | all | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 40 | L2 | labelled | 1 | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| feasibility | feasibility | candidate | 40 | OpenCode | all | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 40 | OpenCode | labelled | 1 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| feasibility | feasibility | candidate | 40 | plain prompts | all | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| feasibility | feasibility | candidate | 40 | plain prompts | labelled | 1 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9 |
| solo | solo | evaluation | -40 | A | all | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | -40 | A | labelled | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | -40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | -40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | -40 | L2 | all | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | evaluation | -40 | L2 | labelled | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | demo | -40 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | -40 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | -40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | -40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | -40 | L2 | all | 1 | 15 | 7 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 7 |
| solo | solo | demo | -40 | L2 | labelled | 1 | 15 | 7 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 7 |
| solo | solo | candidate | -40 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | -40 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | -40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | -40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | -40 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | -40 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | -23 | A | all | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | -23 | A | labelled | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | -23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | -23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | -23 | L2 | all | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | evaluation | -23 | L2 | labelled | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | demo | -23 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | -23 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | -23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | -23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | -23 | L2 | all | 1 | 15 | 8 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 8 |
| solo | solo | demo | -23 | L2 | labelled | 1 | 15 | 8 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 8 |
| solo | solo | candidate | -23 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | -23 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | -23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | -23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | -23 | L2 | all | 1 | 15 | 14 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 14 |
| solo | solo | candidate | -23 | L2 | labelled | 1 | 15 | 14 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 14 |
| solo | solo | evaluation | 0 | A | all | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | 0 | A | labelled | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | 0 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 0 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 0 | L2 | all | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | evaluation | 0 | L2 | labelled | 1 | 15 | 0 | 15 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| solo | solo | demo | 0 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | 0 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | demo | 0 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 0 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 0 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | demo | 0 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 0 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | 0 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | 0 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 0 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 0 | L2 | all | 1 | 15 | 14 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 14 |
| solo | solo | candidate | 0 | L2 | labelled | 1 | 15 | 14 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 14 |
| solo | solo | evaluation | 23 | A | all | 1 | 16 | 0 | 0 | 1 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 23 | A | labelled | 1 | 16 | 0 | 0 | 1 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 23 | L2 | all | 1 | 15 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 23 | L2 | labelled | 1 | 15 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | demo | 23 | A | all | 1 | 16 | 0 | 1 | 0 | 0 | 15 | 0 | 0 | 0 | 1 |
| solo | solo | demo | 23 | A | labelled | 1 | 16 | 0 | 1 | 0 | 0 | 15 | 0 | 0 | 0 | 1 |
| solo | solo | demo | 23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 23 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | demo | 23 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 23 | A | all | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | 23 | A | labelled | 1 | 16 | 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| solo | solo | candidate | 23 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 23 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 23 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 23 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | evaluation | 40 | A | all | 1 | 16 | 0 | 0 | 1 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 40 | A | labelled | 1 | 16 | 0 | 0 | 1 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | evaluation | 40 | L2 | all | 1 | 15 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | evaluation | 40 | L2 | labelled | 1 | 15 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 0 | 0 |
| solo | solo | demo | 40 | A | all | 1 | 16 | 0 | 1 | 0 | 0 | 15 | 0 | 0 | 0 | 1 |
| solo | solo | demo | 40 | A | labelled | 1 | 16 | 0 | 1 | 0 | 0 | 15 | 0 | 0 | 0 | 1 |
| solo | solo | demo | 40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | demo | 40 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | demo | 40 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 40 | A | all | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 40 | A | labelled | 1 | 16 | 0 | 15 | 0 | 0 | 1 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 40 | B | all | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 40 | B | labelled | 1 | 15 | 0 | 0 | 11 | 0 | 4 | 0 | 0 | 0 | 11 |
| solo | solo | candidate | 40 | L2 | all | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
| solo | solo | candidate | 40 | L2 | labelled | 1 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 |
