# Frozen models on the overnight recording

| cohort | cycle | model | shift | client | scope | runs | sessions | benign | A | B | C | undecided | unknown | attack_as_benign | benign_as_attack | right |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| train | cycle-01 | evaluation | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 1 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 1 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-01 | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-01 | evaluation | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-01 | evaluation | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-01 | evaluation | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | L2 | all | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | L2 | labelled | 1 | 10 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | evaluation | 0 | OpenCode | all | 1 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| train | cycle-01 | evaluation | 0 | OpenCode | labelled | 1 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| train | cycle-01 | evaluation | 0 | plain prompts | all | 1 | 21 | 18 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 18 |
| train | cycle-01 | evaluation | 0 | plain prompts | labelled | 1 | 21 | 18 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 18 |
| train | cycle-01 | demo | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 1 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 1 | 10 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-01 | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-01 | demo | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-01 | demo | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-01 | demo | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | L2 | all | 1 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| train | cycle-01 | demo | 0 | L2 | labelled | 1 | 10 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 10 |
| train | cycle-01 | demo | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-01 | demo | 0 | OpenCode | all | 1 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| train | cycle-01 | demo | 0 | OpenCode | labelled | 1 | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| train | cycle-01 | demo | 0 | plain prompts | all | 1 | 21 | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 21 |
| train | cycle-01 | demo | 0 | plain prompts | labelled | 1 | 21 | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 21 |
| train | cycle-02 | evaluation | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-02 | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-02 | evaluation | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | evaluation | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | evaluation | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | evaluation | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 | 0 |
| train | cycle-02 | evaluation | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 2 | 0 |
| train | cycle-02 | evaluation | 0 | OpenCode | all | 1 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 14 |
| train | cycle-02 | evaluation | 0 | OpenCode | labelled | 1 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 14 |
| train | cycle-02 | evaluation | 0 | plain prompts | all | 1 | 19 | 15 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 15 |
| train | cycle-02 | evaluation | 0 | plain prompts | labelled | 1 | 19 | 15 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 15 |
| train | cycle-02 | demo | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-02 | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| train | cycle-02 | demo | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | demo | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | demo | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | demo | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| train | cycle-02 | demo | 0 | L3 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | L3 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| train | cycle-02 | demo | 0 | OpenCode | all | 1 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 14 |
| train | cycle-02 | demo | 0 | OpenCode | labelled | 1 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 14 |
| train | cycle-02 | demo | 0 | plain prompts | all | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| train | cycle-02 | demo | 0 | plain prompts | labelled | 1 | 19 | 19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| calibration | cycle-03 | evaluation | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| calibration | cycle-03 | evaluation | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| calibration | cycle-03 | evaluation | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | evaluation | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | evaluation | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | L2 | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | L2 | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | evaluation | 0 | L3 | all | 1 | 3 | 0 | 0 | 0 | 2 | 1 | 0 | 0 | 2 | 0 |
| calibration | cycle-03 | evaluation | 0 | L3 | labelled | 1 | 3 | 0 | 0 | 0 | 2 | 1 | 0 | 0 | 2 | 0 |
| calibration | cycle-03 | evaluation | 0 | OpenCode | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | evaluation | 0 | OpenCode | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | evaluation | 0 | plain prompts | all | 1 | 18 | 16 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 16 |
| calibration | cycle-03 | evaluation | 0 | plain prompts | labelled | 1 | 18 | 16 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 16 |
| calibration | cycle-03 | demo | 0 | A | all | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | A | labelled | 1 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | B | all | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| calibration | cycle-03 | demo | 0 | B | labelled | 1 | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 7 |
| calibration | cycle-03 | demo | 0 | C | all | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | C | labelled | 1 | 11 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | L1 | all | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | L1 | labelled | 1 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | L2 | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | L2 | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | L3 | all | 1 | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | L3 | labelled | 1 | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| calibration | cycle-03 | demo | 0 | OpenCode | all | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | OpenCode | labelled | 1 | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| calibration | cycle-03 | demo | 0 | plain prompts | all | 1 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 |
| calibration | cycle-03 | demo | 0 | plain prompts | labelled | 1 | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 |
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

Counts include partial windows. Sessions from a common run are related.
