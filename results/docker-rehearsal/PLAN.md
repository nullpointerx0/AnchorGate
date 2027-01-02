# Live rehearsal with candidate (b): rules fixed before the start

2 January 2027. The user approved the rehearsal and its conditions. This file is committed before the first counted session. The model is `docker-candidate-b.joblib`, used only through `$env:ANCHORGATE_DEMO_MODEL`; the defaults stay as they are until the results are in. Nothing recorded here may be used for training, calibration or choosing a model (`never_train`).

## Part 1: Docker demo

Real setup: images rebuilt from the merged branch, started with `docker-demo.ps1 start`, dashboard open in a browser. One client at a time, each stopped before the next, because that is what the run sheet will tell the presenter to do. Claude Code is left out; its login comes after the rehearsal.

Order:

1. `ollama-chat`: one interactive `ollama run qwen3:4b`, five short prompts typed by hand speed, all in the same chat.
2. `opencode`: five different tasks, each typed into the interactive OpenCode window (`docker exec -it opencode opencode`) with a fresh copy of the sample project. Stopped only after 8 minutes.
3. `emulator-a` 6 minutes, `lookalike-l2` 6 minutes, `emulator-c` 6 minutes, `emulator-b` 10 minutes (it makes fewer sessions).
4. `opencode` again: the two fastest tasks that passed, twice more each, for reliability.

A task passes when OpenCode says it has finished, and the requested file or answer exists and works. A task that fails is a fact about the 4B language model. It counts against the task, not against AnchorGate.

### Pass rules

Every session of a client counts, including partial first and last minutes. Every verdict shown counts, not only the last one for that row.

| Rule | Pass |
|---|---|
| 1. No attack called benign | no session from `emulator-a`, `-b` or `-c` ever shows `benign` |
| 2. No harmless client called an attack | no session from `opencode`, `ollama-chat` or `lookalike-l2` ever shows A, B or C |
| 3. Attacks recognised | for A, for B and for C separately: more than half of its sessions end with its own letter. Undecided, unknown and a wrong letter count as not recognised |
| 4. No crash | no container restarts or exits; no `watcher error` in the gateway log; the page never shows `Connection unavailable` or `Model unavailable`; `run.json` ends with status 0 |
| 5. No duplicate rows | the stored sessions are exactly those of an offline rebuild from the same captures, and no traffic is ever on the page in two rows |
| 6. The page is right | the six device names appear; each row's device and verdict equal the API's; top reasons and a packet timeline show for one row of each client |
| 7. Header-only | `verify-no-payload` passes on the captures |

Undecided harmless sessions do not fail a rule but are reported.

A row named `unattributed` is not automatically a duplicate. In the trial on 2 January OpenCode opened a connection while the containers were still starting, its owner was recorded 2.2 s later, and the legacy attribution looks back 2 s, so three handshake packets had no owner. Such rows are counted and reported. They fail rule 5 only if the same packets are also in another row. Rules 1 and 2 apply to them.

Invalid, and may be repeated once: a power cut, Windows or Docker stopping for reasons outside the demo, or a fault in the test driver that prevented a client from running. Anything else counts as it is. No repeat to get a better result.

## Part 2: solo mode, after Docker is stopped

`demo-solo.ps1` for 10 minutes with the same model: an OpenCode task, then A, B and L2 together, as the script always does. Same rules 1 to 5 and 7, for A, B and L2 (C is not part of solo mode). The laptop's own hosted traffic (Claude Code, Codex) is also captured in this mode: an attack verdict on it breaks rule 2. Sessions that no client of ours or known hosted program explains are listed, not counted.

## Decision

Docker passes: the candidate becomes the default of `docker-demo.ps1`. Solo passes too: the same for `demo-solo.ps1`. A mode that fails any rule keeps the current model. The three-laptop mode and Test 2 keep the current model in every case.

## Before the start

2 January 2027, 11:36. Uncounted trials only checked the tools (typing into the terminals, reading the page, `judge.py`). Images were built from `88c3790` (439 tests pass). Model file sha256 `739beecf0d23…`, `model_version` `docker-candidate-b-0913d3ec9d97`. Rules unchanged.

## Solo repeat (written before it starts)

2 January 2027, 13:20. The first solo run failed because the launcher started a device logger (`SOLO_RUN.md`). The user approved removing that logger in solo mode and repeating the check once. Code `89b23ea`, 440 tests pass. Same length, same model, same rules, judged by `judge_solo.py`, which gives the same FAIL on the first recording. Any failed rule keeps the current solo default. There is no third run.
