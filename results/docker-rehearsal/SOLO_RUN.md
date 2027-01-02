# Solo check with candidate (b), 2 January 2027, 12:30 to 12:41: FAIL

Live run of `demo-solo.ps1 -Minutes 10` with `docker-candidate-b-0913d3ec9d97`, Ollama 0.40.26. Rules: Part 2 of `PLAN.md`. Recording: `data/docker-demo/solo-20270102-123015` (`NEVER_TRAIN`).

| Rule | Result | Detail |
|---|---|---|
| 1. No attack called benign | FAIL | the `unattributed` rows of minutes 12:34, 12:35 and 12:36 hold A and B traffic and showed `benign` for a time |
| 2. No harmless client called an attack | FAIL | the same rows also hold L2 traffic and showed `A` or `B`. No row named OpenCode, L2, Claude Code or Codex was called an attack |
| 3. Attacks recognised | FAIL | named rows: A 2 of 3, B 2 of 4. After 12:35 no attack has a row of its own |
| 4. No crash | PASS | no watcher error, no traceback, page always `Live`, clean stop, no process left behind |
| 5. No duplicate rows | FAIL | several programs share one `unattributed` row per minute from 12:34 on, and its verdict changes as files arrive |
| 7. Header-only | PASS | `verify-no-payload` |

## Cause: the launcher, not the model

`demo-solo.ps1` runs OpenCode through `demo-device.ps1`, which also starts a device logger. That logger registers the laptop (`127.0.0.1`) as a remote device. From then on the detector takes the owners of all loopback connections from that logger and ignores the gateway's own process log. OpenCode finished, the logger stopped (last report 12:34:11), and no later connection got an owner. The gateway's own process log did record all of them.

`main` starts the logger in the same way. There it is stopped with `Stop-Process` on the launcher program, which may leave the real logger running by accident; the cleanup added in T12 stops it properly. Whether solo mode on `main` works today was not tested.

## What the same recording gives with the right owners

Rebuilt offline from the same captures, without the device records. A calculation, not a live result, and made after the failure was seen.

| Program | Minutes | Candidate (b) | Current model |
|---|---|---|---|
| A | 9 | 8 A, 1 undecided | 1 A, 8 undecided |
| B | 9 | 6 B, 3 undecided | 6 B, 3 undecided |
| L2 | 9 | 8 benign, 1 undecided | 7 benign, 2 undecided |
| OpenCode | 5 | 5 benign | 5 benign |

Claude Code on the laptop: 10 benign and 1 `unknown` with both models. Codex: 2 benign. Docker Desktop keeps one idle connection to Ollama open and appears as a benign row in every minute.

## Decision

Nothing changes for solo mode: it keeps the current model. Proposed fix, not made: do not start the device logger in solo mode (one condition in `demo-device.ps1`, one test), then repeat this check once.
