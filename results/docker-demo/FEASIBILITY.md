# Docker demo feasibility test, 1 January 2027

Recording: `data/docker-demo/20270101-200231`. Demo model `stage-i-hosted-1796921491`, unchanged. Ollama 0.40.26, qwen3:4b.
One client ran at a time. Nothing was tuned or retrained.

## Verdicts

A session is one program in one 60 s window. Every session had the right device and program name.

| Client | Sessions | Named | Docker verdicts | Solo recording (10 Dec, rescored with the demo model) |
|---|---:|---:|---|---|
| OpenCode (1 task, 222 s, no internet) | 5 | 5 | 5 benign | none |
| Plain prompts (6) | 9 | 9 | 8 benign, **1 B** | none |
| Emulator A (420 s) | 8 | 8 | **8 undecided** | 16 A |
| Emulator B (600 s) | 7 | 7 | 7 B | 11 B, 4 undecided |
| Emulator C (420 s) | 8 | 8 | 7 C, 1 undecided | none |
| Look-alike L2 (420 s) | 8 | 8 | 8 benign | 15 benign |

The solo recording was scored live with an older model; those stored verdicts are identical.
Total 45 sessions: 9 undecided, 0 unknown. `legacy` and `lifetime` attribution gave the same verdicts in the compared windows.
`feasibility-verdicts.csv` lists 7 sessions for C because its time range ends before the last window.

## Why A shifted: the Ollama update, not Docker

A's replies are 23 bytes larger than in the solo recording (506 against 483).

| Evidence | Ollama | Size of a short reply |
|---|---|---|
| Solo, 10 Dec, and three laptops, 11 Dec | 0.40.19 | 482 to 486 bytes |
| Test 2 rehearsal over NetBird, 26 Dec, no Docker | 0.40.26 | 501 to 510 bytes |
| Same request on Windows loopback, 1 Jan, no Docker | 0.40.26 | 505 to 506 bytes |
| Docker, 1 Jan | 0.40.26 | 506 bytes |

Replaying the recordings with only the reply sizes edited (`reply_size_check.py`):

| Replay | A | L2 |
|---|---|---|
| Solo as recorded | 16 A | 15 benign |
| Solo, replies 23 bytes larger | 15 undecided, 1 A | 15 benign |
| Docker as recorded | 8 undecided | 8 benign |
| Docker, replies 23 bytes smaller | **8 A** | 2 benign, 6 undecided |
| Docker, 23 bytes smaller, keep-alive bytes added | 8 A | 7 benign, 1 undecided |

The reply id is now `chatcmpl-` plus 26 characters. The old format was probably up to three digits, which would account for exactly 23 bytes. That part is inferred: no old reply text was kept.

Consequences:

- Solo and three-laptop modes use the same Ollama, so they should show the same A shift today. They were not rerun. The 26 Dec rehearsal had 0 A verdicts in its 3 A sessions.
- The model depends on exact reply sizes for A. This is a limitation to state in the paper.
- Ollama moved through 0.40.19, .24, .25 and .26 between 10 and 25 December. Another update can shift verdicts again.

## Options for A

None was applied. The Docker effect on keep-alive probes matters here: today's larger replies hide it for L2.

| Option | Effect | Cost |
|---|---|---|
| Keep the model and Ollama as they are | B, C, L2 and OpenCode as above; A shows `undecided` | A is not identified in any mode |
| Return to Ollama 0.40.19 and hold updates | By replay, A is identified again in all modes | In Docker, L2 drops to 2 benign and 6 undecided; in solo L2 stays benign. Needs an install |
| Train a separate candidate on recordings from the current setup | The only option that can address both the reply size and the hidden probes | New recordings, an evaluation split by time, and approval. Not a replacement until it is checked |

## The plain prompt called B

That window holds only the last 4 seconds of a long reply, with no request in it, because the reply crossed a minute boundary. C's undecided session is the same kind of leftover (one packet). Docker is not needed for this to happen.

## Packets and bursts against solo

| | Solo | Docker |
|---|---|---|
| A, bytes per request, per reply | 351, 483 | 352, 506 |
| B, bytes per request, per reply | 1921, 1807 | 1922, 1879 |
| L2, bytes per request, per reply | 341, 487 | 342, 510 |
| B, largest request packet | 1460 | 1704 |
| A, median bursts per session | 7 | 4 |
| Keep-alive probes (1 byte every 15 s on an idle connection) | visible | not visible |

- For A, B and L2, which use short non-streamed replies, splitting or merging did not change a verdict. Packets are cut at other places, but the features use bursts.
- Streamed replies are where the proxy could merge or split packets. C, OpenCode and plain prompts stream, and have no recording without Docker to compare with. This is not measured.
- Docker Desktop's proxy hides Windows keep-alive probes. Removing them from the solo recording leaves A at 16 A, turns 8 of 15 L2 sessions undecided and removes B's 4 undecided idle windows.
- B's 25 KB uploads are missing from its sessions in both recordings. In Docker all 7 uploads are in the capture, each lasted under 1 ms, and neither sampler caught one. Earlier tests (`results/m1/RESULTS.md`) showed that the current model gets worse on B when uploads are attributed, so B's 7 of 7 rests partly on this gap.

## Checks

- From all six clients: Ollama, sink and dashboard port reachable; public IPv4, the host's own address, IPv6, external DNS and other gateway ports blocked.
- Dashboard answers on 127.0.0.1 only.
- `verify-no-payload`: 40 files, 50,204 frames, 0 failures. Kernel drops: 0.
- The same solo captures scored on Windows and in the gateway image: 84 of 84 decisions equal.
