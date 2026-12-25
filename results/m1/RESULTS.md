# Stage M1 — Short-connection attribution

## What runs by default

The lifetime attribution measured here is **not** the default. `ANCHORGATE_ATTRIBUTION` selects it (values and behaviour in [API.md](../../docs/API.md), Attribution).

| Where | Default | Why |
|---|---|---|
| Live demo: `demo-start`, `demo-solo`, `demo-device` (Windows and sh), teammate kits | `legacy` | The demo model was trained on, and demonstrated with, this attribution |
| Break-glass recording and replay | `legacy`; the manifest stores it, and packages without the key replay as `legacy` | A replay must rebuild the recorded features |
| `extract`, `detect`, `serve`, `collect`, `scripts/p4_extract.py`, `scripts/p6_*` | `legacy` | Same pool features as training |
| Test 2 | record `both`, score `legacy` and `lifetime` | [EVALUATION.md](../../docs/EVALUATION.md) section 2.2 |

The measured alternative to this setting, scoring only flows to AI endpoints, was dropped; see [AI_FLOW_RULE.md](AI_FLOW_RULE.md). No destination-keyed exclusion exists in either mode.

**The 90% gate failed.** The old logger attributed 0 of 7 B uploads in the BEFORE run. In the AFTER run, the old logger attributed 1 of 6. Offline re-scoring with the two-second tolerance attributed 4 of 6 from the burst logger's saved observations, up from 3 of 6 with exact overlap alone. Both re-scored AFTER passes had zero observed wrong owners. The burst logger used 64.63% of one core.

**Class B regressed on the same capture.** With the existing demo model, two B windows moved from `B` to `benign` compared with the old join, including one additional change when the tolerance was applied. The other roles had identical verdicts.

## Attribution modes: checks on this laptop

**`legacy` equals the old commit.** `scripts/m1_legacy_equivalence.py` compares it with `host.py` from `5b45eed` on the three collections, the extra captures, the 10 December recording and both 11 December demo databases: 24,736 flows and 29,230 device packets, 0 differences.

**Rebuild repeats the live demo.** `scripts/m1_rebuild_check.py` rebuilds three stored recordings with the model each was scored with and compares the `legacy` table with the verdicts and outlier scores saved live.

| Recording | Model | Live sessions | Rebuilt | Decision differences | Score differences |
|---|---|---:|---:|---:|---:|
| 10 Dec 22:08 | `p5-lightgbm-demo-1796749444` | 84 | 84 | 0 | 0 |
| 11 Dec 11:06 | `stage-i-hosted-1796921491` | 482 | 482 | 0 | 0 |
| 11 Dec 14:07 | `stage-i-hosted-1796921491` | 45 | 45 | 0 | 0 |

These recordings predate `both` mode, so their `lifetime` tables apply the lifetime join to legacy samples and say nothing about lifetime recording.

**Rebuild from real records of both loggers.** The AFTER capture below ran the old and the new logger side by side. `scripts/m1_rebuild_check.py --paired <copy of data/m1/after>` tags their 409 and 20,273 records as one `both` recording. All 51 windows are built under both attributions. Under `legacy` every verdict equals the one saved for the old logger. Under `lifetime` the roles give the published burst table (B: 3 B, 5 undecided, 3 benign; A, C, L2 and OpenCode as under `legacy`), with one window differing from the saved `scores.json`, which predates the two-second tolerance. The lifetime records here come from the burst experiment's 2 ms sampling, not the shipping 50/100 ms cadence.

**Cost and short connections.** `scripts/m1_mode_cost.py` runs the two loggers for 60 s per mode against a loopback listener: one connection held open and 136 held for 50 ms. CPU is percent of one core, including the Python launcher process. "Seen" is how many of the 136 the sampler recorded with a named owner.

| Mode | `proclog` CPU | device logger CPU | Host seen | Device seen | Device legacy sample gap, median / max |
|---|---:|---:|---|---|---|
| `legacy` | 2.3 | 3.0 | 23/136 | 6/136 | 1.04 / 1.07 s |
| `lifetime` | 5.4 | 2.1 | 127/136 | 136/136 | none |
| `both` | 8.3 | 4.8 | legacy 23/136, lifetime 121/136 | legacy 8/136, lifetime 136/136 | 1.03 / 1.06 s |

In `both` mode the device logger stays at a few percent of one core and its legacy samples keep their spacing. The host logger costs the two samplers together, above the 5% of the lifetime default. This is one run of one synthetic load on Windows. Linux, macOS and a second machine on a LAN were not measured, and the recording path through a real gateway has not been rehearsed.

## Windows loopback results

Attributed counts include any wrong owners, which are listed separately. The share column gives the percent with the correct owner. All B upload ports were corroborated by anchors. OpenCode exited successfully in both runs. Ollama read timeouts reduced completed requests in the AFTER mix. The capture contained 29,137 IPv4 frames BEFORE and 37,051 AFTER, with zero reported drops. The maximum captured length in either run was 38 bytes. No IPv6 frames were captured.

| Role | Destination port | BEFORE flows | BEFORE attributed | BEFORE wrong | BEFORE missing | BEFORE share | AFTER flows | AFTER attributed | AFTER wrong | AFTER missing | AFTER share |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 11434 | 15 | 15 | 0 | 0 | 100% | 15 | 15 | 0 | 0 | 100% |
| B | 11434 | 7 | 7 | 0 | 0 | 100% | 6 | 6 | 0 | 0 | 100% |
| B | 18080 | 7 | 0 | 0 | 7 | 0% | 6 | 4 | 0 | 2 | 66.7% |
| C | 11434 | 23 | 23 | 0 | 0 | 100% | 20 | 20 | 0 | 0 | 100% |
| L2 | 11434 | 14 | 14 | 0 | 0 | 100% | 13 | 13 | 0 | 0 | 100% |
| OpenCode | 11434 | 2 | 2 | 0 | 0 | 100% | 2 | 2 | 0 | 0 | 100% |
| **Total** | | **68** | **61** | **0** | **7** | **89.7%** | **62** | **60** | **0** | **2** | **96.8%** |

The old logger running beside the burst logger on the AFTER capture attributed 1 of 6 B uploads (16.7%), missed 5, and attributed all 56 Ollama flows. It had zero wrong owners. All 130 flows across the two captures had verified ground truth.

| Logger | Polls | CPU (% of one core) | Mean gap (ms) | Median gap (ms) | P95 gap (ms) | Mean poll work (ms) | Mean Windows snapshot (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| BEFORE old psutil | 2,319 | 4.03 | 261.45 | 255.41 | 310.54 | 10.83 | — |
| AFTER old psutil | 2,220 | 7.64 | 273.04 | 257.97 | 331.02 | 22.23 | — |
| AFTER Windows burst | 80,848 | 64.63 | 7.49 | 5.58 | 28.90 | 4.88 | 0.97 |

The Windows snapshot timing includes both address families and row filtering. Full poll work also includes process lookup, lifetime bookkeeping and log writes. The burst experiment sleeps 2 ms while active and 25 ms while idle. Given its CPU cost, the lifetime logger uses 50 ms active and 100 ms idle. The burst experiment supplies the AFTER attribution and verdict tables. The shipping cadence is checked in the synthetic run below.

## Model impact on the AFTER capture

Both passes use the same capture and run the same session builder with `stage-i-hosted-candidate.joblib` (bundle `stage-i-hosted-1796921491`). The table counts final verdicts. The re-scored attribution changed two of B's 11 windows from `B` to `benign`, reducing correct B verdicts from 5 to 3 and increasing B windows called benign from 1 to 3.

| Role | Old observer and join | Burst observer and lifetime join |
|---|---|---|
| A | 2 A, 9 undecided | 2 A, 9 undecided |
| B | 5 B, 5 undecided, 1 benign | 3 B, 5 undecided, 3 benign |
| C | 9 C, 2 undecided | 9 C, 2 undecided |
| L2 | 11 benign | 11 benign |
| OpenCode | 7 benign | 7 benign |

## Windows synthetic catch rate

A local TCP client made 50 connections per nominal duration to a loopback TCP listener on 18080. Both default samplers ran beside it. A catch means the sampler recorded the actual client PID and port. This measures TCP owner observation using synthetic connections. It does not exercise LAN transport, HTTP ingestion, or classification.

| Nominal hold (ms) | Median hold (ms) | Device caught | Device wrong | Lifetime host caught | Lifetime host wrong |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.52 | 35/50 (70%) | 0 | 12/50 (24%) | 0 |
| 5 | 5.54 | 39/50 (78%) | 0 | 19/50 (38%) | 0 |
| 20 | 20.52 | 42/50 (84%) | 0 | 21/50 (42%) | 0 |
| 50 | 50.52 | 50/50 (100%) | 0 | 49/50 (98%) | 0 |
| 100 | 100.56 | 50/50 (100%) | 0 | 50/50 (100%) | 0 |

The device sampler used 2.56% of one core with a 30.93 ms median gap. The lifetime host logger used 4.71% of one core with a 61.94 ms median gap. Total process CPU, including the test server and client, was 9.26% of one core.

## Proposal only — Windows TCP events (ETW)

**Not to be built before 5 January 2027.**

Prototype a real-time ETW consumer for Windows kernel TCP connection events. Use the initiating process ID, address family, endpoint tuple, and connect and disconnect times to emit bounded ownership records. Match event and pcap clocks using a measured time offset. Check provider versions, separate connect from accept on loopback, and count any events dropped by ETW. Leave gaps and ambiguous owners unattributed. Keep socket snapshots for connections that predate the trace.

Plan for an administrator-controlled trace session at startup and verify the least privileges needed for the consumer on the target Windows build. A prototype and integration are estimated at two to three engineering days, followed by a lab run to measure drop counts, CPU, wrong owners and the fixed model's verdict changes. The main risks are timestamp alignment, provider differences across Windows versions and lost events under load. GPT-6.2 Sol is sufficient for the prototype. Astra is unnecessary unless investigation uncovers undocumented event semantics that the team cannot resolve with a local proof.

## Reproduce on Windows

Run from the M1 worktree with local Ollama and the installed OpenCode and Wireshark binaries. The output directory for each capture or synthetic run must be new. The old logger and join come from commit `5b45eed`. The model is loaded from the main checkout.

```powershell
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
$M1Python = 'C:\My_projects_1\AIML_Proj\.venv\Scripts\python.exe'
& $M1Python scripts/m1_attribution.py before data/m1/before
& $M1Python scripts/m1_attribution.py score data/m1/before
& $M1Python scripts/m1_attribution.py after data/m1/after
& $M1Python scripts/m1_attribution.py score data/m1/after
& $M1Python scripts/m1_attribution.py synthetic data/m1/device
& $M1Python -m pytest -q
```

For the offline re-score, run only the two `score` commands and append `--stdout-only` to each. This uses the saved captures, logger snapshots and model bundle, and leaves the original score files untouched.

Each mix used a 600-second capture window with A, B, C, L2 and one OpenCode task against local `qwen3:4b`. The scorer builds payload-bearing TCP flows from header lengths and timestamps. Capture is restricted to loopback TCP 11434 and 18080, at 38-byte IPv4 and 58-byte IPv6 snap lengths. Both runs report `anchorgate.__file__` as `C:\Users\PV\.t3\worktrees\AIML_Proj\t3-a547afcd-95a639a378b64ee8\src\anchorgate\__init__.py`.

The lab client PIDs and source ports come from connects observed inside the actual client Python process. Anchor ports independently corroborate completed requests. OpenCode owners come from its process tree's TCP endpoints. That independent observer also polls, so a short OpenCode connection can lack ground truth. The scorer reports flows without a verified owner separately. Ground truth is used only to score coverage and summarize verdicts by role.

## Implementation and verification scope

- `src/anchorgate/proclog.py` and `tcp_observation.py` implement adaptive Windows TCP snapshots and bounded observed lifetimes. `host.py` and `proclog_coverage.py` prefer exact overlap and allow a gap of up to two seconds on either side when there is one distinct owner. The tolerance accounts for capture drift and device clock-offset error. The existing packet parser aggregates by tuple, so reuse entirely missed by the logger inside one aggregate cannot be assessed from ownership records alone.
- `device_logger.py` samples independently of posting. It retains closed sightings until acknowledged and retries failed batches in memory. `linux_tcp.py` filters the Linux tables before resolving newly seen socket inodes and retries unresolved owners with increasing delays. `schemas.py` and `store.py` accept and persist optional lifetime evidence. Linux was verified with fake `/proc` unit tests. Live Linux, macOS and a second device on a LAN were outside this measurement.
- Both loggers record eligible connections already open at startup when the first snapshot resolves their owners. The lifetime begins at the first sighting. Earlier packets can match through overlap of their flow with a sighting, or through the two-second tolerance. The original socket open time is unavailable from a snapshot.
- `scripts/win/collect.ps1`, `demo-start.ps1` and `record-break-glass.ps1` no longer pass `--interval`, so each attribution mode uses its own cadence; in `legacy` that is the 0.25 s they passed before. The interface, lifetime field and design decision are documented in `docs/API.md`, `DATA_SPEC.md`, `DEPLOYMENT.md` and `DECISIONS.md`.

At commit `3696f68`, after the ownership tolerance and Linux retry changes, the full suite reported `180 passed, 1 warning in 27.62s`. The warning is Starlette's existing TestClient deprecation. The original live measurement left zero measurement PIDs and zero loopback sink listeners. The follow-up used only the saved capture and model.
