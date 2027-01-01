# Solo baseline and three-laptop LAN reference

The old model replay reproduced all **84/84** stored solo outlier scores. The largest absolute
difference was **0**. The three-laptop LAN replay reproduced all **45/45** stored scores
with the demo model, also with a largest difference of **0**.

| Solo role | Named sessions | Stored (old model) | Rescored (demo model) |
|---|---:|---|---|
| A | 16 | 16 A | 16 A |
| B | 15 | 11 B, 4 undecided | 11 B, 4 undecided |
| L2 | 15 | 15 benign | 15 benign |

C, OpenCode and plain prompts each have **no solo baseline**.
The counts above cover named processes for the three anchored roles.

## Payload per captured packet

Up is client to server. Down is server to client. Shares count captured packets
with positive TCP payload, and the numerator is strictly above 1,448 bytes.

| Group | Direction | n | Median bytes | P90 bytes | Max bytes | Share above 1,448 |
|---|---|---:|---:|---:|---:|---:|
| Solo A | up | 66 | 216 | 216 | 509 | 0.00% |
| Solo A | down | 79 | 1 | 483 | 485 | 0.00% |
| Solo B | up | 30 | 244 | 1460 | 1460 | 33.33% |
| Solo B | down | 71 | 1 | 1460 | 1460 | 14.08% |
| Solo L2 | up | 44 | 170.5 | 216 | 216 | 0.00% |
| Solo L2 | down | 68 | 1 | 487 | 487 | 0.00% |
| LAN gateway | up | 2639 | 115 | 1400 | 1400 | 0.00% |
| LAN gateway | down | 4689 | 1460 | 2920 | 36500 | 71.29% |
| LAN remote device 1 | up | 14 | 221 | 221 | 509 | 0.00% |
| LAN remote device 1 | down | 26 | 106.5 | 482.5 | 483 | 0.00% |
| LAN remote device 2 | up | 81 | 1460 | 5840 | 27740 | 90.12% |
| LAN remote device 2 | down | 16099 | 227 | 231 | 1460 | 0.06% |

These are lengths in the capture. The LAN reference contains records above the threshold.

## Directional bursts

A change in direction or a gap of at least 0.25 seconds starts a burst.

| Group | Sessions | Bursts/session median | Packets/burst median · mean | Up bytes median · mean | Down bytes median · mean |
|---|---:|---:|---:|---:|---:|
| Solo A | 16 | 7 | 1 · 1.29464 | 351 · 396.333 | 1 · 208.291 |
| Solo B | 15 | 5 | 1 · 1.42254 | 1921 · 1921 | 1 · 303.639 |
| Solo L2 | 15 | 6 | 1 · 1.24444 | 341 · 341 | 1 · 158.088 |
| LAN gateway | 35 | 29 | 1 · 3.77343 | 167 · 1387.85 | 1460 · 9847.58 |
| LAN remote device 1 | 5 | 7 | 1 · 1.21212 | 356 · 409.429 | 106.5 · 231.231 |
| LAN remote device 2 | 5 | 6 | 23 · 577.857 | 5127 · 21877 | 116506 · 211375 |

The JSON also holds per-session medians and each model feature's solo median and IQR.

## Commands

Use the project Python environment with the package installed or with `src` on `PYTHONPATH`.

```text
python scripts/docker_demo_compare.py solo --data DATA --out results/docker-demo/solo-baseline.json
python scripts/docker_demo_compare.py score --pcap-dir SOLO_CAPTURE_SET --proclog PROCLOG --model MODEL --gateway-id solo-gateway --out SCORES.csv
python scripts/docker_demo_compare.py diff WINDOWS.csv LINUX.csv
python scripts/docker_demo_compare.py compare --recording RECORDING --solo results/docker-demo/solo-baseline.json --model MODEL --out REPORT
```

For cross-platform scoring, provide the same set of processed solo captures on both hosts.
`--pcap FILE ...` accepts explicit paths. The score CSV includes full-precision probabilities.
The diff checks session IDs, decisions, features and the absolute outlier-score tolerance of `1e-9`.

For the Docker comparison, add `--time-range DEVICE START_UNIX END_UNIX` for each client
with known boundaries. The report includes overlapping windows in totals and shows boundary
windows separately. Use `--both` to request a lifetime replay when only one sampler left tagged records.

The Docker comparison writes `summary.md`, `verdicts.csv`, `statistics.csv` and `feature_shifts.csv`.
