# Handoff

## Branch `docker-demo`: one-laptop Docker demo

- Agent: Claude Code (orchestrator). Date: 2 Jan 2027, 05:55.
- The full, current handoff is `C:\My_projects_1\AIML_Proj\.ai\handoff.md` in the main checkout, with `.ai/board.md` and `.ai/log/`. Read that first. This section is only the summary for this branch.
- Goal: run the live demo on one laptop, then record 8 hours overnight, test the current models on it and train a candidate demo model for the user to judge.
- What changed and why: T1 to T9 are merged (gateway and client containers, Ollama hold, recorder, candidate script, opt-in Claude container). The recorder now retries brief Docker and file errors, because one of them could have ended the night or lost a cycle.
- Files touched last: `results/docker-candidate/`.
- State: recording done, current models scored, candidate (b) tested once and not installed (`results/docker-candidate/SUMMARY.md`).
- Open issues: real Claude login pending (user); wording corrections from T10 (`results/split-overlap/RESULTS.md`) wait for the user; a late connection can appear twice on the live dashboard, once as `unknown`.
- Next step: the user decides on the candidate. Do not rerun `check` or train against cycles 4 and 5.

The rest of this file is the Stage M handoff.

- Agent: Claude Code (orchestrating Codex and Sonnet subagents); Date: 2026-12-26.
- Goal: Stage M before the 5 Jan 2027 faculty review: upload attribution, NetBird Test 2, unattended overnight run, explainer site.
- State: M1 to M4 are merged into local main in that order. The NetBird firewall fix is merged on top. All 312 tests pass (one timing-sensitive test needed a rerun, see Open issues). Never push. Demo model and thresholds unchanged (data/models/stage-i-hosted-candidate.joblib).

## What changed and why

- **M1 attribution** (`7228950`). `ANCHORGATE_ATTRIBUTION` = `legacy` (default: demo, kits, replay), `lifetime` (new 50/100 ms polling with connection lifetimes) or `both` (records each sampler, live join uses legacy). The AI-endpoint filter was measured and dropped: it changed 9 hosted Claude and 4 ordinary benign sessions, limit 2. Cite `results/m1/FILTER_COMPARISON.md`. The 90% target for B uploads was missed: 4 of 6 with an experimental logger at 65% of a core. The default (about 5%) was only measured on synthetic connections: the host logger catches 24% at 1.5 ms and 98% at 50 ms. ETW is a proposal in `results/m1/RESULTS.md`; do not build it before 5 Jan.
- **M2 NetBird** (`137a9a5`). Opt-in guard for one NetBird peer, header-only RAW capture of that peer, firewall rules for one /32. Recordings live in `data/collection/test2-netbird/`; training refuses them.
- **Firewall fix** (`18de566`, by a Codex subagent). The first real `demo-firewall-on.ps1 -PeerIP` run failed and rolled back: Windows rejects `::/0` in these address lists. The block rules now use `::-ffff:...:ffff`, and `Test-FirewallAddressScope` compares address sets by meaning and fails closed. Ports and interface names stay literal. The mock firewall now rejects `::/0` as Windows does.
- **M3 overnight Test 2** (`fe3f3c6`). `scripts/win/run-test2.ps1` on the laptop, `scripts/test2-schedule.sh` on nebula (systemd user timer, no root). Records `both`, scores `legacy` and `lifetime`. All commands: `docs/TEST2.md`.
- **M4 explainer** (`9623d3c`). `.\scripts\win\explainer.ps1`, http://127.0.0.1:8090/. Separate from the dashboard.

## Open issues

- `test_dry_run_through_real_start_stop_restarts_and_rebuild` squeezes a night into 34 seconds. When the laptop is slow (seen on battery at 29%), startup uses most of the window, the later injected faults miss it and the test fails. Rerun it alone on mains power. Not caused by the firewall fix; the window should be made to wait for startup.
- No live rehearsal yet: real dumpcap on wt0, the fixed firewall rules on the real system, the nebula timer and B upload attribution over NetBird are untested.
- Better attribution makes the current model worse on B (what-if: 27 to 15 called B, 2 to 11 called benign). Expect it in Test 2's lifetime column. The proper fix is a retrain, not started.
- The model used in `results/m1` is the demo model; the paper's main tables in `results/p6` use the earlier baseline. Do not mix their numbers.
- OpenCode is not on nebula, so L1 and L3 are the benign stand-ins there.
- Paper correction from Stage L: full 23-feature model's top-label false-alarm rate is 0.7% (2/275), final-decision rate 0.4% (1/275).

## Rules from the user

- Codex subagents use GPT 6.2 Sol; if Codex is limited, a Sonnet subagent. Ask before Astra or higher.
- Nebula: only `/home/kpv/AIML_Proj-p5a` and the user scheduler; never Docker, containers (`seatl-*`) or system settings. Tailscale is control only.
- Do not remove `data/agentwork` or other worktrees under `data/`. Leave untracked `docs/design/` alone.

## Next step

The user reruns `demo-firewall-on.ps1` (elevated) and sends the output. Then the rehearsal (docs/TEST2.md A2 and A3), then the night timer (A4). Evaluating Test 2 is the next stage and waits for the user.
