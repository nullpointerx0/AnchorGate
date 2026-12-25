# Test 2 overnight: one NetBird device, unattended

| Machine | Role | Address |
|---|---|---|
| Laptop | gateway, `C:\My_projects_1\AIML_Proj` | NetBird `100.115.172.237` |
| nebula | device, `/home/kpv/AIML_Proj-p5a` | NetBird `100.115.68.150` (Tailscale `100.90.90.1`, control only) |

Only the two firewall commands need admin. Nothing on nebula needs root. Nothing at night needs Tailscale. **A failed or skipped rehearsal means the overnight run cannot be trusted.**

## A) Before leaving home

Laptop: plugged in, never sleep, lid open, Windows Update paused for the night, NetBird connected, Ollama running with "Expose to network". All PowerShell blocks start in `C:\My_projects_1\AIML_Proj`.

**1. Update nebula** (after this stage is merged into main):

```powershell
cd C:\My_projects_1\AIML_Proj
git bundle create data\p5-demo.bundle main
scp data\p5-demo.bundle kpv@100.90.90.1:/home/kpv/AIML_Proj-p5a/data/p5-demo.bundle
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && git status --short"
```

The last command must print nothing. Then update and verify (no `pip install`: dependencies are unchanged and the install is editable):

```powershell
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && git fetch data/p5-demo.bundle main && git merge-base --is-ancestor HEAD FETCH_HEAD && git checkout --detach FETCH_HEAD && git log -1 --oneline"
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && .venv/bin/python -c 'import anchorgate.cli, anchorgate.device_logger, anchorgate.lab.clients; print(anchorgate.__file__)' && .venv/bin/anchorgate device-logger --help | grep -c poll-interval"
ssh kpv@100.90.90.1 "command -v opencode || echo 'OpenCode absent: L1/L3 are the stand-ins'"
```

The log line must match `git log -1 --oneline` on the laptop, and the path must be under `/home/kpv/AIML_Proj-p5a/src`. If the first command prints no log line, stop: nebula has commits that main does not.

**2. Firewall on** (elevated PowerShell):

```powershell
cd C:\My_projects_1\AIML_Proj
.\scripts\win\demo-firewall-on.ps1 -PeerIP '100.115.68.150/32'
```

**3. Rehearsal** (about 16 minutes: 5 to the start, a 10-minute window, then checks). Regular PowerShell, one window:

```powershell
cd C:\My_projects_1\AIML_Proj
$start = (Get-Date).AddMinutes(5).ToString("yyyy-MM-ddTHH:mm:00zzz")
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh install --gateway 100.115.172.237 --start $start --hours 0.17"
.\scripts\win\run-test2.ps1 -StartAt $start -Hours 0.17 -PeerIP 100.115.68.150
```

Run the last line only if nebula printed `TIMER SET`. `-Hours 0.17` is the shortest rehearsal that gives every role a full 60 s window.

**Pass only if all of these hold.** Laptop, `data\collection\test2-netbird\STATUS.md`:

| Line | Must show |
|---|---|
| Title | `Test 2 · OK` |
| Nebula last seen | a time in the window |
| By role | A, B, C, L1, L2, L3, each with at least 1 run and 1 session |
| B upload flows with a program | more than 0 (note it next to `Upload flows (port 18080)`) |
| Original and Sanitized payload check | `PASS` |
| Raw directory empty, Live and Final DB integrity, Clean stop | `PASS` |
| Run processes left | `0` |

Nebula:

```powershell
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh logs"
ssh kpv@100.90.90.1 "pgrep -af 'AIML_Proj-p5a/[.]venv' || echo 'no Test 2 processes'"
```

The title is `Test 2 device · FINISHED`, `Window id` equals the laptop's, the `CPU` line is a few percent of one core (investigate above 10%), and no processes are left.

**4. Night run.** Set `$start` once, with the `+05:30` offset:

```powershell
cd C:\My_projects_1\AIML_Proj
$start = "2026-12-26T23:30:00+05:30"
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh install --gateway 100.115.172.237 --start $start --hours 4"
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh show"
.\scripts\win\run-test2.ps1 -StartAt $start -Hours 4 -PeerIP 100.115.68.150
```

`show` must say `timer: waiting`. Leave the laptop window open. If the laptop will be shut or carried with the lid closed, run the last line after arriving instead. The nebula timer survives logout; `--replace` overwrites a waiting one.

## B) After arriving

No admin needed. In a second PowerShell window:

```powershell
cd C:\My_projects_1\AIML_Proj
netbird status
$start = "2026-12-26T23:30:00+05:30"
.\scripts\win\run-test2.ps1 -StartAt $start -Hours 4 -PeerIP 100.115.68.150 -CheckOnly
```

Expect `PREFLIGHT PASSED` and gateway `100.115.172.237` in the printed `Nebula timer` line. A new Wi-Fi network does not change the NetBird address. If the check says `Firewall:` (the adapter was recreated under another name), run `demo-firewall-off.ps1 -NetBird` then step A2, elevated. If the runner is not already waiting, start it now with the same command without `-CheckOnly`. A second runner refuses to start while one is waiting.

## C) Morning

```powershell
cd C:\My_projects_1\AIML_Proj
Get-Content data\collection\test2-netbird\STATUS.md
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh logs"
```

Copy nebula's run (anchors, `runs.jsonl`, clock offsets, events) into the laptop's run directory:

```powershell
$run = (Get-Content data\collection\test2-netbird\status.json -Raw | ConvertFrom-Json).run_directory
$device = ssh kpv@100.90.90.1 "ls -d /home/kpv/AIML_Proj-p5a/data/collection/test2-netbird/*-device-* | tail -1"
scp -r "kpv@100.90.90.1:$device" "$run\nebula"
(Get-Content "$run\nebula\summary.json" -Raw | ConvertFrom-Json).window_id
(Get-Content data\collection\test2-netbird\status.json -Raw | ConvertFrom-Json).window_id
ssh kpv@100.90.90.1 "cd /home/kpv/AIML_Proj-p5a && sh scripts/test2-schedule.sh cancel"
```

The two window ids must be equal. `cancel` removes the unit files and keeps the recordings. Then, elevated: `.\scripts\win\demo-firewall-off.ps1 -NetBird`.

**Success:** the laptop says `OK` (or `OK WITH GAPS`, with every gap listed and understood), the gates in step A3 hold, and nebula says `FINISHED`. Planned for 4 hours: **115 runs, 19 to 20 per role, 57 to 60 full 60 s windows per role**, never more than two programs using the model at once. `full` in STATUS counts only sessions that lie between a run's first request and last reply, so it is a lower bound, and short rehearsal runs can show 0. `runs.jsonl` on nebula has each process's own start and end. A rehearsal plans 6 to 7 runs.

- Roles: A, B, C are the emulators; L1, L2, L3 are benign look-alikes. OpenCode is not installed, so L1 and L3 are the benign stand-ins. They send every 40 to 50 s here, faster than the normal scheduler's 120 to 600 s, so say so when reporting.
- At start, nebula's runner makes one readiness probe to Ollama and the sink. It appears as a flow from the runner itself.
- This collection is for evaluation only. Keep rehearsal recordings, and leave them out of results.

## D) If something fails

| What you see | What to do |
|---|---|
| `A demo is active or stale` | `.\scripts\win\demo-stop.ps1`, then retry |
| `data/pcap/raw is not empty` | Move the files to another folder (do not delete them), then retry |
| `Firewall:` | Elevated: `demo-firewall-off.ps1 -NetBird`, then step A2 |
| `NetBird:` or `WAITING FOR GATEWAY` | Check `netbird status`; reconnect. The runner retries and can start late |
| `Ollama:` | Start Ollama with "Expose to network"; `qwen3:4b` must be installed |
| `NO TRAFFIC` | Read nebula's `logs`; check NetBird on both and the firewall; repeat the rehearsal |
| Nebula `NO WORKLOAD RAN` or `gateway unreachable` | The laptop was not running or not reachable; read the times in its events |
| Laptop rebooted or window closed | `demo-stop.ps1`, then `run-test2.ps1` again with the **same ISO `$start`**, even if past. Nebula keeps running |
| You want to stop early | Press Ctrl+C once and wait. On nebula: `sh scripts/test2-schedule.sh cancel` |
| `B upload flows with a program` is 0 | The known upload attribution gap. The rehearsal has not passed |

A dead capture, sink, process log or server is restarted automatically with new file names; restarts and gaps are listed in STATUS.md and `events-*.log`. Device records wait on nebula while the server is down and are sent again. Each run keeps the original pcaps, `sanitized/` copies, `proclog/`, `demo-live.sqlite` and the rebuilt `sessions.sqlite`.
