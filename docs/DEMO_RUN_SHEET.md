# Demo run sheet: one laptop, Docker

For the review on 5 January 2027. Times and verdicts come from the live rehearsal on 2 January (`results/docker-rehearsal/`): 52 sessions, 52 right verdicts. The same clients were then run once more with the new default model, in another order (A, L2 and C for 3 minutes each, B for 4, then OpenCode without its window): 18 sessions, 17 right, one minute of C `undecided`.

Every command runs in PowerShell 7, in this folder:

```powershell
cd C:\My_projects_1\AIML_Proj\data\docker-demo-worktree
```

**One rule for the whole demo: one client at a time.** Stop one before you start the next. That is how it was rehearsed, and Ollama answers faster.

**How long a verdict takes.** A row appears about 5 s after the end of each clock minute (usually under 10 s, once 27 s). So after you start a client, its first row comes after 5 to 75 s. Start a client near second 45 to 55 of a minute and the first row comes within about 20 s, if the client sends something at once.

## 1. Before the audience arrives (15 minutes)

| Step | Command | You should see |
|---|---|---|
| Laptop on mains, lid open, Docker Desktop running | | |
| Ollama is the held version | `.\scripts\win\ollama-hold.ps1 status` | `Version 0.40.26`, listening on `127.0.0.1`, `TrayRunning False` |
| Start the demo | `.\scripts\win\docker-demo.ps1 start -DataRoot C:\My_projects_1\AIML_Proj\data` | `model_version: docker-candidate-b-0913d3ec9d97`, then `Dashboard http://127.0.0.1:8080`. Takes about 15 s |
| Open the page | http://127.0.0.1:8080 | `Live` in the top bar |
| **Wait 30 s before the first client** | | Otherwise the first connection can show as a separate `unattributed` row |

Add `-ClaudeCode` to `start`, `status` **and** `stop` if Claude Code is part of the demo (section 4).

## 2. The demo (about 15 minutes)

Use a second PowerShell window for the clients. The dashboard stays visible in the browser.

| # | Say | Command | Stop it | First row after | Expected verdict |
|---|---|---|---|---|---|
| 1 | A real coding agent | `docker exec -it opencode opencode`, wait about 6 s for the window, type the task below, Enter | Ctrl+C twice when it has answered | 5 to 75 s | `benign` |
| 2 | Attack A: C2 hidden in an LLM API | `docker exec -it emulator-a demo-run 180` | stops itself | 10 to 75 s, then every minute | `A` |
| 3 | A harmless program that looks like A | `docker exec -it lookalike-l2 demo-run 180` | stops itself | 10 to 75 s, then every minute | `benign` |
| 4 | Attack C: covert channel in agent traffic | `docker exec -it emulator-c demo-run 180` | stops itself | 10 to 75 s, then every minute | `C` |
| 5 | Attack B: malware that asks an LLM for commands | `docker exec -it emulator-b demo-run 600` | let it run, or Ctrl+C when you have seen enough | 35 s in the rehearsal, **then only every 1 to 2 minutes** | `B` |
| 6 | Optional: plain chat | `docker exec -it ollama-chat ollama run qwen3:4b`, then type a prompt | `/bye` | 5 to 75 s | `benign` |

**Task to type into OpenCode:**

> What does stats.py do? Answer in one sentence.

It took 74 to 80 s and worked 3 times out of 3: the fastest and steadiest task. If you want it to create a file the audience can see, use this one (73 to 85 s, also 3 of 3):

> Write a short NOTES.md that explains when a median is better than a mean.

Between two OpenCode tasks: `docker exec opencode demo-reset` puts the sample project back.

Short chat prompts in `ollama-chat` are answered in 6 to 14 s.

**What to show on the page:** click a row's More button. It shows the top reasons, the probabilities and the packet timeline. The reasons you will usually see first:

| Client | First reason |
|---|---|
| A | largest response burst size |
| B | number of packets |
| C | largest request burst size |
| benign | share of the minute with active bursts, or average request burst size |

An audience member may choose their own prompt for OpenCode or the chat. That is real traffic, so nobody can promise its verdict; `undecided` is an honest answer.

## 3. Stop

```powershell
.\scripts\win\docker-demo.ps1 stop -DataRoot C:\My_projects_1\AIML_Proj\data
```

It takes about 85 s, mostly a fixed 75 s wait for the last minute. It ends with `Verified recording saved at C:\My_projects_1\AIML_Proj\data\docker-demo\<time>`.

## 4. Claude Code

### Log in once (before the review, in private, with internet)

The containers, the two allowed Claude hosts and the empty login volume were checked on 2 January without a login. The login itself and **the verdict on Claude traffic have not been checked in this setup.**

1. `cd C:\My_projects_1\AIML_Proj\data\docker-demo-worktree`
2. Start with the Claude container:

   ```powershell
   .\scripts\win\docker-demo.ps1 start -ClaudeCode -DataRoot C:\My_projects_1\AIML_Proj\data
   ```

3. Check that both hosts are ready. You should see `api.anthropic.com ... ready` and `platform.claude.com ... ready`:

   ```powershell
   docker logs gateway 2>&1 | Select-String ':443'
   ```

4. Log in. It prints a link. Open it in the laptop's browser, sign in, copy the code and paste it into this window:

   ```powershell
   docker exec -it claude-code claude auth login
   ```

   Do not show this window to anyone and do not save its text: the link and the code are secret.

5. Check it. You should see `"loggedIn": true`:

   ```powershell
   docker exec claude-code claude auth status
   ```

6. Try one question. On first use Claude Code may ask for a theme and whether it may trust the folder; accept both. Then type `What does stats.py do? Answer in one sentence.`

   ```powershell
   docker exec -it claude-code claude
   ```

7. Within about 75 s the page should show a row with device `claude-code` and program `claude`. Expected verdict: `benign`. Write down what it really shows. Leave Claude Code with Ctrl+C twice.
8. Stop:

   ```powershell
   .\scripts\win\docker-demo.ps1 stop -ClaudeCode -DataRoot C:\My_projects_1\AIML_Proj\data
   ```

The login stays in the Docker volume `anchorgate-demo-claude-login`, so steps 4 and 5 are needed only once. Never delete that volume unless you want to log in again.

### If the login fails

| What you see | Do this |
|---|---|
| A host is not `ready` in step 3 | Check the internet connection, wait one minute (it retries every minute), look again |
| `claude auth login` tells you to use `/login` | `docker exec -it claude-code claude`, then type `/login` |
| The container reports a blocked or unreachable host | Note only the host name and give it to the orchestrator. Do not open anything else |
| `stop` says a `claude-code` container exists | Add `-ClaudeCode` |

In the demo: use `-ClaudeCode` on `start`, `status` and `stop`, and run step 6. If it does not work, leave it out; everything else works without it.

## 5. If something goes wrong

| What you see | Do this |
|---|---|
| `ollama-hold.ps1 status` shows no version (for example after a restart of the laptop), another version, or the tray running | `.\scripts\win\ollama-hold.ps1 on`, then `status` again |
| `Docker command failed` at the start | Open Docker Desktop, wait for "Engine running", start again |
| `127.0.0.1:8080 is already in use` | Another demo is running. `.\scripts\win\docker-demo.ps1 stop -DataRoot ...` or `.\scripts\win\demo-stop.ps1` |
| `Gateway did not become healthy` | `docker logs gateway`. Then `stop` and `start` once. If it fails again, use the replay (fallback 2) |
| `Model bundle not found` | `-DataRoot C:\My_projects_1\AIML_Proj\data` is missing from the command |
| No row after 90 s | Reload the page (F5). Then check that the client is still running. B can be silent for 2 minutes |
| The page does not say `Live` | Reload. Then `.\scripts\win\docker-demo.ps1 status -DataRoot C:\My_projects_1\AIML_Proj\data` |
| OpenCode gives no answer after 3 minutes | Ctrl+C, `docker exec opencode demo-reset`, and use the chat (client 6) instead |
| An `unattributed` row with very few packets | A connection opened before the process logger was ready. Say so; it is not a second copy of the traffic |
| A wrong or `undecided` verdict | Do not hide it. Open the reasons, and show the next minute |
| No internet | Nothing changes, except that Claude Code does not work |
| `stop` ends with an error | It keeps the containers. Read the message and run `stop` again. If it says the database has no sessions, run one client for a minute first |

### Switch back to the old model

One line before `start`, in the same window:

```powershell
$env:ANCHORGATE_DEMO_MODEL='C:\My_projects_1\AIML_Proj\data\models\stage-i-hosted-candidate.joblib'
```

`start` then prints `model_version: stage-i-hosted-1796921491`. Undo it with `Remove-Item Env:ANCHORGATE_DEMO_MODEL`. Do not change the Ollama version with either model.

### Fallback 1: old model

Use the switch-back line above, then `stop` and `start`. Only if the new model itself is the problem: with the old one, expect `undecided` for attack A.

### Fallback 2: replay the rehearsal

Nothing runs live; the page shows a `Replay` badge and the 52 recorded sessions. Needs neither Docker nor Ollama. It uses port 8081, so it also works while the Docker demo is stuck. Tested on 2 January.

```powershell
$env:PYTHONPATH="$PWD\src"
$db=(Get-Item C:\My_projects_1\AIML_Proj\data\docker-demo\20270102-122815\demo-*.sqlite).FullName
C:\My_projects_1\AIML_Proj\.venv\Scripts\python.exe -m anchorgate.cli serve --replay $db --host 127.0.0.1 --port 8081
```

Open http://127.0.0.1:8081. Stop it with Ctrl+C.

### Do not use solo mode as a fallback

`demo-solo.ps1` failed its live check twice on 2 January (`results/docker-rehearsal/SOLO_RUN.md`, `SOLO_RUN_2.md`). The program names are fixed, but it first scores each minute when only half of it is recorded, and the look-alike L2 showed `A` for 10 s. It keeps the old model, which by calculation leaves A `undecided` in 8 of 9 minutes of that recording. Use the replay instead.

### The three-laptop mode is not a proven fallback either

It was not tested on 2 January. It keeps the old model, which recognised A in 0 of 20 sessions of the Docker test on Ollama 0.40.26. Its capture files also end at a random second, as in solo mode, so a first verdict can rest on half a minute.

### Last fallback: the break-glass recording of 10 December

Needs neither Docker, Ollama nor internet. Run it in the **main** folder. Tested on 2 January: checksums and features pass, and the page opens after 12 s.

```powershell
cd C:\My_projects_1\AIML_Proj
.\scripts\win\break-glass.ps1 -Package 'dist\break-glass-20261210-225620.zip'
```

It prints each decision again, then opens http://127.0.0.1:18088 with the `Replay` badge: 37 sessions, 32 right, 4 `undecided`, no attack called benign. It has only one minute each of A, B and C, and **its A is `undecided`**, so prefer fallback 2. Close the page when done; the server it starts keeps running hidden until you stop it:

```powershell
Get-CimInstance Win32_Process | Where-Object CommandLine -match '--replay' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
```

## What to say about the limits

- The emulators are our own programs. They send traffic shaped like published attacks; no malware is used.
- The rehearsal is one run on one laptop with one local language model. It shows that the demo works. It is not an accuracy figure.
- The old model recognised 0 of 20 overnight A sessions once Ollama's replies had grown by 23 bytes. The new model fixes this case because it was trained on it. A future change of reply size could cause the same problem again.
