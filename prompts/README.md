# Codex prompts

One file per task, in order, grouped by phase (see docs/WEEK_PLAN.md, Phases). Run them one at a time:

1. Open the prompt file, copy everything under "PROMPT", paste it into Codex.
2. When Codex finishes, copy its final report (files changed, test output, command output) back to Claude.
3. Wait for Claude's go-ahead before the next prompt. Files marked **DRAFT** can change after review.

## One-time setup on the LOQ (Windows, PowerShell)

```powershell
# 1. Put the repo somewhere without spaces in the path
cd $HOME\develop
Expand-Archive anchorgate.zip -DestinationPath .
cd anchorgate
git init; git add .; git commit -m "AnchorGate starter + week plan"

# 2. Python venv (Python 3.11-3.13 (we use 3.13))
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest -q          # some Linux-only tests may fail until prompt 01 is done

# 3. Capture tools: install Wireshark and tick "Install Npcap" + "Support loopback traffic"
#    Then check:  & "C:\Program Files\Wireshark\dumpcap.exe" -D

# 4. Ollama: make sure two models are pulled, for example
ollama list
```

## Starting Codex in auto mode

From the repo folder:

```powershell
codex --full-auto
```

`--full-auto` lets Codex edit files and run commands inside the repo folder without asking each time. It still asks before touching files outside the repo or using the network (for `pip install`, approve when asked).

Same thing with explicit flags: `codex --sandbox workspace-write --ask-for-approval on-request`.

Do **not** use `--yolo` / `--dangerously-bypass-approvals-and-sandbox` on your main laptop: it removes the sandbox entirely.

Inside a running session, `/permissions` switches modes, and `/status` shows the current one.

Commit after every finished prompt so any bad change can be reverted:

```powershell
git add .; git commit -m "prompt 01 done"
```

## Report-back template (paste to Claude)

```
Prompt NN result
- Files changed: ...
- pytest: <last lines of output>
- Commands run and their output: ...
- Anything Codex could not do or was unsure about: ...
```
