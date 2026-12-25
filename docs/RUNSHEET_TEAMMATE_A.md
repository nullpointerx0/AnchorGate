# Teammate A — Windows, benign OpenCode

**Before the demo, with internet**

1. Extract the trusted kit. Open PowerShell in the extracted kit folder and run `Get-ChildItem -Recurse | Unblock-File` there.
2. Install [Python 3.13.9 for Windows x64](https://www.python.org/ftp/python/3.13.9/python-3.13.9-amd64.exe) with the Python launcher, Git for Windows and **OpenCode 1.19.5 or newer**. Older OpenCode versions can fail with a SQLite foreign key error.
3. Run `.\run-me-first.cmd`. If setup is interrupted, run it again in the same folder. Save any local edits before updating the checkout.

Turn Wi-Fi off and run `powershell -ExecutionPolicy Bypass -File .\device-check.ps1`. It checks local imports and the OpenCode version. Turn Wi-Fi back on and join the gateway hotspot. Before the venue, run the demo command once on a hotspot without internet to verify OpenCode has cached its provider package.

**Demo:** get the gateway IP from the presenter, replace the example, and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\demo-benign.ps1 192.168.1.9
```

The script starts the logger and runs a real small coding task in a disposable project configured for the gateway's Ollama. It sets update/model-fetch disable flags and denies web tools; OpenCode's external network behavior is not independently verified. If the command fails, show the error to the presenter; check the IP, hotspot and gateway dashboard. Do not switch to a hosted model. Ctrl+C stops the task and logger.
