# Teammate A — Windows, benign OpenCode

**Today, with internet:** install [Python 3.13.9 for Windows x64](https://www.python.org/ftp/python/3.13.9/python-3.13.9-amd64.exe), Git for Windows and OpenCode. Extract this kit, open PowerShell in its folder and run:

```powershell
.\setup-device.ps1
```

Turn Wi-Fi off, then run `.\device-check.ps1`. It checks local imports and OpenCode startup without contacting the gateway; it does not prove an actual model request is offline. Turn Wi-Fi back on and join the gateway hotspot. Before the venue, run the demo command once on a hotspot without internet, to verify OpenCode has already cached its required provider package.

**Demo:** get the gateway IP from the presenter, replace the example, and run:

```powershell
.\demo-benign.ps1 192.168.1.9
```

The script starts the logger and runs a real small coding task in a disposable project configured for the gateway's Ollama. It sets update/model-fetch disable flags and denies web tools; OpenCode's external network behavior is not independently verified. If the command fails, show the error to the presenter; check the IP, hotspot and gateway dashboard. Do not switch to a hosted model. Ctrl+C stops the task and logger.
