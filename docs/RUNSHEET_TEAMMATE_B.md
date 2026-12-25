# Teammate B — macOS, emulators

**Before the demo, with internet**

1. Extract the trusted kit. Open Terminal in the extracted kit folder and run `xattr -dr com.apple.quarantine .` there.
2. Install [Python 3.13.9 for macOS (universal2, Apple Silicon and Intel)](https://www.python.org/ftp/python/3.13.9/python-3.13.9-macos11.pkg) and Git.
3. Run `sh setup-device.sh`. Rerun it in the same folder to resume after an interruption. Save any local edits before updating the checkout.

Turn Wi-Fi off and run `sh device-check.sh`. It checks Python and the emulator and logger imports. OpenCode is optional for this kit. If installed, it must be version 1.19.5 or newer. Turn Wi-Fi back on and join the presenter's hotspot.

**Demo:** replace the example with the gateway IP. Run these as requested, each in its own Terminal window:

```sh
sh demo-attack-a.sh 192.168.1.9
sh demo-attack-b.sh 192.168.1.9
sh demo-attack-c.sh 192.168.1.9
sh demo-lookalike.sh 192.168.1.9
```

Each command starts its own logger and harmless client. If a command fails, show the error to the presenter; check the IP, hotspot and gateway dashboard. No sudo is required. Ctrl+C stops the client and logger.
