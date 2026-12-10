# Teammate B — macOS, emulators

**Today, with internet:** install [Python 3.13.9 for macOS (universal2: Apple Silicon and Intel)](https://www.python.org/ftp/python/3.13.9/python-3.13.9-macos11.pkg) and Git. Extract this kit, open Terminal in its folder and run:

```sh
sh setup-device.sh
```

Turn Wi-Fi off and run `sh device-check.sh`. It checks Python and the locally installed emulator/logger imports without contacting the gateway. Turn Wi-Fi back on and join the presenter's hotspot.

**Demo:** replace the example with the gateway IP. Run these as requested, each in its own Terminal window:

```sh
sh demo-attack-a.sh 192.168.1.9
sh demo-attack-b.sh 192.168.1.9
sh demo-attack-c.sh 192.168.1.9
sh demo-lookalike.sh 192.168.1.9
```

Each command starts its own logger and harmless client. If a command fails, show the error to the presenter; check the IP, hotspot and gateway dashboard. No sudo is required. Ctrl+C stops the client and logger.
