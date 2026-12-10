# Teammate device setup

Send the role-specific zip from `dist/`. Each contains the git bundle, setup and offline check scripts, and a one-page run sheet. Install Python **3.13.9** and Git before running setup. Windows x64: https://www.python.org/ftp/python/3.13.9/python-3.13.9-amd64.exe. macOS universal2 (Intel and Apple Silicon): https://www.python.org/ftp/python/3.13.9/python-3.13.9-macos11.pkg. This version satisfies the project's `>=3.10` requirement; the gateway development venv used 3.13.17. Setup refuses a different patch version.

Setup uses online pip today and reads the device-only extra from `pyproject.toml`; it installs the package without the gateway dependency stack. After setup, switch Wi-Fi off and run the included device check. For a full demonstration test reconnect to the isolated hotspot with no internet and run the actual task against the gateway. The offline check alone does not exercise Ollama or OpenCode's provider cache.

On Windows, OpenCode must already be installed. `demo-benign.ps1 <gateway-IP>` writes an OpenCode config in a new disposable project, with the gateway Ollama base URL and denied web and shell tools; it starts a coding task and logger. It sets update, model-fetch and LSP-download disable environment variables, but external OpenCode behavior has not been independently verified and its provider module may need to be cached before the offline demo. Test the actual task before the venue; do not claim the local import check proves that.

The device logger and emulator use only the selected directly connected private gateway for demo traffic. No sudo is needed on macOS. The gateway and device loggers exchange metadata and clock timestamps; they do not store prompts or responses.
