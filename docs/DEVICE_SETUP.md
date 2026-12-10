# Laptop B setup

Copy `data/p5-demo.bundle` to the device. This file contains the tracked project history, never the gateway's data or models. In an existing clean checkout run `sh scripts/setup-device.sh /absolute/path/p5-demo.bundle` on macOS/Linux, or `./scripts/win/setup-device.ps1 -Bundle C:\path\p5-demo.bundle` on Windows. The script fetches the bundle, checks out its `main` commit and installs the project into `.venv`; pip may require internet access to download dependencies. Inspect the script and allow that download on the device first. No system administrator rights are needed.

For OpenCode, configure its project-local `opencode.json` provider before the benign demo, replacing the IP with the gateway's current address:

```json
{"$schema":"https://opencode.ai/config.json","provider":{"ollama":{"npm":"@ai-sdk/openai-compatible","name":"Gateway Ollama","options":{"baseURL":"http://192.168.1.9:11434/v1"},"models":{"qwen3:4b":{"name":"Qwen3 4B"}}}}}
```

Install OpenCode separately if needed. This file is local to the device and should not be committed. Connect the device to the gateway's trusted LAN, then from the project directory run `sh scripts/demo-attack-a.sh 192.168.1.9` or on Windows `./scripts/win/demo-attack-a.ps1 -Gateway 192.168.1.9`. Equivalent scripts exist for benign, B, C and L2. Each script starts its own logger with its anchor directory and stops it on exit. The emulator guard accepts only an explicitly selected private gateway on a directly connected subnet.
