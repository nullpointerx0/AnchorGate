# Gateway run sheet

## 09:00 — setup

1. Turn off mobile data on the Samsung A23 and enable its hotspot. Join it on the gateway's built-in Wi-Fi. Join college Wi-Fi on the USB dongle and complete its browser sign-in. Connect teammates A and B to the hotspot. Record the actual adapter names, gateway hotspot IP and prefix:

   ```powershell
   Get-NetAdapter | Where-Object Status -eq Up | Format-Table Name,InterfaceDescription
   Get-NetIPAddress -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 | Format-Table IPAddress,PrefixLength
   ```

2. Keep the Ollama app running with Expose to network on, 16k context and the two models already installed. In elevated PowerShell, substitute the real subnet:

   ```powershell
   cd C:\My_projects_1\AIML_Proj
   .\scripts\win\demo-firewall-off.ps1
   .\scripts\win\demo-firewall-on.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'
   ```

3. In normal PowerShell, substitute the real subnet and dongle name:

   ```powershell
   cd C:\My_projects_1\AIML_Proj
   .\scripts\win\demo-start.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi' -UplinkInterface 'Wi-Fi 2'
   .\scripts\win\demo-check.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi' -UplinkInterface 'Wi-Fi 2'
   ```

Resolve any FAIL. Uplink check establishes TCP reachability, not a full hosted-model request; run a small real Codex request to verify login and OpenAI visibility. The desktop dashboard is at `http://127.0.0.1:8080/`; hotspot devices use `http://<gateway-IP>:8080/`. Only run on a network whose users agreed to capture.

## Ten-minute demonstration

1. A starts `demo-benign.ps1 <gateway-IP>`; select their device.
2. On the gateway, run one real `codex` task and one real `claude` task over college Wi-Fi. Point out OpenAI and Anthropic in the provider column when SNI and process attribution are available.
3. B starts attack A, then B, then L2 as prompted, each with the gateway IP. Show an expected A incident, expand More and explain the probabilities, conformal set, feature contributions and metadata-only timeline. L2 is deliberately benign even though it resembles A.

While waiting: “A session is one program on one device in a 60-second window. The sensor uses packet sizes and timing; it does not read prompts or replies. A capture rotation and processing can add a little delay.”

## 10:00 decision

If both devices are visible, the dashboard has recent sessions, and A/B traffic produces useful incidents, use the multi-device demo. If hotspot reachability fails, use solo. If live collection or model loading fails, use replay. Do not claim a missed or undecided verdict is a detection.

Solo, with the gateway's built-in Wi-Fi on college Wi-Fi and Ollama app running:

```powershell
.\scripts\win\demo-stop.ps1
.\scripts\win\demo-solo.ps1 -Subnet '<actual-wifi-subnet>' -InterfaceAlias 'Wi-Fi' -Minutes 15
```

Replay (replace with the saved database path; look for the REPLAY badge):

```powershell
.\.venv\Scripts\anchorgate.exe serve --replay 'data\<recorded-run>.sqlite' --host 127.0.0.1
```

Finish with `.\scripts\win\demo-stop.ps1` if live collection is running and, in elevated PowerShell, `.\scripts\win\demo-firewall-off.ps1`.
