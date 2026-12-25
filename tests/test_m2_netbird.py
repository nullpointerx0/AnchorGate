"""Exercise NetBird integration with synthetic packets and local route mocks."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from types import SimpleNamespace

import dpkt
import pandas as pd
import pytest

from anchorgate import cli
from anchorgate.config import Settings
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import build_sessions
from anchorgate.lab import clients, netbird
from anchorgate.winpcap import demo_snaplen, sanitize_file, verify_details
from conftest import _frame
from test_win_sensor import write_records

PEER = "100.100.10.2"
GATEWAY = "100.100.10.3"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def netbird_routes(monkeypatch):
    interfaces = {
        "wt0": [SimpleNamespace(family=socket.AF_INET, address=PEER, netmask="255.192.0.0")],
        "Tailscale": [SimpleNamespace(family=socket.AF_INET, address="100.101.10.2", netmask="255.255.255.255")],
    }
    monkeypatch.setattr(netbird.psutil, "net_if_addrs", lambda: interfaces)
    monkeypatch.setattr(netbird.psutil, "net_if_stats", lambda: {
        name: SimpleNamespace(isup=True) for name in interfaces
    })
    monkeypatch.setattr(netbird, "_route_interface", lambda _: "wt0")
    monkeypatch.setattr(netbird.subprocess, "check_output", lambda *a, **k: json.dumps({
        "netbirdIp": f"{PEER}/16", "peers": {"details": [{"netbirdIp": f"{GATEWAY}/32"}]},
    }))
    monkeypatch.delenv(netbird.NETBIRD_GATEWAY_ENV, raising=False)


def test_netbird_is_opt_in_exact_peer(monkeypatch, netbird_routes):
    with pytest.raises(ValueError, match="single IPv4 peer"):
        clients.validate_demo_target(GATEWAY)
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, GATEWAY)
    assert clients.validate_demo_target(GATEWAY) == GATEWAY
    with pytest.raises(ValueError, match="single IPv4 peer"):
        clients.validate_demo_target("100.100.10.4")
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, f"{GATEWAY}/32")
    with pytest.raises(ValueError, match="single IPv4 peer"):
        clients.validate_demo_target(GATEWAY)


@pytest.mark.parametrize("target", ["8.8.8.8", "100.63.255.255", "100.128.0.0",
                                    "100.100.10.0/24", "gateway.example.test", "fd00::1"])
def test_netbird_does_not_admit_other_target_types(target, netbird_routes, monkeypatch):
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, target)
    with pytest.raises(ValueError):
        clients.validate_demo_target(target)


def test_netbird_rejects_tailscale_local_and_other_peer(netbird_routes, monkeypatch):
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, GATEWAY)
    monkeypatch.setattr(netbird, "_route_interface", lambda _: "Tailscale")
    with pytest.raises(ValueError, match="active NetBird interface"):
        clients.validate_demo_target(GATEWAY)
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, PEER)
    with pytest.raises(ValueError, match="address of this device"):
        clients.validate_demo_target(PEER)
    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, "100.100.10.4")
    monkeypatch.setattr(netbird, "_route_interface", lambda _: "wt0")
    with pytest.raises(ValueError, match="absent from the local NetBird peer list"):
        clients.validate_demo_target("100.100.10.4")


def test_netbird_enforces_guard_through_emulator_and_logger(netbird_routes, monkeypatch, tmp_path):
    import anchorgate.device_logger

    monkeypatch.setenv(netbird.NETBIRD_GATEWAY_ENV, GATEWAY)
    monkeypatch.setenv("ANCHORGATE_ANCHOR_DIR", str(tmp_path))
    monkeypatch.delenv("MCP_HOST", raising=False)
    monkeypatch.delenv("ANCHORGATE_BIND", raising=False)
    monkeypatch.delenv("ANCHORGATE_RESOLVE", raising=False)
    monkeypatch.setattr(clients.Lab, "_detect_src_ip", lambda _: PEER)
    lab = clients.Lab("A", target_host=GATEWAY)
    assert lab.hosts["llm"] == lab.hosts["upload"] == GATEWAY
    calls = []
    monkeypatch.setattr(anchorgate.device_logger, "run", lambda *args: calls.append(args))
    cli.main(["device-logger", "--gateway", GATEWAY])
    assert calls == [(GATEWAY, 8080, 1.0, None)]
    with pytest.raises(SystemExit, match="8080"):
        cli.main(["device-logger", "--gateway", GATEWAY, "--api-port", "443"])
    with pytest.raises(ValueError, match="single IPv4 peer"):
        cli.main(["device-logger", "--gateway", "100.100.10.4"])
    monkeypatch.setenv("ANCHORGATE_BIND", "100.101.10.2")
    with pytest.raises(SystemExit, match="without bind or resolve overrides"):
        clients.Lab("A", target_host=GATEWAY)


@pytest.mark.parametrize("version", [4, 6])
def test_raw_netbird_headers_verify_sanitize_and_form_flows_and_sessions(tmp_path, version, capsys):
    if version == 4:
        client, server = PEER, GATEWAY

        def packet(src, dst, sport, dport, payload):
            return _frame(src, dst, sport, dport, payload)[14:]
    else:
        client, server = "fd00::2", "fd00::3"

        def packet(src, dst, sport, dport, payload):
            tcp = dpkt.tcp.TCP(sport=sport, dport=dport, data=payload)
            return bytes(dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                                      dst=socket.inet_pton(socket.AF_INET6, dst),
                                      nxt=6, plen=len(tcp), data=tcp))

    source = tmp_path / f"demo-netbird-ipv{version}_00001.pcap"
    captured = [packet(client, server, 51000, 11434, b"up" * 15),
                packet(server, client, 11434, 51000, b"down" * 10)]
    write_records(source, 101, [(frame, len(frame)) for frame in captured])
    with pytest.raises(SystemExit) as error:
        cli.main(["verify-no-payload", "--pcap-dir", str(tmp_path)])
    assert error.value.code == 1
    assert "demo_tcp_payload" in capsys.readouterr().out
    assert load_pcaps([source], [11434]).empty

    snap = demo_snaplen("RAW", version)
    assert snap == {4: 40, 6: 60}[version]
    safe = tmp_path / "safe" / source.name
    sanitize_file(source, safe, remove_source=False)
    cli.main(["verify-no-payload", "--pcap-dir", str(safe.parent)])
    assert "PASS" in capsys.readouterr().out
    packets = load_pcaps([safe], [11434])
    assert packets["size"].tolist() == [30, 40]
    assert packets["dir"].tolist() == [1, -1]
    flow = build_flows(packets).iloc[0]
    assert (flow.client_ip, flow.server_ip, flow.bytes_up, flow.bytes_down) == (client, server, 30, 40)
    sessions = build_sessions(packets, Settings(session_key="ip"), require_ai=False)
    assert sessions["client_ip"].tolist() == [client]
    assert sessions["bytes_up"].tolist() == [30]

    unexpected = safe.with_name("unrelated.pcap")
    write_records(unexpected, 101, [(frame[:snap], len(frame)) for frame in captured])
    assert verify_details(safe.parent)["failure_types"] == {"unsupported_link_type": 1}
    assert load_pcaps([unexpected], [11434]).empty


@pytest.mark.parametrize("kind", ["path", "summary", "row"])
def test_cli_train_refuses_netbird_input(tmp_path, kind):
    parent = tmp_path / ("test2-netbird" if kind == "path" else "copied")
    parent.mkdir()
    if kind == "summary":
        (parent / "summary.json").write_text('{"never_train": true}', encoding="utf-8")
    labeled = parent / "labeled.csv"
    pd.DataFrame([{"label": "benign", "source": "test2-netbird" if kind == "row" else "laptop"}]).to_csv(labeled, index=False)
    out = tmp_path / "model.joblib"
    with pytest.raises(SystemExit, match="evaluation-only"):
        cli.main(["train", "--labeled", str(labeled), "--model-out", str(out)])
    assert not out.exists()


def test_extract_labels_copied_raw_features_as_netbird(tmp_path, monkeypatch):
    monkeypatch.setenv("ANCHORGATE_AI_ENDPOINTS", f"{GATEWAY}:11434")
    monkeypatch.setenv("ANCHORGATE_SESSION_KEY", "ip")
    pcap = tmp_path / "demo-netbird-ipv4_00001.pcap"
    packet = _frame(PEER, GATEWAY, 51000, 11434, b"fake data")[14:]
    write_records(pcap, 101, [(packet[:40], len(packet))])
    csv = tmp_path / "sessions.csv"
    cli.main(["extract", "--pcap", str(pcap), "--out", str(csv)])
    assert pd.read_csv(csv).source.tolist() == ["test2-netbird"]
    with pytest.raises(SystemExit, match="evaluation-only"):
        cli.main(["train", "--labeled", str(csv), "--model-out", str(tmp_path / "bad.joblib")])


def test_p4_and_stage_i_entry_points_refuse_before_fitting(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from scripts import p4_stage1, stage_i_candidate

    run = tmp_path / "renamed"
    run.mkdir()
    (run / "summary.json").write_text('{"collection": "test2-netbird"}', encoding="utf-8")
    monkeypatch.setattr(p4_stage1, "COLLECTIONS", {"other": run / "labeled.csv"})
    with pytest.raises(ValueError, match="evaluation-only"):
        p4_stage1.prepare_pool()
    monkeypatch.setattr(stage_i_candidate, "POOL", run / "train.csv")
    with pytest.raises(ValueError, match="evaluation-only"):
        stage_i_candidate.main()


def _run_mock_powershell(tmp_path, names, commands, *args):
    executable = shutil.which("powershell") or shutil.which("pwsh")
    if not executable:
        pytest.skip("PowerShell unavailable")
    scripts = tmp_path / "scripts" / "win"
    scripts.mkdir(parents=True)
    for name in (*names, "netbird-demo.ps1"):
        shutil.copyfile(ROOT / "scripts" / "win" / name, scripts / name)
    script = scripts / "mock.ps1"
    script.write_text(commands, encoding="utf-8")
    result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-File", str(script), *args],
                            cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


_ROUTE_MOCKS = r"""
$ErrorActionPreference='Stop'
function Get-NetIPAddress {
    [CmdletBinding()]param($AddressFamily)
    [pscustomobject]@{IPAddress='100.100.10.3'}
}
function Find-NetRoute {
    [CmdletBinding()]param($RemoteIPAddress)
    if ($RemoteIPAddress -ne '100.100.10.2') { throw 'Invalid mock peer' }
    [pscustomobject]@{IPAddress='100.100.10.3';InterfaceIndex=7}
}
function Get-NetAdapter {
    [CmdletBinding()]param($InterfaceIndex)
    [pscustomobject]@{Name='wt0';Status='Up';InterfaceDescription='WireGuard Tunnel';InterfaceIndex=7}
}
function netbird {
    $global:LASTEXITCODE=0
    '{"netbirdIp":"100.100.10.3/16","peers":{"details":[{"netbirdIp":"100.100.10.2/32"}]}}'
}
"""


def test_netbird_firewall_windows_cmdlet_plan_restore_and_rollback(tmp_path):
    commands = _ROUTE_MOCKS + r"""
function Get-NetIPInterface {
    [pscustomobject]@{InterfaceIndex=7;InterfaceAlias='wt0'}
    [pscustomobject]@{InterfaceIndex=8;InterfaceAlias='Wi-Fi'}
    [pscustomobject]@{InterfaceIndex=9;InterfaceAlias='Tailscale'}
}
$original=[pscustomobject]@{Name='Block-Ollama-LAN';DisplayName='Block-Ollama-LAN';
    Enabled='True';Direction='Inbound';Action='Block';Profile='Any';Protocol='TCP';
    LocalAddress='Any';RemoteAddress=@('Any');LocalPort=@('11434');InterfaceAlias='Any'}
$global:mockFirewallRules=@{'Block-Ollama-LAN'=$original}
function Get-NetFirewallRule {
    [CmdletBinding()]param($Name,$DisplayName,$PolicyStore)
    if ($Name) { $global:mockFirewallRules[$Name] }
    else { $global:mockFirewallRules.Values | Where-Object DisplayName -eq $DisplayName }
}
function Get-NetFirewallProfile {
    [CmdletBinding()]param($PolicyStore)
    foreach ($name in @('Public','Private','Domain')) {
        [pscustomobject]@{Name=$name;Enabled='True';AllowLocalFirewallRules='True'}
    }
}
function Get-NetFirewallAddressFilter {
    [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$Rule)
    process { $Rule | Select-Object LocalAddress,RemoteAddress }
}
function Get-NetFirewallInterfaceFilter {
    [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$Rule)
    process { $Rule | Select-Object InterfaceAlias }
}
function Get-NetFirewallPortFilter {
    [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$Rule)
    process { $Rule | Select-Object Protocol,LocalPort }
}
function New-NetFirewallRule {
    [CmdletBinding()]param($Name,$DisplayName,$Action,$LocalAddress='Any',$RemoteAddress,
                           $InterfaceAlias='Any',$PolicyStore,$Direction,$Profile,$Protocol,$LocalPort)
    if ($global:mockFailAllow -and $Action -eq 'Allow') { throw 'synthetic allow failure' }
    $global:mockFirewallRules[$Name]=[pscustomobject]@{Name=$Name;DisplayName=$DisplayName;Action=$Action;
        LocalAddress=$LocalAddress;RemoteAddress=$RemoteAddress;InterfaceAlias=$InterfaceAlias;
        Enabled='True';Direction=$Direction;Profile=$Profile;Protocol=$Protocol;LocalPort=$LocalPort}
}
function Set-NetFirewallRule {
    [CmdletBinding()]param($Name,$PolicyStore,$RemoteAddress)
    $global:mockFirewallRules[$Name].RemoteAddress=$RemoteAddress
}
function Remove-NetFirewallRule {
    [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$Rule)
    process { $global:mockFirewallRules.Remove($Rule.Name) }
}
$before=$original | ConvertTo-Json -Compress
& "$PSScriptRoot/demo-firewall-on.ps1" -PeerIP '100.100.10.2/32'
$allow=$global:mockFirewallRules['AnchorGate-NetBird-Allow']
if ($allow.RemoteAddress -ne '100.100.10.2/32' -or $allow.LocalAddress -ne '100.100.10.3/32' -or $allow.InterfaceAlias -ne 'wt0') {
    throw 'Incorrect single-peer allow scope'
}
$outside=$global:mockFirewallRules['AnchorGate-NetBird-Outside']
$expected='0.0.0.0-100.100.10.1,100.100.10.3-255.255.255.255,::/0'
if (($outside.RemoteAddress -join ',') -ne $expected -or ($original.RemoteAddress -join ',') -ne $expected) {
    throw 'Incorrect IPv4 or IPv6 block complement'
}
if (($global:mockFirewallRules['AnchorGate-NetBird-OtherInterfaces'].InterfaceAlias -join ',') -ne 'Wi-Fi,Tailscale') {
    throw 'Peer remains open on another interface'
}
$wrongDestination=$global:mockFirewallRules['AnchorGate-NetBird-WrongDestination']
if (($wrongDestination.LocalAddress -join ',') -ne '0.0.0.0-100.100.10.2,100.100.10.4-255.255.255.255,::/0') {
    throw 'Peer remains open on another destination'
}
& "$PSScriptRoot/demo-firewall-off.ps1" -NetBird
if ($global:mockFirewallRules.Count -ne 1 -or ($original | ConvertTo-Json -Compress) -ne $before) { throw 'Restore failed' }
$global:mockFailAllow=$true
try {
    & "$PSScriptRoot/demo-firewall-on.ps1" -PeerIP '100.100.10.2/32'
    throw 'Expected synthetic failure'
} catch {
    if ($_.Exception.Message -ne 'synthetic allow failure') { throw }
}
if ($global:mockFirewallRules.Count -ne 1 -or ($original | ConvertTo-Json -Compress) -ne $before) { throw 'Rollback failed' }
Write-Host 'Rollback verified'
"""
    result = _run_mock_powershell(tmp_path, ["demo-firewall-on.ps1", "demo-firewall-off.ps1", "netbird-firewall.ps1"], commands)
    compact = "".join(result.split())
    assert compact.count("PASSNetBirdfirewallenabled") == 1
    assert "PASSNetBirdfirewallrulesremoved" in compact
    assert "Rollbackverified" in compact
    assert not (tmp_path / "data" / "demo-active" / "netbird-firewall.json").exists()


def test_netbird_capture_uses_only_peer_header_filter(tmp_path):
    commands = _ROUTE_MOCKS + r"""
function fake-dumpcap {
    if ($args -notcontains '-L') { throw 'Unexpected dumpcap command' }
    $global:LASTEXITCODE=0
    '  RAW (Raw IP)'
}
function Start-Process {
    [CmdletBinding()]param($FilePath,[switch]$PassThru,$WindowStyle,$ArgumentList)
    Write-Host ($ArgumentList | ConvertTo-Json -Compress)
    [pscustomobject]@{HasExited=$true}
}
$run=Join-Path (Get-Location) 'data/collection/test2-netbird/stub'
New-Item -ItemType Directory -Force $run | Out-Null
'{"collection":"test2-netbird","never_train":true,"peer_ip":"100.100.10.2"}' | Set-Content (Join-Path $run 'summary.json')
$stop=Join-Path $run 'capture.stop'
New-Item -ItemType File $stop | Out-Null
& "$PSScriptRoot/capture.ps1" -Demo -PeerIP '100.100.10.2' -RunDirectory $run -StopFile $stop -Dumpcap 'fake-dumpcap'
"""
    result = _run_mock_powershell(tmp_path, ["capture.ps1"], commands)
    arguments, = [json.loads(line) for line in result.splitlines() if line.startswith('["')]
    assert arguments[:4] == ["-i", '"wt0"', "-y", "RAW"]
    assert arguments[arguments.index("-s") + 1] == "40"
    bpf = arguments[arguments.index("-f") + 1]
    assert f"host {PEER} and host {GATEWAY}" in bpf
    assert "(tcp port 11434 or tcp port 18080)" in bpf
    assert "tcp port 443" not in bpf and "tcp port 8080" not in bpf
    assert "test2-netbird" in arguments[-1] and arguments[-1].endswith('demo-netbird-ipv4.pcap"')


def test_netbird_start_without_browser_and_check_use_run_directory(tmp_path):
    import joblib

    model = tmp_path / "demo.joblib"
    joblib.dump(dict(clf=None, iforest=None, qhat=None, features=[]), model)
    commands = "param($Python,$Model)\n" + _ROUTE_MOCKS + r"""
'function Assert-NetBirdFirewall($Adapter) {}' | Set-Content "$PSScriptRoot/netbird-firewall.ps1"
$env:ANCHORGATE_DEMO_MODEL=$Model
$global:demoMockCalls=@()
function Invoke-RestMethod {
    param($Uri,$Method,$ContentType,$Body,$TimeoutSec,$Proxy)
    if ($Uri -notmatch '^http://127\.0\.0\.1:') { throw "Unexpected endpoint $Uri" }
    if ($Uri.EndsWith('/generate')) { return @{done=$true;response='OK'} }
    if ($Uri.EndsWith('/status')) { return @{model_loaded=$true;model_version='mock'} }
    return @{models=@(@{name='qwen3:4b'},@{name='qwen3:8b'})}
}
function Invoke-WebRequest {
    param($Uri,[switch]$UseBasicParsing,$TimeoutSec,$Proxy)
    if ($Uri -ne 'http://127.0.0.1:8080/') { throw "Unexpected endpoint $Uri" }
    @{StatusCode=200;Content='AnchorGate'}
}
function Start-Process {
    [CmdletBinding()]param($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle,
        [switch]$PassThru,$RedirectStandardOutput,$RedirectStandardError)
    if ($FilePath -like 'http*') { throw 'Browser started in unattended mode' }
    $global:demoMockCalls+=@{args=$ArgumentList; out=$RedirectStandardOutput}
    [pscustomobject]@{Id=$global:demoMockCalls.Count;StartTime=(Get-Date)}
}
function Get-Process { [CmdletBinding()]param($Id); [pscustomobject]@{Id=$Id} }
function Start-Sleep { param($Seconds) }
function Get-PSDrive { param($Name); [pscustomobject]@{Free=100GB} }
function Get-CimInstance {
    param($ClassName,$Filter)
    $state=Get-Content -LiteralPath 'data/demo-active/state.json' -Raw | ConvertFrom-Json
    [pscustomobject]@{ProcessId=123;CommandLine="dumpcap -y RAW -f host 100.100.10.2 and tcp -w $($state.run_dir)/pcap"}
}
New-Item -ItemType Directory -Force 'src/anchorgate/static/fonts' | Out-Null
Set-Content 'src/anchorgate/static/dashboard.html' 'AnchorGate'
Set-Content 'src/anchorgate/static/fonts/Geist.ttf' 'stub'
Set-Content 'src/anchorgate/static/fonts/GeistMono.ttf' 'stub'
& "$PSScriptRoot/demo-start.ps1" -PeerIP '100.100.10.2' -NoBrowser -Python $Python
& "$PSScriptRoot/demo-check.ps1" -PeerIP '100.100.10.2' -Python $Python
Write-Host (ConvertTo-Json -InputObject $global:demoMockCalls -Depth 5 -Compress)
"""
    result = _run_mock_powershell(tmp_path, ["demo-start.ps1", "demo-check.ps1", "subnet.ps1"],
                                  commands, sys.executable, str(model))
    calls, = [json.loads(line) for line in result.splitlines() if line.startswith("[{")]
    assert len(calls) == 4
    assert "proclog" in calls[0]["args"] and "sink" in calls[1]["args"]
    assert "serve" in calls[2]["args"] and "-PeerIP" in calls[3]["args"]
    assert "-LoopbackInterface" not in calls[3]["args"] and "-UplinkInterface" not in calls[3]["args"]
    state = json.loads((tmp_path / "data" / "demo-active" / "state.json").read_text(encoding="utf-8-sig"))
    run = Path(state["run_dir"])
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8-sig"))
    assert run.parent.name == summary["collection"] == "test2-netbird"
    assert summary["never_train"] is True and summary["peer_ip"] == PEER
    assert Path(state["database"]).parent == run
    assert all(Path(call["out"]).parent == run for call in calls)
    assert "OKNetBirdcapture" in "".join(result.split())
