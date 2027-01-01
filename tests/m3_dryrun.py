"""Drive the real Test 2 supervisor through a short window on this machine.

Real: the supervisor, demo-start.ps1, demo-stop.ps1, process restarts, SQLite,
verify-no-payload, sanitizing and the session rebuild. Fake: NetBird, the
firewall, Ollama, dumpcap and the three gateway services. Nothing is captured.

    python tests/m3_dryrun.py <empty-dir> <model.joblib> <pwsh|powershell>
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import threading
import time

REPO = Path(__file__).resolve().parent.parent
PEER, GATEWAY = '100.115.68.150', '100.115.172.237'

# Dot-sourced by demo-start.ps1: stands in for NetBird, the firewall and Ollama.
FAKE_NETBIRD = f"""
function Find-NetBirdDemoAdapter($PeerIP,$InterfaceAlias) {{
    [pscustomobject]@{{ Name='wt0'; Address='{GATEWAY}'; Index=1; Peer=$PeerIP }}
}}
function Invoke-RestMethod {{
    param([Parameter(Position=0)]$Uri,$Method,$ContentType,$Body,$TimeoutSec,$Proxy)
    if ($Uri -match 'generate') {{ return [pscustomobject]@{{done=$true}} }}
    if ($Uri -match '/api/version') {{ return [pscustomobject]@{{version='0.40.26'}} }}
    if ($Uri -match '/api/status|/api/v1/status') {{ return [pscustomobject]@{{model_loaded=$true}} }}
    [pscustomobject]@{{ models=@([pscustomobject]@{{name='qwen3:4b'}}) }}
}}
function Invoke-WebRequest {{ param([Parameter(Position=0)]$Uri,[switch]$UseBasicParsing,$TimeoutSec,$Proxy) }}
"""

FAKE_CAPTURE = r"""
param([string]$NetworkInterface,[switch]$Demo,[string]$StopFile,[string]$PeerIP,[string]$RunDirectory,[string]$Segment)
$ErrorActionPreference='Stop'
$name=if ($Segment) { "demo-netbird-ipv4_$Segment" } else { 'demo-netbird-ipv4' }
$output=Join-Path $RunDirectory "pcap\$name.pcap"
$job=Start-Process $env:FAKE_PYTHON -ArgumentList @("`"$env:FAKE_DUMPCAP`"",'-w',"`"$output`"") -WindowStyle Hidden -PassThru
try {
    while (-not (Test-Path -LiteralPath $StopFile)) {
        if ($job.HasExited) { throw "fake capture exited" }
        Start-Sleep -Milliseconds 300
    }
} finally {
    if (-not $job.HasExited) { Stop-Process -Id $job.Id; $job.WaitForExit() }
}
"""

# Writes header-only RAW IPv4 records, half a record at a time, so that being
# killed often leaves a partial one behind.
FAKE_DUMPCAP = f"""
import os, socket, struct, sys, time
path = sys.argv[sys.argv.index('-w') + 1]
path = path[:-5] + '_00001_' + time.strftime('%Y%m%d%H%M%S') + '.pcap'
def frame(sport, dport):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 540, 1, 0, 64, 6, 0,
                     socket.inet_aton('{PEER}'), socket.inet_aton('{GATEWAY}'))
    return ip + struct.pack('!HHIIBBHHH', sport, dport, 1, 1, 0x50, 0x18, 1000, 0, 0)
with open(path, 'wb') as out:
    out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 40, 101))
    pending = b''
    while True:
        now = time.time()
        head = struct.pack('<IIII', int(now), int(now % 1 * 1e6), 40, 554)
        record = head + frame(50000, 11434) + head + frame(50001, 18080) + head + frame(50002, 11434)
        out.write(pending + record[:-20])
        pending = record[-20:]
        out.flush()
        time.sleep(0.2)
"""

FAKE_CLI = f"""
import json, os, runpy, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
REAL = {str(REPO / 'src' / 'anchorgate')!r}
command = sys.argv[1]
if command in ('proclog', 'sink', 'serve'):
    with open(os.path.join(os.environ['FAKE_FLAGS'], 'env-' + command), 'a') as fh:
        fh.write(os.environ.get('ANCHORGATE_ATTRIBUTION', 'unset') + '\\n')

def both(row):
    now = time.time()
    return [dict(row, ts=now, observer='legacy'), dict(row, ts=now, seen_until=now + 1, observer='lifetime')]

if command == 'proclog':
    out = Path(sys.argv[sys.argv.index('--out') + 1].strip('"'))
    while True:  # Ollama answering the device
        with (out / '20261226T00.jsonl').open('a') as fh:
            for row in both(dict(pid=900, process_name='ollama.exe', laddr='{GATEWAY}', lport=11434,
                                 raddr='{PEER}', rport=50000)):
                fh.write(json.dumps(row) + '\\n')
        time.sleep(1)
elif command == 'sink':
    time.sleep(3600)
elif command == 'serve':
    from anchorgate.schemas import DeviceBatch
    from anchorgate.store import Store
    db = sys.argv[sys.argv.index('--db') + 1].strip('"')
    assert '--no-watch' in sys.argv
    store = Store(db, wal=True)
    origin = float(os.environ['FAKE_ORIGIN'])
    def post():
        # The upload connection is too short for the legacy sampler, as it mostly is for real.
        common = dict(process_name='python', laddr='{PEER}', raddr='{GATEWAY}')
        model = both(dict(common, pid=4242, lport=50000, rport=11434))
        asks = both(dict(common, pid=4343, lport=50002, rport=11434))  # B queries the model first
        upload = asks + both(dict(common, pid=4343, lport=50001, rport=18080))[1:]
        store.add_device_batch('nebula', DeviceBatch(
            os='Linux', device_ip='{PEER}', clock_offset=0.0, records=model + upload,
            runs=[dict(run_id='A-0123456789ab', pid=4242, role='A', start=origin - 60, end=origin + 600),
                  dict(run_id='B-0123456789ab', pid=4343, role='B', start=origin - 60, end=origin + 600)]))

    def keep_posting():
        while True:
            post()
            time.sleep(1)

    post()
    threading.Thread(target=keep_posting, daemon=True).start()
    flags = Path(os.environ['FAKE_FLAGS'])
    last = [time.time()]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if not (flags / 'peer_silent').exists():
                last[0] = time.time()
            if self.path.endswith('/status'):
                value = {{'model_loaded': True}}
            else:
                value = [{{'gateway': True, 'ip': 'x', 'last_seen': time.time()}},
                         {{'gateway': False, 'ip': '{PEER}', 'last_seen': last[0]}}]
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    ThreadingHTTPServer(('127.0.0.1', int(os.environ['FAKE_PORT'])), Handler).serve_forever()
else:
    runpy.run_path(os.path.join(REAL, 'cli.py'), run_name='__main__')
"""


def build_root(root: Path) -> None:
    win = root / 'scripts/win'
    win.mkdir(parents=True)
    for name in ('demo-start.ps1', 'demo-stop.ps1', 'ollama-demo.ps1'):
        shutil.copyfile(REPO / 'scripts/win' / name, win / name)
    pin = root / 'docker/demo/ollama-version.txt'
    pin.parent.mkdir(parents=True)
    shutil.copyfile(REPO / 'docker/demo/ollama-version.txt', pin)
    (win / 'netbird-demo.ps1').write_text(FAKE_NETBIRD, encoding='utf-8')
    (win / 'netbird-firewall.ps1').write_text('function Assert-NetBirdFirewall($Adapter) {}', encoding='utf-8')
    (win / 'capture.ps1').write_text(FAKE_CAPTURE, encoding='utf-8')
    (win / 'test2-preflight.ps1').write_text(
        'param([string]$PeerIP,[switch]$Quick)\n'
        'Write-Host \'{"Name":"wt0","Address":"%s"}\'\n' % GATEWAY, encoding='utf-8')
    package = root / 'src/anchorgate'
    package.mkdir(parents=True)
    real = REPO / 'src/anchorgate'
    (package / '__init__.py').write_text(f"__version__ = 'dry'\n__path__.append({str(real)!r})\n", encoding='utf-8')
    (package / 'cli.py').write_text(FAKE_CLI, encoding='utf-8')
    (root / 'dumpcap_fake.py').write_text(FAKE_DUMPCAP, encoding='utf-8')
    (root / 'flags').mkdir()


def run(root: Path, model: Path, shell: str, seconds: float = 34) -> tuple[int, dict]:
    build_root(root)
    sys.path[:0] = [str(REPO / 'scripts'), str(REPO / 'src')]
    import psutil
    import test2_gateway as module
    from test2_common import UTC, Window

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    module.LOCAL_API = f'http://127.0.0.1:{port}'
    module.TICK_S, module.PEER_SILENT_S, module.MIN_USEFUL_S = 1, 4, 5
    module.RESTART_DELAYS_S = (1, 1, 1)
    real_request = module.request_json

    def request(url, timeout, body=None):
        if url.startswith(module.OLLAMA):
            if url.endswith('generate'):
                return {'done': True}
            return {'models': [{'name': module.MODEL}]}
        return real_request(url, timeout, body)

    module.request_json = request
    start = datetime.now(timezone.utc) + timedelta(seconds=2)
    end = start + timedelta(seconds=seconds)
    window = Window(start, end, start + timedelta(seconds=8), end - timedelta(seconds=2))
    os.environ.update(FAKE_PYTHON=sys.executable, FAKE_DUMPCAP=str(root / 'dumpcap_fake.py'),
                      FAKE_PORT=str(port), FAKE_ORIGIN=str(start.timestamp()), FAKE_FLAGS=str(root / 'flags'),
                      ANCHORGATE_DEMO_MODEL=str(model))
    args = argparse.Namespace(peer=PEER, shell=shutil.which(shell), hours=0.17, check_only=False)

    class DryGateway(module.Gateway):
        def capture_processes(self):
            prefix = os.path.normcase(str(self.run / 'pcap' / module.CAPTURE_NAME))
            return [p for p in psutil.process_iter(['cmdline'])
                    if any('dumpcap_fake' in a for a in p.info['cmdline'] or [])
                    and any(os.path.normcase(a).startswith(prefix) for a in p.info['cmdline'] or [])]

        def adapter_up(self):
            return True

        def netbird_note(self):
            return ' (dry run)'

    gateway = DryGateway(args, window, root=root)
    injected: list[str] = []

    def faults():
        flags = root / 'flags'
        while not gateway.parts and not gateway.stopped:
            time.sleep(0.2)
        began = time.time()
        steps = [(2, 'kill serve', lambda: module.kill([module.process_for(gateway.parts['serve'].job)])),
                 (6, 'kill capture', lambda: module.kill(gateway.capture_processes())),
                 (11, 'silence peer', lambda: (flags / 'peer_silent').touch()),
                 (18, 'peer back', lambda: (flags / 'peer_silent').unlink())]
        for after, name, action in steps:
            time.sleep(max(0, began + after - time.time()))
            action()
            injected.append(name)

    threading.Thread(target=faults, daemon=True).start()
    with module.runner_lock(gateway.collection / 'runner.lock'):
        code = gateway.execute()
    status = json.loads((gateway.collection / 'status.json').read_text(encoding='utf-8'))
    status['injected'] = injected
    status['job_environment'] = {p.name[4:]: p.read_text().split() for p in (root / 'flags').glob('env-*')}
    return code, status


if __name__ == '__main__':
    target, model_path, shell_name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    code, status = run(target, model_path, shell_name)
    print((target / 'data/collection/test2-netbird/STATUS.md').read_text(encoding='utf-8'))
    print(f'exit {code}; injected {status["injected"]}')
    print('environment ' + json.dumps(status['job_environment'], sort_keys=True))
    sys.exit(code)
