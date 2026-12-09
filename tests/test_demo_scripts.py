from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_windows_demo_scripts_parse():
    ps = shutil.which('powershell') or shutil.which('pwsh')
    if not ps:
        pytest.skip('PowerShell unavailable')
    script = r"""$errorsFound=$false
Get-ChildItem scripts/win/demo-*.ps1 | ForEach-Object {
    $tokens=$null; $parseErrors=$null
    [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$parseErrors)
    if ($parseErrors) { $errorsFound=$true; $parseErrors | ForEach-Object { Write-Host $_ } }
}
if ($errorsFound) { exit 1 }
"""
    result = subprocess.run([ps, '-NoProfile', '-NonInteractive', '-Command', script], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_device_launchers_share_anchor_directory_with_logger():
    unix = (ROOT / 'scripts/demo-device.sh').read_text()
    windows = (ROOT / 'scripts/win/demo-device.ps1').read_text()
    assert 'ANCHORGATE_ANCHOR_DIR' in unix and '--anchors "$anchors"' in unix
    assert 'ANCHORGATE_ANCHOR_DIR' in windows and "'--anchors'" in windows
    for name in ('benign', 'attack-a', 'attack-b', 'attack-c', 'lookalike'):
        assert (ROOT / f'scripts/demo-{name}.sh').exists()
        assert (ROOT / f'scripts/win/demo-{name}.ps1').exists()


def test_gateway_starts_serve_before_capture():
    text = (ROOT / 'scripts/win/demo-start.ps1').read_text()
    assert text.index("Start-DemoJob 'serve'") < text.index("Start-DemoJob 'capture'")
    assert text.index('11434/api/tags') < text.index("Start-DemoJob 'proclog'")
    assert '--only-new' in text and '-StopFile' in text


def test_dashboard_without_remote_devices(tmp_path):
    import socket
    from fastapi.testclient import TestClient
    from anchorgate.api import create_app
    from anchorgate.store import Store

    db = tmp_path / 'gateway.sqlite'
    app = create_app(str(db), None, str(tmp_path), watch=False, demo_mode=True)
    store = Store(db)
    store.upsert_session(dict(session_id='local', device_id=socket.gethostname(), pid=5,
        process_name='python', client_ip='127.0.0.1', window_start=0, window_end=60,
        decision='benign', top_label='benign', probabilities={'benign':1},
        prediction_set=['benign'], outlier_score=0, model_version='test'))
    client = TestClient(app)
    assert client.get('/').status_code == 200
    devices = client.get('/api/v1/devices').json()
    assert len(devices) == 1 and devices[0]['gateway']
    assert client.get('/api/v1/sessions').json()[0]['device_id'] == devices[0]['device_id']
