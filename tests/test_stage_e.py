from pathlib import Path
import subprocess
import sys
import zipfile
from fastapi.testclient import TestClient
from anchorgate.api import create_app
from anchorgate.dashboard_data import provider
import pandas as pd

ROOT=Path(__file__).resolve().parents[1]


def test_uplink_is_separate_from_demo_interface():
    capture=(ROOT/'scripts/win/capture.ps1').read_text()
    start=(ROOT/'scripts/win/demo-start.ps1').read_text()
    assert "if ($UplinkInterface) { $UplinkInterface } else { $NetworkInterface }" in capture
    assert "'-i', \"`\"$hostedInterface`\"\"" in capture
    assert "'-i', \"`\"$NetworkInterface`\"\"" in capture
    assert "'-UplinkInterface'" in start


def test_hosted_provider_uses_observed_sni():
    packets=pd.DataFrame({'server_port':[443,443], 'sni':['api.openai.com','api.anthropic.com']})
    assert provider(packets)=='OpenAI, Anthropic'


def test_local_font_endpoints_and_missing_font(tmp_path):
    client=TestClient(create_app(str(tmp_path/'test.sqlite'),None,str(tmp_path),watch=False))
    for name in ['Geist.ttf','GeistMono.ttf']:
        result=client.get('/static/fonts/'+name)
        assert result.status_code==200 and len(result.content)>1000
    assert client.get('/static/fonts/other.ttf').status_code==404
    html=client.get('/').text
    assert '/static/fonts/Geist.ttf' in html and 'fonts.googleapis.com' not in html


def test_role_kit_contents_and_shell_line_endings(tmp_path):
    bundle=tmp_path/'dummy.bundle'; bundle.write_bytes(b'local-test')
    result=subprocess.run([sys.executable,str(ROOT/'scripts/build_demo_kits.py'),'--bundle',str(bundle),'--out',str(tmp_path)],capture_output=True,text=True)
    assert result.returncode==0, result.stderr
    with zipfile.ZipFile(tmp_path/'kit-teammate-b-macos.zip') as z:
        assert 'setup-device.py' in z.namelist()
        assert b'xattr -dr com.apple.quarantine .' in z.read('RUNSHEET.md')
        assert {'p5-demo.bundle','setup-device.sh','device-check.sh','demo-attack-a.sh','demo-attack-b.sh','demo-attack-c.sh','demo-lookalike.sh','RUNSHEET.md'} <= set(z.namelist())
        for name in z.namelist():
            if name.endswith('.sh'): assert b'\r\n' not in z.read(name)
    with zipfile.ZipFile(tmp_path/'kit-teammate-a-windows.zip') as z:
        assert 'setup-device.py' in z.namelist()
        assert b'Get-ChildItem -Recurse | Unblock-File' in z.read('RUNSHEET.md')
        cmd=z.read('run-me-first.cmd')
        assert b'\r\n' in cmd and b'\n' not in cmd.replace(b'\r\n',b'')
        assert b'-ExecutionPolicy Bypass -File "%~dp0setup-device.ps1"' in cmd
        assert cmd.index(b'%ERRORLEVEL%') < cmd.index(b'pause') < cmd.index(b'exit /b %setupCode%')
        assert {'p5-demo.bundle','setup-device.ps1','device-check.ps1','demo-benign.ps1','RUNSHEET.md'} <= set(z.namelist())
