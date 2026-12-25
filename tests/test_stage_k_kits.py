"""Real local Git bundles, stubbed installers and OpenCode."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_resume_bundle_checkout(tmp_path):
    setup = load_script('setup-device')
    source = tmp_path / 'source'
    source.mkdir()
    kit = tmp_path / 'kit with spaces'
    target = kit / 'AnchorGate-device'
    target.mkdir(parents=True)

    def git(*args, cwd=source):
        return subprocess.check_output(['git', *args], cwd=cwd, text=True).strip()

    def bundle(content):
        (source/'file').write_text(content)
        git('add', 'file')
        git('-c', 'user.name=Test', '-c', 'user.email=kit@example.test',
            'commit', '--no-gpg-sign', '-m', content)
        git('bundle', 'create', str(kit/'p5-demo.bundle'), 'refs/heads/main')

    git('init', '-b', 'main')
    bundle('v1')
    git('init', cwd=target)  # interrupted before fetch
    assert setup.checkout(kit) == target
    assert (target/'file').read_text() == 'v1'
    (target/'keep').write_text('local')
    assert setup.checkout(kit) == target
    bundle('v2')
    setup.checkout(kit)
    assert git('rev-parse', 'HEAD', cwd=target) == git('rev-parse', 'main')
    assert (target/'keep').read_text() == 'local'
    (target/'file').write_text('teammate edits')
    bundle('v3')
    with pytest.raises(SystemExit, match='local edits'):
        setup.checkout(kit)
    assert (target/'file').read_text() == 'teammate edits'


def test_install_resumes_each_step_without_running_pip(tmp_path, monkeypatch):
    setup = load_script('setup-device')
    (tmp_path/'pyproject.toml').write_text('[project.optional-dependencies]\ndevice=["httpx>=0.27","psutil>=5.9"]')
    run = Mock()
    monkeypatch.setattr(setup.subprocess, 'run', run)
    # Interrupted venv, missing dependencies, no console script.
    monkeypatch.setattr(setup, 'probe', Mock(side_effect=[False, True, False]))
    setup.install(tmp_path)
    venv, deps, editable = [c.args[0] for c in run.call_args_list]
    assert 'venv' in venv
    for cmd in (deps, editable):
        assert cmd[4:9] == ['install', '--retries', '10', '--timeout', '60']
    assert deps[-2:] == ['httpx>=0.27','psutil>=5.9']
    assert editable[-3:] == ['--no-deps', '-e', tmp_path]
    # Dependencies already installed when editable installation failed.
    run.reset_mock()
    monkeypatch.setattr(setup, 'probe', Mock(return_value=True))
    setup.install(tmp_path)
    run.assert_called_once_with(editable, check=True)
    # Completed kit should be usable without installing anything again.
    cli = tmp_path/'.venv'/('Scripts/anchorgate.exe' if os.name == 'nt' else 'bin/anchorgate')
    cli.parent.mkdir(parents=True)
    cli.touch()
    run.reset_mock()
    setup.install(tmp_path)
    run.assert_not_called()


@pytest.mark.parametrize('version', ['1.9.9', '1.17.9', 'v1.19.4', '1.19.5', '1.20.0', 'OpenCode v2.0.0', 'garbage'])
def test_opencode_version(version, monkeypatch):
    device = load_script('device-check')
    monkeypatch.setattr(device.shutil, 'which', lambda name: 'opencode')
    monkeypatch.setattr(device.subprocess, 'run', Mock(return_value=Mock(stdout=version, stderr='')))
    if version in ('1.19.5', '1.20.0', 'OpenCode v2.0.0'):
        device.check_opencode(required=True)
    else:
        with pytest.raises(SystemExit, match='1.19.5'):
            device.check_opencode(required=False)


def test_open_code_optional_only_on_mac(monkeypatch):
    device = load_script('device-check')
    monkeypatch.setattr(device.shutil, 'which', lambda name: None)
    device.check_opencode(required=False)
    with pytest.raises(SystemExit, match='1.19.5'):
        device.check_opencode(required=True)
    assert '--require-opencode' in (ROOT/'scripts/win/device-check.ps1').read_text()
    assert '--require-opencode' not in (ROOT/'scripts/device-check.sh').read_text()
