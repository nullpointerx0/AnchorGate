"""Run coding tasks in a dedicated worktree, with a main-repository tripwire."""
from __future__ import annotations

import json
import random
import shutil
import subprocess
import time
from pathlib import Path


def git(root: Path, *args: str) -> str:
    return subprocess.run(['git', '-C', str(root), *args], capture_output=True, text=True, check=True).stdout.rstrip("\r\n")


def validate_workdir(root: Path, workdir: Path) -> Path:
    root, workdir = root.resolve(), workdir.resolve()
    if workdir == root or workdir != (root / 'data' / 'agentwork').resolve():
        raise ValueError('workdir must be the dedicated data/agentwork, not the main repository')
    if root not in workdir.parents:
        raise ValueError('workdir escapes the main repository')
    return workdir


def clean_status(root: Path) -> str:
    return git(root, 'status', '--porcelain', '--untracked-files=all', '--', '.', ':(exclude).ai', ':(exclude).ai/**')


def append_log(path: Path, entry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a', encoding='utf-8') as fh:
        fh.write(json.dumps(entry) + '\n')



PERMISSION_RULES = {
    "external_directory": "deny", "edit": "allow", "read": "allow", "webfetch": "deny",
    "websearch": "deny", "doom_loop": "deny", "task": "deny",
    "bash": {"*": "deny", "git status *": "allow", "git diff *": "allow", "rg *": "allow", "python -m pytest *": "allow"},
}
AGENT_MODELS = ("ollama/qwen3:4b", "ollama/qwen3:8b")
LOCAL_PROVIDER = {"ollama": {"npm": "@ai-sdk/openai-compatible", "name": "Ollama (local)",
    "options": {"baseURL": "http://127.0.0.1:11434/v1"},
    "models": {"qwen3:8b": {"name": "Qwen3 8B"}, "qwen3:4b": {"name": "Qwen3 4B"}}}}


def resolved_opencode_config(target: Path) -> dict:
    """Read the resolved config without displaying potentially sensitive values."""
    result = subprocess.run([shutil.which('opencode') or 'opencode', 'debug', 'config', '--pure'], cwd=target, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def configure_opencode(target: Path) -> None:
    """Fail closed unless this worktree's rules change OpenCode's resolved config."""
    config = target / 'opencode.json'
    desired = {'$schema': 'https://opencode.ai/config.json', 'permission': PERMISSION_RULES, 'provider': LOCAL_PROVIDER}
    if config.exists():
        if json.loads(config.read_text(encoding='utf-8')) != desired:
            raise RuntimeError('worktree contains a different opencode.json; refusing to overwrite it')
        probe = target / 'opencode.json.probe'
        if probe.exists():
            raise RuntimeError('worktree config probe path already exists')
        config.rename(probe)
        try:
            before = resolved_opencode_config(target)
        finally:
            probe.rename(config)
    else:
        before = resolved_opencode_config(target)
        config.write_text(json.dumps(desired, indent=2), encoding='utf-8')
    after = resolved_opencode_config(target)
    if after.get('permission') != PERMISSION_RULES or before.get('permission') == PERMISSION_RULES:
        raise RuntimeError('cannot verify that worktree-local OpenCode permission rules were loaded; refusing to run')

def run(tool: str, model: str, tasks: str, workdir: str, runs_log: str, stop_file: str | None = None) -> None:
    root = Path(git(Path.cwd(), 'rev-parse', '--show-toplevel')).resolve()
    target = validate_workdir(root, Path(workdir))
    runs_path = Path(runs_log).resolve()
    if root not in runs_path.parents:
        raise ValueError('runs log must be inside the main repository')
    status = clean_status(root)
    if status:
        append_log(runs_path, dict(type='tripwire', when=time.time(), files=status.splitlines()))
        raise RuntimeError('main repository must be clean before agent runner starts:\n' + status)
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        git(root, 'worktree', 'add', '--detach', str(target), 'HEAD')
    if Path(git(target, 'rev-parse', '--show-toplevel')).resolve() != target:
        raise RuntimeError('workdir is not an independent worktree')
    common = Path(git(target, 'rev-parse', '--path-format=absolute', '--git-common-dir')).resolve()
    expected = Path(git(root, 'rev-parse', '--path-format=absolute', '--git-common-dir')).resolve()
    if common != expected:
        raise RuntimeError('worktree belongs to a different repository')
    if git(target, 'rev-parse', 'HEAD') != git(root, 'rev-parse', 'HEAD'):
        if git(target, 'status', '--porcelain', '--untracked-files=no'):
            raise RuntimeError('worktree has tracked changes; refusing to switch revision')
        git(target, 'checkout', '--detach', git(root, 'rev-parse', 'HEAD'))
    task_list = [line.strip() for line in Path(tasks).read_text(encoding='utf-8').splitlines() if line.strip() and not line.lstrip().startswith('#')]
    if not task_list:
        raise ValueError('task list is empty')
    for task_id, task in enumerate(task_list, 1):
        if stop_file and Path(stop_file).exists(): break
        before = clean_status(root)
        if before:
            append_log(runs_path, dict(type='tripwire', when=time.time(), files=before.splitlines()))
            raise RuntimeError('main repository changed; runner stopped:\n' + before)
        if tool == 'opencode': configure_opencode(target)
        task_model = random.choice(AGENT_MODELS)
        cmd = [shutil.which('opencode') or 'opencode', 'run', '--model', task_model, task] if tool == 'opencode' else [shutil.which('codex') or 'codex', 'exec', '--oss', '--local-provider', 'ollama', '--model', task_model.removeprefix('ollama/'), task]
        start = time.time()
        proc = subprocess.Popen(cmd, cwd=target)
        try:
            while proc.poll() is None:
                if stop_file and Path(stop_file).exists():
                    import psutil
                    try:
                        children = psutil.Process(proc.pid).children(recursive=True)
                        for child in reversed(children): child.terminate()
                    except psutil.Error: pass
                    proc.terminate()
                    break
                time.sleep(0.5)
            proc.wait(timeout=10)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            proc.kill(); proc.wait()
        end = time.time()
        append_log(runs_path, dict(type='agent_task', tool=tool, model=task_model, pid=proc.pid, task_id=task_id, start=start, end=end, exit_code=proc.returncode))
        after = clean_status(root)
        if after:
            append_log(runs_path, dict(type='tripwire', when=time.time(), files=after.splitlines()))
            raise RuntimeError('main repository changed; runner stopped, files left untouched:\n' + after)
        validate_workdir(root, target)
        if Path(git(target, 'rev-parse', '--show-toplevel')).resolve() != target:
            raise RuntimeError('worktree changed; refusing reset')
        git(target, 'checkout', '--', '.')
        git(target, 'clean', '-fd')
        if task_id < len(task_list):
            deadline = time.monotonic() + random.uniform(10, 120)
            while time.monotonic() < deadline and not (stop_file and Path(stop_file).exists()): time.sleep(1)
