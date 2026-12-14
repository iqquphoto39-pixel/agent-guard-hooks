"""Tests for hooks/check_hooks_sync.py (directory mode, Git mode, CI mode, and hook JSON mode)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks" / "check_hooks_sync.py"


def _run_ci(canonical: Path, live: Path) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK), "--ci", "--canonical", str(canonical), "--live", str(live)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return proc.returncode, proc.stdout


def _run_hook(canonical: Path, live: Path, payload: dict) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK), "--canonical", str(canonical), "--live", str(live)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def _populate(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _git(repo: Path, *args: str) -> bytes:
    env = dict(
        os.environ,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_AUTHOR_NAME="placeholder",
        GIT_AUTHOR_EMAIL="placeholder@invalid",
        GIT_COMMITTER_NAME="placeholder",
        GIT_COMMITTER_EMAIL="placeholder@invalid",
    )
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env).stdout


def _make_git_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    hooks = repo / "hooks"
    hooks.mkdir()
    (hooks / "a.py").write_bytes(b"print('ok')\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "initial")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo, hooks


def test_identical_dirs_pass_ci_and_return_empty_hook_json(tmp_path):
    files = {"a.py": "print(1)\n", "sub/b.py": "print(2)\n"}
    canon = _populate(tmp_path / "canon", files)
    live = _populate(tmp_path / "live", files)

    rc, out = _run_ci(canon, live)
    assert rc == 0 and "OK" in out

    rc_h, data = _run_hook(canon, live, {"hook_event_name": "SessionStart"})
    assert rc_h == 0 and data == {}


def test_detects_mismatch_live_only_and_canonical_only(tmp_path):
    canon = _populate(tmp_path / "canon", {"a.py": "1\n", "only_canon.py": "c\n"})
    live = _populate(tmp_path / "live", {"a.py": "2\n", "only_live.py": "l\n"})

    rc, out = _run_ci(canon, live)
    assert rc == 1
    assert "Hash mismatch" in out and "a.py" in out
    assert "only_live.py" in out and "only_canon.py" in out

    # Hook mode always exits 0 and emits protocol-specific context injection.
    rc_claude, data_claude = _run_hook(canon, live, {"hook_event_name": "SessionStart"})
    assert rc_claude == 0
    assert "Drift detected" in data_claude["hookSpecificOutput"]["additionalContext"]

    rc_agy, data_agy = _run_hook(canon, live, {"conversationId": "c1", "hookEventName": "SessionStart"})
    assert rc_agy == 0
    assert "Drift detected" in data_agy["injectSteps"][0]["systemMessage"]["systemMessage"]


def test_exclusions_and_crlf_normalization(tmp_path):
    repo, hooks = _make_git_repo(tmp_path)
    (hooks / "a.py").write_bytes(b"print('ok')\r\n")
    (hooks / "__pycache__").mkdir()
    (hooks / "__pycache__" / "a.pyc").write_bytes(b"bin")
    (hooks / "temp.bak").write_text("backup", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK), "--ci", "--repo", str(repo), "--live", str(hooks)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_git_uncommitted_and_behind_detection(tmp_path):
    repo, hooks = _make_git_repo(tmp_path)
    old = _git(repo, "rev-parse", "HEAD").strip().decode()
    (hooks / "a.py").write_bytes(b"print('v2')\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "v2")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    _git(repo, "checkout", "-q", "--detach", old)
    (hooks / "a.py").write_bytes(b"print('dirty')\n")

    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK), "--ci", "--repo", str(repo), "--live", str(hooks)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 1
    assert "Uncommitted local changes" in proc.stdout
    assert "behind origin/main" in proc.stdout


def test_missing_directory_fails_ci_but_fails_open_in_hook_mode(tmp_path):
    canon = _populate(tmp_path / "canon", {"a.py": "1\n"})
    missing = tmp_path / "does_not_exist"

    rc_ci, _ = _run_ci(canon, missing)
    assert rc_ci == 1

    rc_hook, data = _run_hook(canon, missing, {"hook_event_name": "SessionStart"})
    assert rc_hook == 0 and data == {}


def test_walk_errors_raise(monkeypatch, tmp_path):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from hooks import check_hooks_sync as mod

    def broken_walk(root, onerror):
        onerror(PermissionError("denied"))
        yield  # pragma: no cover

    monkeypatch.setattr(mod.os, "walk", broken_walk)
    with pytest.raises(PermissionError):
        mod._collect(tmp_path)
