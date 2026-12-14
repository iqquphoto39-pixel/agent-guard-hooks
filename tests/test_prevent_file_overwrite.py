"""Tests for hooks/prevent_file_overwrite.py."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks" / "prevent_file_overwrite.py"


def _run(payload: dict, extra_env: dict[str, str] | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_PROTECT_OVERWRITE_")}
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_denies_write_over_existing_nonempty_protected_file(tmp_path):
    target = tmp_path / "tasks" / "task-01.md"
    target.parent.mkdir()
    target.write_text("existing content\n", encoding="utf-8")

    res = _run(
        {"tool_name": "Write", "tool_input": {"file_path": str(target)}, "cwd": str(tmp_path)},
        {"AGENT_GUARD_PROTECT_OVERWRITE_GLOBS": "tasks/*.md"},
    )
    assert res["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_denies_antigravity_write_file_and_shell_redirect(tmp_path):
    target = tmp_path / "adr" / "001.md"
    target.parent.mkdir()
    target.write_text("existing decision\n", encoding="utf-8")
    env = {"AGENT_GUARD_PROTECT_OVERWRITE_DIRS": str(target.parent)}

    res_write = _run(
        {
            "conversationId": "conv-3",
            "hookEventName": "PreToolUse",
            "cwd": str(tmp_path),
            "toolCall": {"name": "write_file", "args": {"Path": str(target)}},
        },
        env,
    )
    assert res_write["decision"] == "deny"

    res_redirect = _run(
        {
            "conversationId": "conv-3",
            "hookEventName": "PreToolUse",
            "cwd": str(tmp_path),
            "toolCall": {"name": "run_command", "args": {"CommandLine": f"echo hi > {target}"}},
        },
        env,
    )
    assert res_redirect["decision"] == "deny"


def test_allows_new_file_empty_reservation_append_and_edit(tmp_path):
    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()
    empty_file = tasks_dir / "reserved.md"
    empty_file.write_text("", encoding="utf-8")
    existing = tasks_dir / "existing.md"
    existing.write_text("hello\n", encoding="utf-8")
    new_file = tasks_dir / "new.md"
    env = {"AGENT_GUARD_PROTECT_OVERWRITE_GLOBS": "tasks/*.md"}

    assert _run({"tool_name": "Write", "tool_input": {"file_path": str(empty_file)}}, env) == {}
    assert _run({"tool_name": "Write", "tool_input": {"file_path": str(new_file)}}, env) == {}
    assert _run({"tool_name": "Edit", "tool_input": {"file_path": str(existing)}}, env) == {}
    assert _run({"tool_name": "Bash", "tool_input": {"command": f"echo line >> {existing}"}}, env) == {}


def test_noop_when_unconfigured(tmp_path):
    target = tmp_path / "tasks" / "task-01.md"
    target.parent.mkdir()
    target.write_text("content\n", encoding="utf-8")
    assert _run({"tool_name": "Write", "tool_input": {"file_path": str(target)}}) == {}


def test_denies_shell_copy_over_existing_protected_file(tmp_path):
    src = tmp_path / "draft.md"
    src.write_text("new draft\n", encoding="utf-8")
    dst = tmp_path / "tasks" / "task-02.md"
    dst.parent.mkdir()
    dst.write_text("existing task\n", encoding="utf-8")

    res = _run(
        {"tool_name": "Bash", "tool_input": {"command": f"cp {src} {dst}"}, "cwd": str(tmp_path)},
        {"AGENT_GUARD_PROTECT_OVERWRITE_GLOBS": "tasks/*.md"},
    )
    assert res["hookSpecificOutput"]["permissionDecision"] == "deny"
