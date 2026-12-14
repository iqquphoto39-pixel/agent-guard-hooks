"""Tests for hooks/prevent_env_commit.py across Claude Code, Codex CLI, and Antigravity CLI."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks" / "prevent_env_commit.py"


def _run(payload: dict | str) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    proc = subprocess.run(
        [sys.executable, "-B", str(HOOK)],
        input=raw,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_denies_dotenv_in_claude_payload():
    res = _run({"tool_name": "Bash", "tool_input": {"command": "git add .env"}})
    out = res["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "deny"
    assert ".env" in out["permissionDecisionReason"]


def test_denies_dotenv_local_in_codex_payload():
    res = _run({
        "turn_id": "turn-1",
        "tool_name": "Bash",
        "tool_input": {"command": "git -C /tmp/project add config/.env.production"},
    })
    assert res["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_denies_dotenv_in_antigravity_payload():
    res = _run({
        "conversationId": "conv-1",
        "hookEventName": "PreToolUse",
        "toolCall": {
            "id": "call-1",
            "name": "run_command",
            "args": {"CommandLine": "git stage -- .env.local"},
        },
    })
    assert res["decision"] == "deny"
    assert ".env.local" in res["reason"]
    assert "hookSpecificOutput" not in res


def test_allows_placeholder_templates():
    for fname in (".env.example", ".env.template", ".env.sample", "sub/.env.example"):
        res = _run({"tool_name": "Bash", "tool_input": {"command": f"git add {fname}"}})
        assert res == {}, f"Expected allow for {fname}"


def test_allows_non_env_files_and_non_shell_tools():
    assert _run({"tool_name": "Bash", "tool_input": {"command": "git add README.md src/app.py"}}) == {}
    assert _run({"tool_name": "Bash", "tool_input": {"command": "git status"}}) == {}
    assert _run({"tool_name": "Read", "tool_input": {"file_path": ".env"}}) == {}
    assert _run("not-json") == {}


def _denied(command: str) -> bool:
    res = _run({"tool_name": "Bash", "tool_input": {"command": command}})
    return bool(res) and res["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_denies_case_variants():
    assert _denied("git add .ENV")
    assert _denied("git add config/.Env.local")
    assert not _denied("git add .ENV.EXAMPLE")


def test_denies_globs_that_match_env():
    assert _denied("git add .en*")
    assert _denied("git add '*.env*'")
    assert _denied("git add .e?v")
    assert _denied("git add .[e]nv")
    assert _denied("git add .env.*")


def test_allows_benign_globs_and_bulk_adds():
    assert not _denied("git add .")
    assert not _denied("git add -A")
    assert not _denied("git add src/*")
    assert not _denied("git add *.py")
    assert not _denied("git add .env.example .env.template .env.sample")
    assert not _denied("git add .env.exa*")


def test_denies_after_background_ampersand():
    assert _denied("sleep 1 & git add .env")
    assert _denied("echo hi &git add .env")
    assert not _denied("echo hi 2>&1 && git add README.md")
    assert not _denied("echo hi &> /dev/null; git add README.md")


def test_denies_wrapped_commands():
    assert _denied("env VAR=x git add .env")
    assert _denied("env -i FOO=1 git add .env")
    assert _denied("command git add .env")
    assert _denied('bash -c "git add .env"')
    assert _denied("sh -c 'git add .env'")
    assert _denied("sh -lc 'echo ok; git add .env.production'")
    assert _denied("bash -c \"sh -c 'git add .env'\"")
    assert not _denied("bash -c 'git add README.md'")
