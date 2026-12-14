"""Tests for hooks/prevent_repeated_workflow_trigger.py."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hooks import prevent_repeated_workflow_trigger as mod  # noqa: E402


def test_denies_after_two_consecutive_failures_claude(monkeypatch):
    monkeypatch.delenv(mod.BYPASS_ENV, raising=False)
    monkeypatch.setattr(
        mod,
        "fetch_recent_runs",
        lambda repo, cwd=None: [
            {"status": "completed", "conclusion": "failure", "workflowName": "CI"},
            {"status": "completed", "conclusion": "failure", "workflowName": "CI"},
            {"status": "completed", "conclusion": "success", "workflowName": "CI"},
        ],
    )
    res = mod.check_payload({
        "tool_name": "Bash",
        "tool_input": {"command": "gh workflow run ci --repo org/repo"},
    })
    assert res["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "last 2 completed runs failed" in res["hookSpecificOutput"]["permissionDecisionReason"]


def test_denies_in_antigravity_format(monkeypatch):
    monkeypatch.delenv(mod.BYPASS_ENV, raising=False)
    monkeypatch.setattr(
        mod,
        "fetch_recent_runs",
        lambda repo, cwd=None: [
            {"status": "completed", "conclusion": "failure", "workflowName": "Deploy"},
            {"status": "completed", "conclusion": "failure", "workflowName": "Deploy"},
        ],
    )
    res = mod.check_payload({
        "conversationId": "conv-2",
        "hookEventName": "PreToolUse",
        "toolCall": {
            "name": "run_command",
            "args": {"CommandLine": "gh pr merge 42 --repo org/repo"},
        },
    })
    assert res["decision"] == "deny"
    assert "hookSpecificOutput" not in res


def test_allows_when_streak_below_limit(monkeypatch):
    monkeypatch.delenv(mod.BYPASS_ENV, raising=False)
    monkeypatch.setattr(
        mod,
        "fetch_recent_runs",
        lambda repo, cwd=None: [
            {"status": "completed", "conclusion": "failure", "workflowName": "CI"},
            {"status": "completed", "conclusion": "success", "workflowName": "CI"},
        ],
    )
    res = mod.check_payload({
        "tool_name": "Bash",
        "tool_input": {"command": "gh workflow run ci --repo org/repo"},
    })
    assert res == {}


def test_allows_with_explicit_bypass_or_unrelated_command(monkeypatch):
    monkeypatch.setattr(
        mod,
        "fetch_recent_runs",
        lambda repo, cwd=None: [
            {"status": "completed", "conclusion": "failure", "workflowName": "CI"},
            {"status": "completed", "conclusion": "failure", "workflowName": "CI"},
        ],
    )
    monkeypatch.setenv(mod.BYPASS_ENV, "1")
    res = mod.check_payload({
        "tool_name": "Bash",
        "tool_input": {"command": "gh workflow run ci --repo org/repo"},
    })
    assert res == {}

    monkeypatch.delenv(mod.BYPASS_ENV, raising=False)
    # Mentioning gh workflow run inside echo quotes should not trigger.
    res2 = mod.check_payload({
        "tool_name": "Bash",
        "tool_input": {"command": 'echo "gh workflow run ci"'},
    })
    assert res2 == {}
