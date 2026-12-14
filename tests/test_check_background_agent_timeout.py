"""Tests for hooks/check_background_agent_timeout.py."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hooks import check_background_agent_timeout as mod  # noqa: E402


def _write_transcript(path: Path, records: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def test_injects_overdue_reminder_for_claude(tmp_path):
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    started = (now - timedelta(minutes=20)).isoformat()
    tr = _write_transcript(
        tmp_path / "transcript.jsonl",
        [
            {
                "timestamp": started,
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "bg-1",
                            "name": "Agent",
                            "input": {
                                "run_in_background": True,
                                "description": "long running analysis",
                                "subagent_type": "research",
                            },
                        }
                    ]
                },
            }
        ],
    )
    res = mod.check_payload({"hook_event_name": "UserPromptSubmit", "transcript_path": str(tr)}, now=now)
    ctx = res["hookSpecificOutput"]["additionalContext"]
    assert "OVERDUE" in ctx and "bg-1" in ctx


def test_injects_warning_for_antigravity_and_skips_followup_invocations(tmp_path):
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    started = (now - timedelta(minutes=12)).isoformat()
    tr = _write_transcript(
        tmp_path / "transcript.jsonl",
        [
            {
                "timestamp": started,
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "sub-2",
                            "name": "invoke_subagent",
                            "input": {"Role": "Codebase Researcher", "TypeName": "research"},
                        }
                    ]
                },
            }
        ],
    )
    res = mod.check_payload(
        {"conversationId": "c1", "hookEventName": "PreInvocation", "invocationNum": 0, "transcriptPath": str(tr)},
        now=now,
    )
    injected = res["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "WARNING" in injected and "sub-2" in injected

    res_followup = mod.check_payload(
        {"conversationId": "c1", "hookEventName": "PreInvocation", "invocationNum": 1, "transcriptPath": str(tr)},
        now=now,
    )
    assert res_followup == {}


def test_allows_completed_or_recent_background_agents(tmp_path):
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    old_ts = (now - timedelta(minutes=30)).isoformat()
    recent_ts = (now - timedelta(minutes=2)).isoformat()
    tr = _write_transcript(
        tmp_path / "transcript.jsonl",
        [
            {
                "timestamp": old_ts,
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "done-1",
                            "name": "Agent",
                            "input": {"run_in_background": True, "description": "done"},
                        }
                    ]
                },
            },
            {
                "timestamp": recent_ts,
                "message": {
                    "content": [
                        {"type": "tool_result", "tool_use_id": "done-1", "content": "ok"},
                        {
                            "type": "tool_use",
                            "id": "fresh-2",
                            "name": "Agent",
                            "input": {"run_in_background": True, "description": "just started"},
                        },
                    ]
                },
            },
        ],
    )
    assert mod.check_payload({"transcript_path": str(tr)}, now=now) == {}
