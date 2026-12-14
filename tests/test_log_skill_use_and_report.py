"""Tests for hooks/log_skill_use.py, lib/metrics.py, and hooks/usage_report.py.

Verifies privacy (prompts and dummy values are never written to metrics.jsonl),
cross-agent event logging, concurrent multi-process writes, and compact reporting.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG_HOOK = ROOT / "hooks" / "log_skill_use.py"
REPORT_CLI = ROOT / "hooks" / "usage_report.py"

DUMMY_PROMPT_MARKER = "DUMMY-PROMPT-VALUE-001"
DUMMY_PRIVATE_MARKER = "DUMMY-PRIVATE-VALUE-002"


def _make_transcript(tmp_path: Path, records: list[dict]) -> Path:
    p = tmp_path / ".claude" / "projects" / "demo" / "sess.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return p


def _run_logger(payload: dict, metrics_file: Path) -> dict:
    env = {**os.environ, "AGENT_GUARD_METRICS_PATH": str(metrics_file)}
    proc = subprocess.run(
        [sys.executable, "-B", str(LOG_HOOK)],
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


def test_claude_skill_logging_classifications_and_no_prompt_leakage(tmp_path):
    metrics = tmp_path / "metrics.jsonl"

    # 1. Explicit user slash command
    tr1 = _make_transcript(
        tmp_path / "case1",
        [{"type": "user", "message": {"role": "user", "content": f"/code-review check diff {DUMMY_PROMPT_MARKER}"}}],
    )
    res1 = _run_logger(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Skill",
            "tool_input": {"skill": "code-review", "args": DUMMY_PRIVATE_MARKER},
            "session_id": "session-raw-id-1",
            "transcript_path": str(tr1),
            "cwd": str(tmp_path / "worktrees" / "sample-repo" / "topic"),
        },
        metrics,
    )
    assert res1 == {}

    # 2. Hook-prompted skill
    tr2 = _make_transcript(
        tmp_path / "case2",
        [
            {"type": "user", "message": {"role": "user", "content": f"fix tests {DUMMY_PROMPT_MARKER}"}},
            {
                "type": "attachment",
                "attachment": {
                    "type": "hook_additional_context",
                    "content": ["Reminder from check_gate.py: run release-check"],
                    "hookName": "UserPromptSubmit",
                },
            },
        ],
    )
    _run_logger(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Skill",
            "tool_input": {"skill": "release-check"},
            "session_id": "session-raw-id-2",
            "transcript_path": str(tr2),
            "cwd": str(tmp_path / "sample-repo"),
        },
        metrics,
    )

    # 3. Agent choice (skill_listing does not count as hook_prompted)
    tr3 = _make_transcript(
        tmp_path / "case3",
        [
            {"type": "attachment", "attachment": {"type": "skill_listing", "content": "- docs-lint"}},
            {"type": "user", "message": {"role": "user", "content": f"what does docs-lint do? {DUMMY_PROMPT_MARKER}"}},
        ],
    )
    _run_logger(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Skill",
            "tool_input": {"skill": "docs-lint"},
            "session_id": "session-raw-id-3",
            "transcript_path": str(tr3),
            "cwd": str(tmp_path / "sample-repo"),
        },
        metrics,
    )

    raw_text = metrics.read_text(encoding="utf-8")
    assert DUMMY_PROMPT_MARKER not in raw_text
    assert DUMMY_PRIVATE_MARKER not in raw_text
    assert "session-raw-id-1" not in raw_text

    rows = [json.loads(line) for line in raw_text.splitlines()]
    assert len(rows) == 3
    assert rows[0]["decided_by"] == "user_request" and rows[0]["repo"] == "sample-repo"
    assert rows[1]["decided_by"] == "hook_prompted" and rows[1]["prompted_by"] == "check_gate.py"
    assert rows[2]["decided_by"] == "agent_choice"


def test_antigravity_read_vetting_and_no_secret_leakage(tmp_path):
    metrics = tmp_path / "metrics.jsonl"
    skill_file = tmp_path / "skills" / "deploy-guide" / "SKILL.md"
    skill_file.parent.mkdir(parents=True)
    skill_file.write_text("# deploy-guide\n", encoding="utf-8")

    # Vetted real skill file
    res = _run_logger(
        {
            "conversationId": "conv-raw-secret-id",
            "hookEventName": "PostToolUse",
            "cwd": str(tmp_path),
            "lastUserInput": f"/deploy-guide please {DUMMY_PROMPT_MARKER}",
            "toolCall": {
                "name": "read_file",
                "args": {"Path": str(skill_file), "extra": DUMMY_PRIVATE_MARKER},
            },
        },
        metrics,
    )
    assert res == {}

    # Non-existent skill path must not be counted as a skill use
    missing_skill = tmp_path / "skills" / "fake-skill" / "SKILL.md"
    _run_logger(
        {
            "conversationId": "conv-raw-secret-id",
            "hookEventName": "PostToolUse",
            "cwd": str(tmp_path),
            "toolCall": {"name": "read_file", "args": {"Path": str(missing_skill)}},
        },
        metrics,
    )

    raw_text = metrics.read_text(encoding="utf-8")
    assert DUMMY_PROMPT_MARKER not in raw_text
    assert DUMMY_PRIVATE_MARKER not in raw_text
    assert "conv-raw-secret-id" not in raw_text

    rows = [json.loads(line) for line in raw_text.splitlines()]
    skill_rows = [r for r in rows if r["kind"] == "skill"]
    assert len(skill_rows) == 1
    assert skill_rows[0]["hook"] == "deploy-guide"
    assert skill_rows[0]["decided_by"] == "user_request"


def test_codex_lifecycle_logging_and_usage_report(tmp_path):
    metrics = tmp_path / "metrics.jsonl"
    _run_logger(
        {
            "turn_id": "turn-99",
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo {DUMMY_PRIVATE_MARKER}"},
            "cwd": str(tmp_path / "my-app"),
        },
        metrics,
    )
    # Inject one malformed line to ensure usage_report tolerates it.
    with metrics.open("a", encoding="utf-8") as handle:
        handle.write("{not-valid-json\n")

    raw_text = metrics.read_text(encoding="utf-8")
    assert DUMMY_PRIVATE_MARKER not in raw_text

    env = {**os.environ, "AGENT_GUARD_METRICS_PATH": str(metrics)}
    proc = subprocess.run(
        [sys.executable, "-B", str(REPORT_CLI), "--hours", "24"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Codex CLI" in proc.stdout
    assert "hooks: 1 runs" in proc.stdout
    assert "Unreadable lines: 1" in proc.stdout


def test_parallel_metrics_writers_do_not_interleave(tmp_path):
    metrics = tmp_path / "parallel.jsonl"
    writer_script = tmp_path / "writer.py"
    writer_script.write_text(
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from lib.metrics import log_event\n"
        "for i in range(int(sys.argv[2])):\n"
        "    log_event('claude', 'PreToolUse', 'hook_' + sys.argv[3], 'pass', "
        "note=f'{sys.argv[3]}:{i}:' + 'x' * 80)\n",
        encoding="utf-8",
    )
    env = {**os.environ, "AGENT_GUARD_METRICS_PATH": str(metrics)}
    procs = [
        subprocess.Popen([sys.executable, "-B", str(writer_script), str(ROOT), "40", str(n)], env=env)
        for n in range(8)
    ]
    for proc in procs:
        assert proc.wait(timeout=60) == 0

    lines = metrics.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8 * 40
    seen = Counter()
    for line in lines:
        rec = json.loads(line)
        worker_id, seq = rec["note"].split(":")[:2]
        seen[(worker_id, seq)] += 1
    expected = {(str(n), str(i)) for n in range(8) for i in range(40)}
    assert set(seen) == expected
    assert all(count == 1 for count in seen.values())


def test_usage_report_handles_missing_metrics_file(tmp_path):
    missing = tmp_path / "does-not-exist.jsonl"
    env = {**os.environ, "AGENT_GUARD_METRICS_PATH": str(missing)}
    proc = subprocess.run(
        [sys.executable, "-B", str(REPORT_CLI)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "No metrics file found yet." in proc.stdout
