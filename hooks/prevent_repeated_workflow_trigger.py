#!/usr/bin/env python3
"""PreToolUse hook: block repeated GitHub Actions triggers after consecutive failures.

Inspects gh workflow run, gh pr merge, and gh api .../dispatches commands and checks
recent workflow run conclusions via the GitHub CLI (gh). Blocks triggering when the
same workflow (or repository fallback) has consecutive failures at or above the limit.

Environment variables:
  AGENT_GUARD_GH_REPO                 Optional owner/repo fallback when --repo is omitted.
  AGENT_GUARD_FAILURE_STREAK_LIMIT    Consecutive failure threshold (default: 2).
  AGENT_GUARD_ALLOW_REPEATED_TRIGGER  Set to "1" to bypass the block intentionally.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    extract_cwd,
    extract_shell_command,
    extract_tool_name,
    format_pre_tool_deny,
    is_shell_tool,
    read_stdin_json,
    write_json,
)

BYPASS_ENV = "AGENT_GUARD_ALLOW_REPEATED_TRIGGER"
BYPASS_VALUE = "1"
DEFAULT_STREAK_LIMIT = 2


def _streak_limit() -> int:
    raw = os.environ.get("AGENT_GUARD_FAILURE_STREAK_LIMIT", "").strip()
    try:
        val = int(raw)
        return val if val >= 1 else DEFAULT_STREAK_LIMIT
    except ValueError:
        return DEFAULT_STREAK_LIMIT


def _split_segments(cmd: str) -> list[str]:
    return [seg.strip() for seg in re.split(r"(?:&&|\|\||;|\r?\n)", cmd) if seg.strip()]


def _extract_repo_arg(tokens: list[str]) -> str | None:
    for idx, tok in enumerate(tokens):
        if tok in ("--repo", "-R") and idx + 1 < len(tokens):
            return tokens[idx + 1].strip("\"'")
        if tok.startswith("--repo="):
            return tok.split("=", 1)[1].strip("\"'")
    return None


def parse_trigger_segment(segment: str) -> tuple[str | None, str | None] | None:
    """Return (repo, workflow_name) if segment triggers a GitHub Actions workflow, else None."""
    try:
        tokens = shlex.split(segment, comments=False, posix=True)
    except ValueError:
        return None
    idx = 0
    while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
        idx += 1
    tokens = tokens[idx:]
    if len(tokens) < 3:
        return None
    exe = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    if exe not in ("gh", "gh.exe"):
        return None

    sub1 = tokens[1].lower()
    sub2 = tokens[2].lower()
    repo = _extract_repo_arg(tokens)

    if sub1 == "workflow" and sub2 == "run":
        i = 3
        workflow_name = None
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("--repo", "-R", "--ref", "-r", "-f", "--raw-field", "-F", "--field"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            workflow_name = tok.strip("\"'")
            break
        return repo, workflow_name

    if sub1 == "pr" and sub2 == "merge":
        return repo, "__pr_merge__"

    if sub1 == "api":
        for tok in tokens[2:]:
            if tok.startswith("-"):
                continue
            if re.search(r"/dispatches/?(?:\?.*)?$", tok.strip("\"'").lower()):
                return repo, None

    return None


def compute_failure_streak(runs: list[dict], workflow_name: str | None) -> int:
    """Count consecutive completed failure conclusions from newest run backwards."""
    selected = runs
    if workflow_name and workflow_name != "__pr_merge__":
        norm = workflow_name.lower().replace("-", " ").replace("_", " ")
        filtered = [
            r
            for r in runs
            if norm in str(r.get("workflowName", "")).lower().replace("-", " ").replace("_", " ")
            or workflow_name == r.get("workflowName")
        ]
        if filtered:
            selected = filtered

    streak = 0
    for run in selected:
        if run.get("status") != "completed":
            continue
        if run.get("conclusion") == "failure":
            streak += 1
        else:
            break
    return streak


def fetch_recent_runs(repo: str | None, cwd: str | None = None) -> list[dict]:
    """Query recent workflow runs via gh CLI. Fails open with an empty list on error."""
    cmd = ["gh", "run", "list", "--limit", "10", "--json", "conclusion,workflowName,status"]
    if repo:
        cmd.extend(["--repo", repo])
    run_cwd = cwd if cwd and Path(cwd).is_dir() else None
    try:
        result = subprocess.run(
            cmd,
            cwd=run_cwd,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode != 0:
            return []
        data = json.loads(result.stdout or "[]")
        return data if isinstance(data, list) else []
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return []


def check_payload(payload: dict) -> dict:
    """Evaluate a PreToolUse payload and return {} or a formatted deny response."""
    tool_name = extract_tool_name(payload)
    if not is_shell_tool(tool_name):
        return {}
    cmd = extract_shell_command(payload)
    if not cmd:
        return {}
    if os.environ.get(BYPASS_ENV) == BYPASS_VALUE:
        return {}

    limit = _streak_limit()
    cwd = extract_cwd(payload)
    fallback_repo = os.environ.get("AGENT_GUARD_GH_REPO", "").strip() or None
    runtime = detect_runtime(payload)

    for seg in _split_segments(cmd):
        parsed = parse_trigger_segment(seg)
        if parsed is None:
            continue
        repo_arg, workflow_name = parsed
        repo = repo_arg or fallback_repo
        runs = fetch_recent_runs(repo, cwd=cwd)
        streak = compute_failure_streak(runs, workflow_name)
        if streak >= limit:
            target = workflow_name or "workflow"
            repo_hint = f" --repo {repo}" if repo else ""
            reason = (
                f"[prevent_repeated_workflow_trigger] Blocked triggering '{target}': "
                f"last {streak} completed runs failed (limit: {limit}). "
                f"Inspect failed logs with 'gh run view <run_id>{repo_hint} --log-failed' "
                f"before retrying, or set {BYPASS_ENV}={BYPASS_VALUE} to override."
            )
            return format_pre_tool_deny(runtime, reason)
    return {}


def main() -> int:
    payload = read_stdin_json()
    if payload is None:
        write_json({})
        return 0
    write_json(check_payload(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
