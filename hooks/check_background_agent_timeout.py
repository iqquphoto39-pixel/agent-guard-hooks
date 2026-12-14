#!/usr/bin/env python3
"""UserPromptSubmit / PreInvocation hook: warn when background subagents exceed a timeout.

Scans the session transcript JSONL for background agent tool calls that have no matching
tool_result yet and injects a concise reminder when elapsed wall-clock time crosses the
warning or timeout threshold.

Environment variables:
  AGENT_GUARD_BG_WARN_SEC     Warning threshold in seconds (default: 600 = 10 min).
  AGENT_GUARD_BG_TIMEOUT_SEC  Timeout threshold in seconds (default: 900 = 15 min).
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    extract_event_name,
    extract_transcript_path,
    format_context_injection,
    read_stdin_json,
    write_json,
)

DEFAULT_WARN_SEC = 600
DEFAULT_TIMEOUT_SEC = 900
BACKGROUND_TOOL_NAMES = frozenset({"Agent", "invoke_subagent"})


def _threshold(env_name: str, default: int) -> int:
    raw = os.environ.get(env_name, "").strip()
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def parse_iso(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def scan_pending_background_agents(transcript_path: str) -> list[dict]:
    """Extract unfinished background agent invocations from a JSONL transcript."""
    p = Path(transcript_path)
    if not transcript_path or not p.is_file():
        return []
    agents: dict[str, dict] = {}
    completed_ids: set[str] = set()
    try:
        with p.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                msg = rec.get("message") or {}
                content = msg.get("content") if isinstance(msg, dict) else []
                ts = rec.get("timestamp") or ""
                if not isinstance(content, list):
                    continue
                for item in content:
                    if not isinstance(item, dict):
                        continue
                    item_type = item.get("type")
                    if item_type == "tool_use" and item.get("name") in BACKGROUND_TOOL_NAMES:
                        tool_input = item.get("input") or {}
                        if not isinstance(tool_input, dict):
                            continue
                        is_bg = (
                            tool_input.get("run_in_background") is True
                            or item.get("name") == "invoke_subagent"
                        )
                        tool_id = str(item.get("id") or "").strip()
                        if is_bg and tool_id:
                            desc = str(
                                tool_input.get("description")
                                or tool_input.get("Role")
                                or ""
                            )[:60]
                            kind = str(
                                tool_input.get("subagent_type")
                                or tool_input.get("TypeName")
                                or "subagent"
                            )[:40]
                            agents[tool_id] = {
                                "id": tool_id,
                                "timestamp": ts,
                                "description": desc,
                                "subagent_type": kind,
                            }
                    elif item_type == "tool_result":
                        tu_id = str(item.get("tool_use_id") or "").strip()
                        if tu_id:
                            completed_ids.add(tu_id)
    except OSError:
        return []

    return [info for tid, info in agents.items() if tid not in completed_ids]


def check_payload(payload: dict, *, now: datetime | None = None) -> dict:
    """Evaluate a UserPromptSubmit / PreInvocation payload and return {} or a reminder."""
    runtime = detect_runtime(payload)
    # In Antigravity PreInvocation, only fire at the start of a user turn to avoid repeating.
    if runtime == "agy" and payload.get("invocationNum", 0) not in (0, None):
        return {}

    transcript = extract_transcript_path(payload)
    if not transcript:
        return {}

    pending = scan_pending_background_agents(transcript)
    if not pending:
        return {}

    warn_sec = _threshold("AGENT_GUARD_BG_WARN_SEC", DEFAULT_WARN_SEC)
    timeout_sec = _threshold("AGENT_GUARD_BG_TIMEOUT_SEC", DEFAULT_TIMEOUT_SEC)
    current_time = now or datetime.now(timezone.utc)

    overdue: list[dict] = []
    warning: list[dict] = []
    for item in pending:
        started = parse_iso(item["timestamp"])
        if started is None:
            continue
        age_sec = int((current_time - started).total_seconds())
        entry = {**item, "age_sec": age_sec}
        if age_sec >= timeout_sec:
            overdue.append(entry)
        elif age_sec >= warn_sec:
            warning.append(entry)

    if not overdue and not warning:
        return {}

    lines = ["[check_background_agent_timeout] Pending background subagent check:"]
    if overdue:
        lines.append(f"OVERDUE (>= {timeout_sec}s):")
        for entry in overdue:
            mins = entry["age_sec"] // 60
            lines.append(
                f"  - id={entry['id']} ({entry['subagent_type']}) {mins}m elapsed: {entry['description']}"
            )
        lines.append("Consider stopping or inspecting overdue background subagents.")
    if warning:
        lines.append(f"WARNING (>= {warn_sec}s):")
        for entry in warning:
            mins = entry["age_sec"] // 60
            lines.append(
                f"  - id={entry['id']} ({entry['subagent_type']}) {mins}m elapsed: {entry['description']}"
            )
        lines.append("Verify whether these background subagents are still making progress.")

    event_name = extract_event_name(payload) or ("PreInvocation" if runtime == "agy" else "UserPromptSubmit")
    return format_context_injection(runtime, event_name, "\n".join(lines))


def main() -> int:
    payload = read_stdin_json()
    if payload is None:
        write_json({})
        return 0
    write_json(check_payload(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
