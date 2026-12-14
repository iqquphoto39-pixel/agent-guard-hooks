#!/usr/bin/env python3
"""Privacy-safe usage logger hook for Claude Code, Codex CLI, and Antigravity CLI.

Records metadata only (timestamp, agent, event, hook/skill/workflow/rule name, action,
repository basename, hashed correlation ID, and controlled decision labels). Never writes
prompts, tool arguments, or secret values to the metrics file.

Always emits {} and exits 0 (fail-soft) so logging errors never interrupt agent execution.

Environment variables:
  AGENT_GUARD_METRICS_PATH  Override JSONL output path (default: ~/.agent-guard-hooks/metrics.jsonl).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    extract_cwd,
    extract_event_name,
    extract_tool_args,
    extract_tool_name,
    extract_transcript_path,
    is_read_tool,
    read_stdin_json,
    write_json,
)
from lib.metrics import correlation_id, log_event  # noqa: E402

TAIL_BYTES = 3_000_000
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
HOOK_SCRIPT = re.compile(r"([A-Za-z0-9_]+\.py)")
PATH_KEY = re.compile(r"^(?:absolute_?path|target_?file|file_?path|file|path|uri)$", re.IGNORECASE)
PATH_VALUE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|~[\\/])[^\r\n\t]{0,1000}$")

KNOWN_EVENTS = frozenset({
    "SessionStart",
    "SessionEnd",
    "PreToolUse",
    "PostToolUse",
    "PreInvocation",
    "PostInvocation",
    "UserPromptSubmit",
    "Stop",
})
KNOWN_STOP_REASONS = frozenset({
    "NO_TOOL_CALL",
    "MAX_INVOCATIONS",
    "MAX_FORCED_INVOCATIONS",
    "MAX_TOKEN_BUDGET_EXCEEDED",
    "ERROR",
    "USER_CANCELED",
    "TERMINAL_STEP_TYPE",
    "TERMINAL_CUSTOM_HOOK",
    "INJECTED_RESPONSE",
})
KNOWN_TOOLS = frozenset({
    "Bash",
    "Read",
    "Write",
    "Edit",
    "MultiEdit",
    "Skill",
    "Agent",
    "apply_patch",
    "read_file",
    "write_file",
    "edit_file",
    "search_web",
    "run_command",
    "manage_task",
    "schedule",
    "call_mcp_tool",
    "list_resources",
    "read_resource",
    "invoke_subagent",
    "define_subagent",
    "send_message",
    "manage_subagents",
    "ask_question",
    "run_workflow",
    "write_to_file",
})
USE_PATTERNS = (
    ("skill", re.compile(r"/skills/([^/]+)/skill\.md$", re.IGNORECASE)),
    ("workflow", re.compile(r"/(?:global_)?workflows/([^/]+)\.md$", re.IGNORECASE)),
    ("rule", re.compile(r"/rules/([^/]+)\.md$", re.IGNORECASE)),
    ("rule", re.compile(r"/((?:gemini|agents)\.md)$", re.IGNORECASE)),
)


def _safe_enum(value: object, allowed: frozenset[str]) -> str:
    return value if isinstance(value, str) and value in allowed else "other"


def _text_of(content: object) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            str(item.get("text") or "")
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
    return ""


def tail_records(transcript_path: str) -> list[dict]:
    p = Path(transcript_path or "")
    if not transcript_path or not p.is_file():
        return []
    try:
        size = p.stat().st_size
        with p.open("rb") as handle:
            if size > TAIL_BYTES:
                handle.seek(size - TAIL_BYTES)
                handle.readline()
            raw = handle.read().decode("utf-8", errors="ignore")
    except OSError:
        return []
    out: list[dict] = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def is_genuine_user_prompt(rec: dict) -> bool:
    if rec.get("type") != "user" or rec.get("isMeta"):
        return False
    content = (rec.get("message") or {}).get("content")
    if isinstance(content, list) and any(
        isinstance(item, dict) and item.get("type") == "tool_result" for item in content
    ):
        return False
    return bool(_text_of(content).strip())


def hook_context_text(rec: dict) -> tuple[str, str]:
    """Return injected hook text and hook name when present; ignore skill listings."""
    if rec.get("type") != "attachment":
        return "", ""
    att = rec.get("attachment") or {}
    if not isinstance(att, dict):
        return "", ""
    att_type = att.get("type")
    if att_type == "hook_additional_context":
        text = json.dumps(att.get("content", ""), ensure_ascii=True)
    elif att_type == "hook_success":
        text = str(att.get("stdout", "") or "")
    else:
        return "", ""
    match = HOOK_SCRIPT.search(text)
    name = match.group(1) if match else ""
    fallback = str(att.get("hookName") or "hook")
    return text, name or fallback


def classify_skill_decision(skill: str, records: list[dict]) -> tuple[str, str]:
    """Classify who initiated a skill call as (decided_by, prompted_by) without storing text."""
    short = skill.split(":")[-1]
    names = {n for n in (skill, short) if n}
    last_user = -1
    for idx, rec in enumerate(records):
        if is_genuine_user_prompt(rec):
            last_user = idx

    if last_user < 0:
        for rec in records:
            text, hook = hook_context_text(rec)
            if text and any(n in text for n in names):
                return "hook_prompted", hook or "hook"
        return "unknown", ""

    prompt = _text_of((records[last_user].get("message") or {}).get("content"))
    for name in names:
        if (
            re.search(rf"(?<![\w-])/{re.escape(name)}(?![\w-])", prompt)
            or f"<command-name>/{name}</command-name>" in prompt
            or re.search(
                rf"(?<![\w-]){re.escape(name)}(?![\w-])`?\s+(?:skill\s+)?(?:please\s+)?(?:use|run|invoke|call|execute)\b"
                rf"|\b(?:use|run|invoke|call|execute)\s+`?{re.escape(name)}(?![\w-])",
                prompt,
                re.IGNORECASE,
            )
        ):
            return "user_request", ""

    for rec in records[last_user:]:
        text, hook = hook_context_text(rec)
        if text and any(n in text for n in names):
            return "hook_prompted", hook or "hook"

    return "agent_choice", ""


def _vetted_resource_name(path: Path, kind: str) -> str:
    """Confirm the referenced file exists on disk and sits under a recognized directory."""
    try:
        if not path.is_file():
            return ""
    except (OSError, ValueError):
        return ""
    if kind == "skill":
        name = path.parent.name
        ok = path.name.lower() == "skill.md" and path.parent.parent.name.lower() == "skills"
    elif kind == "workflow":
        name = path.stem
        ok = path.parent.name.lower() in ("workflows", "global_workflows")
    elif path.name.lower() in ("gemini.md", "agents.md"):
        name = path.name
        ok = True
    else:
        name = path.stem
        ok = path.parent.name.lower() == "rules"
    return name if ok and SAFE_NAME.match(name) else ""


def extract_read_resources(tool_name: str, args: dict) -> list[tuple[str, str]]:
    """Infer skill/workflow/rule usage from validated paths passed to file-reading tools."""
    if not is_read_tool(tool_name) or not isinstance(args, dict):
        return []
    found: list[tuple[str, str]] = []
    for key, value in args.items():
        if not isinstance(key, str) or not PATH_KEY.match(key) or not isinstance(value, str):
            continue
        raw = value.strip()
        if not PATH_VALUE.match(raw):
            continue
        norm = raw.replace("\\", "/")
        for kind, pattern in USE_PATTERNS:
            if pattern.search(norm):
                vetted = _vetted_resource_name(Path(raw).expanduser(), kind)
                if vetted:
                    found.append((kind, vetted))
                break
    return found[:5]


def _decided_from_last_input(name: str, last_input: object) -> str:
    if isinstance(last_input, str) and re.search(rf"(?<![\w-])/{re.escape(name)}(?![\w-])", last_input):
        return "user_request"
    return "agent_choice"


def process_payload(payload: dict) -> None:
    """Inspect payload and append privacy-safe usage event(s)."""
    runtime = detect_runtime(payload)
    event = _safe_enum(extract_event_name(payload) or "PreToolUse", KNOWN_EVENTS)
    cwd = extract_cwd(payload) or os.getcwd()
    tool_name = extract_tool_name(payload)
    args = extract_tool_args(payload)

    # Claude Code explicit Skill invocation.
    if tool_name == "Skill":
        skill = str(args.get("skill") or "").strip()
        if skill and SAFE_NAME.match(skill):
            decided_by, prompted_by = classify_skill_decision(
                skill,
                tail_records(extract_transcript_path(payload)),
            )
            raw_session = str(payload.get("session_id") or "")
            log_event(
                runtime if runtime != "unknown" else "claude",
                "PreToolUse",
                skill,
                "used",
                kind="skill",
                source=f"{runtime}_runtime" if raw_session else "direct",
                session_id=correlation_id(raw_session),
                cwd=cwd,
                decided_by=decided_by,
                prompted_by=prompted_by,
            )
        return

    # Antigravity CLI lifecycle logging + vetted read-path inference.
    if runtime == "agy":
        session = correlation_id(str(payload.get("conversationId") or ""))
        note = ""
        if tool_name:
            note = "tool=" + _safe_enum(tool_name, KNOWN_TOOLS)
        if event == "Stop":
            note = "stop=" + _safe_enum(payload.get("terminationReason"), KNOWN_STOP_REASONS)
        log_event(
            "agy",
            event,
            "log_skill_use.py",
            "pass",
            kind="hook",
            source="agy_runtime",
            session_id=session,
            cwd=cwd,
            decided_by="automatic",
            note=note,
        )
        if event == "PostToolUse" and not payload.get("error"):
            for kind, name in extract_read_resources(tool_name, args):
                log_event(
                    "agy",
                    event,
                    name,
                    "used",
                    kind=kind,
                    source="agy_runtime",
                    session_id=session,
                    cwd=cwd,
                    decided_by=_decided_from_last_input(name, payload.get("lastUserInput")),
                    note=note,
                )
        return

    # Codex CLI lifecycle logging (metadata only, never payloads).
    if runtime == "codex":
        session = correlation_id(str(payload.get("session_id") or payload.get("turn_id") or ""))
        note = f"tool={_safe_enum(tool_name, KNOWN_TOOLS)}" if tool_name else ""
        log_event(
            "codex",
            event,
            "log_skill_use.py",
            "pass",
            kind="hook",
            source="codex_runtime",
            session_id=session,
            cwd=cwd,
            decided_by="automatic",
            note=note,
        )


def main() -> int:
    payload = read_stdin_json()
    try:
        if payload is not None:
            process_payload(payload)
    except Exception:
        pass
    write_json({})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
