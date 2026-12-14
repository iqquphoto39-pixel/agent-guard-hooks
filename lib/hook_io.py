"""Cross-agent stdin/stdout protocol helpers for Claude Code, Codex CLI, and Antigravity CLI."""
from __future__ import annotations

import json
import os
import sys
from typing import Any

KNOWN_RUNTIMES = ("claude", "codex", "agy")

SHELL_TOOL_NAMES = frozenset({
    "bash",
    "shell",
    "shell_command",
    "exec",
    "exec_command",
    "run_command",
    "powershell",
})

WRITE_TOOL_NAMES = frozenset({
    "write",
    "write_file",
    "write_to_file",
})

READ_TOOL_NAMES = frozenset({
    "read",
    "read_file",
})


def read_stdin_json(max_bytes: int = 4_000_000) -> dict[str, Any] | None:
    """Read a JSON object from stdin; return None on empty, invalid, or non-object input."""
    try:
        if hasattr(sys.stdin, "buffer"):
            raw = sys.stdin.buffer.read(max_bytes).decode("utf-8-sig", errors="replace")
        else:
            raw = sys.stdin.read(max_bytes)
        if not raw or not raw.strip():
            return None
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def write_json(obj: dict[str, Any]) -> None:
    """Emit a single-line JSON object to stdout."""
    sys.stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def detect_runtime(payload: dict[str, Any] | None) -> str:
    """Detect whether the hook payload came from Antigravity CLI, Codex CLI, or Claude Code."""
    if isinstance(payload, dict):
        if (
            "conversationId" in payload
            or "hookEventName" in payload
            or "workspacePaths" in payload
            or isinstance(payload.get("toolCall"), dict)
            or "transcriptPath" in payload
        ):
            return "agy"
        transcript = str(payload.get("transcript_path") or "").replace("\\", "/").lower()
        if "/.codex/" in transcript or payload.get("turn_id"):
            return "codex"
        if "/.claude/" in transcript:
            return "claude"
    env_agent = os.environ.get("AGENT_GUARD_AGENT", "").strip().lower()
    if env_agent in KNOWN_RUNTIMES:
        return env_agent
    if isinstance(payload, dict) and ("hook_event_name" in payload or "tool_name" in payload):
        return "claude"
    return "unknown"


def extract_event_name(payload: dict[str, Any]) -> str:
    """Extract hook event name from either camelCase or snake_case payloads."""
    val = payload.get("hookEventName") or payload.get("hook_event_name") or ""
    return str(val).strip()


def extract_tool_name(payload: dict[str, Any]) -> str:
    """Extract normalized tool name (preserving original case except stripping whitespace)."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict) and tool_call.get("name"):
        return str(tool_call["name"]).strip()
    val = payload.get("tool_name") or payload.get("toolName") or ""
    return str(val).strip()


def extract_tool_args(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract the tool arguments mapping from either camelCase or snake_case payloads."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            return args
    tool_input = payload.get("tool_input") or payload.get("toolInput")
    return tool_input if isinstance(tool_input, dict) else {}


def is_shell_tool(tool_name: str) -> bool:
    """Return True when tool_name represents a shell/command execution tool."""
    lowered = tool_name.strip().lower()
    return lowered in SHELL_TOOL_NAMES or lowered.endswith(".exec_command")


def is_write_tool(tool_name: str) -> bool:
    """Return True when tool_name represents a whole-file write tool."""
    return tool_name.strip().lower() in WRITE_TOOL_NAMES


def is_read_tool(tool_name: str) -> bool:
    """Return True when tool_name represents a file reading tool."""
    return tool_name.strip().lower() in READ_TOOL_NAMES


def extract_shell_command(payload: dict[str, Any]) -> str:
    """Extract the shell command string from a PreToolUse/PostToolUse payload."""
    args = extract_tool_args(payload)
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    for key in ("command", "cmd"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def extract_file_path(payload: dict[str, Any]) -> str:
    """Extract the target file path from a file-tool payload."""
    args = extract_tool_args(payload)
    for key in ("file_path", "Path", "path", "TargetFile", "target_file", "AbsolutePath", "absolute_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def extract_cwd(payload: dict[str, Any]) -> str:
    """Extract working directory from a payload, falling back to first workspace path."""
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        return cwd.strip()
    workspaces = payload.get("workspacePaths")
    if isinstance(workspaces, list) and workspaces and isinstance(workspaces[0], str):
        return workspaces[0].strip()
    return ""


def extract_transcript_path(payload: dict[str, Any]) -> str:
    """Extract transcript path from snake_case or camelCase payloads."""
    val = payload.get("transcript_path") or payload.get("transcriptPath") or ""
    return str(val).strip()


def format_pre_tool_deny(runtime: str, reason: str) -> dict[str, Any]:
    """Format a PreToolUse denial response matching the calling agent's contract."""
    if runtime == "agy":
        return {
            "decision": "deny",
            "reason": reason,
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def format_context_injection(runtime: str, event_name: str, text: str) -> dict[str, Any]:
    """Format a context/reminder injection response matching the calling agent's contract."""
    if runtime == "agy":
        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": text,
                    }
                }
            ]
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "additionalContext": text,
        }
    }
