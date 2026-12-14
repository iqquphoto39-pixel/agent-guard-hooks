"""Privacy-safe, concurrency-safe JSONL metrics writer for agent hooks.

Records only metadata (timestamp, agent, event, hook/skill name, action, repo basename,
and controlled decision labels). Never records prompts, command bodies, or secret values.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_METRICS_PATH = Path.home() / ".agent-guard-hooks" / "metrics.jsonl"
KNOWN_AGENTS = ("claude", "codex", "agy")
DECIDED_BY_VALUES = ("user_request", "hook_prompted", "agent_choice", "automatic", "unknown")
SAFE_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:=-]{0,79}$")


def metrics_path() -> Path:
    """Return the active metrics JSONL path, honoring AGENT_GUARD_METRICS_PATH."""
    override = os.environ.get("AGENT_GUARD_METRICS_PATH", "").strip()
    return Path(override).expanduser() if override else DEFAULT_METRICS_PATH


def correlation_id(raw_id: str) -> str:
    """Return a short non-reversible correlation digest for a session/conversation ID."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        return ""
    return hashlib.sha256(raw_id.encode("utf-8", errors="replace")).hexdigest()[:12]


def repo_basename(cwd: str) -> str:
    """Return only the repository folder name so full local paths are never stored."""
    parts = [p for p in str(cwd or "").replace("\\", "/").split("/") if p]
    if "worktrees" in parts:
        idx = len(parts) - 1 - parts[::-1].index("worktrees")
        if idx + 1 < len(parts):
            return parts[idx + 1][:80]
    return parts[-1][:80] if parts else ""


def sanitize_note(note: str) -> str:
    """Strip control characters and bound length for short structured metadata notes."""
    if not isinstance(note, str) or not note:
        return ""
    cleaned = "".join(ch for ch in note if 32 <= ord(ch) < 127)
    return cleaned[:120]


def append_line(path: Path, data: bytes) -> None:
    """Atomically append one line so concurrent hook processes do not interleave bytes.

    On Windows, opens the file with FILE_APPEND_DATA so the kernel serializes end-of-file
    positioning and writes in a single operation. On POSIX, uses O_APPEND with a single os.write.
    """
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.WriteFile.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        file_append_data = 0x0004
        share_all = 0x1 | 0x2 | 0x4
        open_always = 4
        file_attribute_normal = 0x80
        invalid_handle = wintypes.HANDLE(-1).value

        handle = k32.CreateFileW(
            str(path),
            file_append_data,
            share_all,
            None,
            open_always,
            file_attribute_normal,
            None,
        )
        if handle in (None, invalid_handle):
            raise OSError(ctypes.get_last_error(), "CreateFileW failed")
        try:
            written = wintypes.DWORD(0)
            if not k32.WriteFile(handle, data, len(data), ctypes.byref(written), None):
                raise OSError(ctypes.get_last_error(), "WriteFile failed")
            if written.value != len(data):
                raise OSError("short write")
        finally:
            k32.CloseHandle(handle)
        return

    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        written = os.write(fd, data)
        if written != len(data):
            raise OSError("short write")
    finally:
        os.close(fd)


def log_event(
    agent: str,
    event: str,
    hook: str,
    action: str,
    *,
    kind: str = "hook",
    source: str = "",
    session_id: str = "",
    cwd: str = "",
    decided_by: str = "",
    prompted_by: str = "",
    note: str = "",
) -> None:
    """Append one metadata event line. Fails soft so hooks never break on I/O errors."""
    try:
        target = metrics_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        norm_agent = str(agent or "").strip().lower()
        if norm_agent not in KNOWN_AGENTS:
            norm_agent = "unknown"
        rec: dict[str, object] = {
            "schema": 1,
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "agent": norm_agent,
            "event": sanitize_note(str(event or "")) or "unknown",
            "hook": sanitize_note(str(hook or "")) or "unknown",
            "action": sanitize_note(str(action or "")) or "unknown",
            "kind": sanitize_note(str(kind or "hook")) or "hook",
        }
        if source:
            rec["source"] = sanitize_note(source)
        if session_id:
            rec["session_id"] = sanitize_note(session_id)[:80]
        repo = repo_basename(cwd)
        if repo and SAFE_LABEL.match(repo):
            rec["repo"] = repo
        if decided_by in DECIDED_BY_VALUES:
            rec["decided_by"] = decided_by
        if prompted_by:
            rec["prompted_by"] = sanitize_note(prompted_by)[:80]
        clean_note = sanitize_note(note)
        if clean_note:
            rec["note"] = clean_note

        line = (json.dumps(rec, ensure_ascii=True) + "\n").encode("utf-8")
        append_line(target, line)
    except Exception:
        pass
