#!/usr/bin/env python3
"""PreToolUse hook: block staging .env secret files with git add / git stage.

Allows placeholder files (.env.example, .env.template, .env.sample) while denying
.env and other .env.<suffix> files across Claude Code, Codex CLI, and Antigravity CLI.
"""
from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    extract_shell_command,
    extract_tool_name,
    format_pre_tool_deny,
    is_shell_tool,
    read_stdin_json,
    write_json,
)

ALLOWED_SUFFIXES = frozenset({"example", "template", "sample"})
GIT_OPTIONS_WITH_VALUE = frozenset({
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
})
ADD_OPTIONS_WITH_VALUE = frozenset({
    "--chmod",
    "--pathspec-from-file",
})


def is_forbidden_env_path(target: str) -> bool:
    """Return True if target points to a .env secret file rather than an allowed template."""
    cleaned = target.strip().strip("\"'").replace("\\", "/").rstrip("/")
    if not cleaned:
        return False
    base = cleaned.rsplit("/", 1)[-1]
    if base == ".env":
        return True
    if base.startswith(".env."):
        suffix = base.split(".", 2)[2].lower() if base.count(".") >= 2 else ""
        return suffix not in ALLOWED_SUFFIXES
    return False


def _split_segments(cmd: str) -> list[str]:
    return [seg.strip() for seg in re.split(r"(?:&&|\|\||;|\||\r?\n)", cmd) if seg.strip()]


def _tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False, posix=False)
    except ValueError:
        return segment.split()


def iter_git_add_targets(cmd: str) -> list[str]:
    """Return positional path arguments from every git add / git stage command in cmd."""
    targets: list[str] = []
    for seg in _split_segments(cmd):
        tokens = _tokenize(seg)
        if not tokens:
            continue
        idx = 0
        # Skip leading KEY=VALUE env assignments or '&' call operator.
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "&" or (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok) is not None):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            continue
        exe = tokens[idx].strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if exe not in ("git", "git.exe"):
            continue
        idx += 1
        # Skip global git flags before the subcommand.
        while idx < len(tokens) and tokens[idx].startswith("-"):
            flag = tokens[idx]
            idx += 1
            if flag in GIT_OPTIONS_WITH_VALUE and idx < len(tokens):
                idx += 1
        if idx >= len(tokens) or tokens[idx].lower() not in ("add", "stage"):
            continue
        idx += 1
        after_double_dash = False
        while idx < len(tokens):
            tok = tokens[idx]
            idx += 1
            if not after_double_dash and tok == "--":
                after_double_dash = True
                continue
            if not after_double_dash and tok.startswith("-"):
                if tok in ADD_OPTIONS_WITH_VALUE and idx < len(tokens):
                    idx += 1
                continue
            targets.append(tok)
    return targets


def check_payload(payload: dict) -> dict:
    """Evaluate a PreToolUse payload and return either {} or a deny response."""
    tool_name = extract_tool_name(payload)
    if not is_shell_tool(tool_name):
        return {}
    cmd = extract_shell_command(payload)
    if not cmd:
        return {}
    runtime = detect_runtime(payload)
    for target in iter_git_add_targets(cmd):
        if is_forbidden_env_path(target):
            reason = (
                f"[prevent_env_commit] Blocked staging secret environment file '{target}'. "
                "Keep real values in gitignored .env files, or use .env.example / .env.template / "
                ".env.sample for placeholder templates."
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
