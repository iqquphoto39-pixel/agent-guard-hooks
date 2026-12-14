#!/usr/bin/env python3
"""PreToolUse hook: block staging .env secret files with git add / git stage.

Allows placeholder files (.env.example, .env.template, .env.sample) while denying
.env and other .env.<suffix> files across Claude Code, Codex CLI, and Antigravity CLI.
"""
from __future__ import annotations

import fnmatch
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


GLOB_CHARS = frozenset("*?[")
GLOB_PROBES = (".env", ".env.local")
WRAPPER_EXES = frozenset({"command", "builtin", "exec", "nohup", "time", "sudo", "nice", "setsid"})
SHELL_EXES = frozenset({"bash", "sh", "zsh", "dash", "ksh", "bash.exe", "sh.exe"})
ENV_OPTIONS_WITH_VALUE = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})
MAX_DEPTH = 4
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def is_forbidden_env_path(target: str) -> bool:
    """Return True if target points to a .env secret file rather than an allowed template.

    Comparison is case-insensitive. A glob pattern (``*``, ``?``, ``[``) is treated as
    forbidden when it can match ``.env`` or ``.env.local`` and contains some literal text
    (a bare ``*`` is not blocked so that ``git add src/*`` keeps working).
    """
    cleaned = target.strip().strip("\"'").replace("\\", "/").rstrip("/")
    if not cleaned:
        return False
    base = cleaned.rsplit("/", 1)[-1].lower()
    if GLOB_CHARS & set(base):
        if not any(ch not in "*?[]!^-" for ch in base):
            return False
        return any(fnmatch.fnmatchcase(probe, base) for probe in GLOB_PROBES)
    if base == ".env":
        return True
    if base.startswith(".env."):
        suffix = base.split(".", 2)[2] if base.count(".") >= 2 else ""
        return suffix not in ALLOWED_SUFFIXES
    return False


# Split on && || ; | newline and on a lone '&' (background operator), but not on
# '&&', '&>', '>&' or '2>&1'.
_SEGMENT_SPLIT = re.compile(r"(?:&&|\|\||;|\||\r?\n|(?<![&>])&(?![&>]))")


def _split_segments(cmd: str) -> list[str]:
    return [seg.strip() for seg in _SEGMENT_SPLIT.split(cmd) if seg.strip()]


def _tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False, posix=False)
    except ValueError:
        return segment.split()


def _exe_name(token: str) -> str:
    return token.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()


def _targets_from_tokens(tokens: list[str], depth: int) -> list[str]:
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "&" or ASSIGNMENT.match(tok):
            idx += 1
            continue
        exe = _exe_name(tok)
        if exe in ("env", "env.exe"):
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or ASSIGNMENT.match(tokens[idx])):
                flag = tokens[idx]
                idx += 1
                if flag in ENV_OPTIONS_WITH_VALUE and idx < len(tokens):
                    idx += 1
            continue
        if exe in WRAPPER_EXES:
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                idx += 1
            continue
        break
    if idx >= len(tokens):
        return []
    exe = _exe_name(tokens[idx])
    if exe in SHELL_EXES:
        if depth >= MAX_DEPTH:
            return []
        rest = tokens[idx + 1:]
        for j, flag in enumerate(rest):
            if flag.startswith("-") and not flag.startswith("--") and "c" in flag[1:] and j + 1 < len(rest):
                inner = rest[j + 1]
                if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in "\"'":
                    inner = inner[1:-1]
                return iter_git_add_targets(inner, depth + 1)
        return []
    if exe not in ("git", "git.exe"):
        return []
    targets: list[str] = []
    idx += 1
    # Skip global git flags before the subcommand.
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        idx += 1
        if flag in GIT_OPTIONS_WITH_VALUE and idx < len(tokens):
            idx += 1
    if idx >= len(tokens) or tokens[idx].lower() not in ("add", "stage"):
        return []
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


def iter_git_add_targets(cmd: str, depth: int = 0) -> list[str]:
    """Return positional path arguments from every git add / git stage command in cmd."""
    targets: list[str] = []
    for seg in _split_segments(cmd):
        tokens = _tokenize(seg)
        if tokens:
            targets.extend(_targets_from_tokens(tokens, depth))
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
