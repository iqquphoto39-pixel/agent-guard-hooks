# agent-guard-hooks

Portable, standard-library-only safety and observability hooks for AI coding agents:

- **Claude Code**
- **OpenAI Codex CLI**
- **Google Antigravity CLI (`agy`)**

Each hook reads JSON from `stdin`, auto-detects the calling agent's payload convention (`snake_case` for Claude Code / Codex CLI, `camelCase` protojson for Antigravity CLI), and emits a response matching that agent's documented hook contract.

## Requirements

- Python 3.10+ (runtime hooks use only the Python standard library)
- `pytest` (optional, for running the test suite)
- `git` (for `check_hooks_sync.py` in Git comparison mode)
- `gh` CLI (optional, used by `prevent_repeated_workflow_trigger.py`; fails open when unavailable)

## Included Hooks and CLI Tools

| Script | Lifecycle Event(s) | What It Does |
| --- | --- | --- |
| `hooks/prevent_env_commit.py` | `PreToolUse` (`Bash`, `run_command`) | Blocks `git add` / `git stage` targeting `.env` or `.env.<suffix>` files while allowing `.env.example`, `.env.template`, and `.env.sample`. |
| `hooks/prevent_repeated_workflow_trigger.py` | `PreToolUse` (`Bash`, `run_command`) | Checks recent GitHub Actions runs via `gh run list` before `gh workflow run`, `gh pr merge`, or `gh api .../dispatches`, and blocks when consecutive failures meet or exceed the configured threshold. |
| `hooks/prevent_file_overwrite.py` | `PreToolUse` (`Write`, `write_file`, `Bash`, `run_command`) | Blocks overwriting existing non-empty files matching user-configured glob patterns or protected directories. Allows new files, 0-byte placeholder files, appends (`>>`), and targeted edits. |
| `hooks/check_background_agent_timeout.py` | `UserPromptSubmit` / `PreInvocation` | Scans the session transcript for unfinished background subagent calls and injects a reminder when elapsed wall-clock time crosses warning or timeout thresholds. |
| `hooks/check_hooks_sync.py` | `SessionStart` / CLI (`--ci`) | Compares a live hooks directory against a canonical Git ref (default `origin/main`) or another directory, reporting file drift without running `git fetch`. |
| `hooks/log_skill_use.py` | `PreToolUse` / `PostToolUse` / `SessionStart` / `Stop` | Privacy-safe, fail-soft usage logger that records hook and skill/workflow/rule metadata to a JSONL file without storing prompts, command bodies, or secret values. |
| `hooks/usage_report.py` | CLI (read-only) | Prints a compact summary of recent hook runs, blocks, and skill/workflow/rule usage across agents (`--hours` / `--days`). |

## Shared Libraries (`lib/`)

- `lib/hook_io.py`: Cross-agent `stdin`/`stdout` parsing, runtime detection, and contract-specific response formatting.
- `lib/metrics.py`: Concurrency-safe JSONL line appender (`CreateFileW` with `FILE_APPEND_DATA` on Windows; `O_APPEND` single `os.write` on POSIX) and privacy-safe metadata writer.
- `lib/atomic_settings.py`: Non-blocking file lock and compare-before-replace atomic writer with synced backup creation for safely updating hook configuration files.

## Configuration Examples

Replace `/path/to/agent-guard-hooks` with your local clone path (and `python3` with `py -3` or `python` on Windows if needed).

- **Claude Code** (`~/.claude/settings.json` or `<repo>/.claude/settings.json`): see [`examples/claude-code-settings.json`](examples/claude-code-settings.json)
- **OpenAI Codex CLI** (`~/.codex/hooks.json`, `%USERPROFILE%\.codex\hooks.json` on Windows, or `<repo>/.codex/hooks.json`): see [`examples/codex-hooks.json`](examples/codex-hooks.json)
- **Google Antigravity CLI** (`~/.gemini/config/hooks.json` or `<workspace>/.agents/hooks.json`): see [`examples/antigravity-hooks.json`](examples/antigravity-hooks.json)

Note for Antigravity CLI: hooks are configured in `hooks.json` (not `settings.json`), top-level keys are hook group names, `SessionStart`/`PreInvocation`/`Stop` use flat handler arrays, and `PreToolUse`/`PostToolUse` use `{ "matcher": ..., "hooks": [...] }` groups. User and workspace hooks fail open on execution errors (non-zero exit code, timeout, or malformed JSON output), so a failing safety hook will not block the tool call; inspect your metrics log (for example via `hooks/usage_report.py`) regularly to detect hook errors.

Note for Codex CLI: user hooks live in `~/.codex/hooks.json` (`%USERPROFILE%\.codex\hooks.json` on Windows), project hooks in `.codex/hooks.json` run only for trusted projects, and hooks can also be configured under `[hooks]` in `config.toml`.

## Environment Variables

| Variable | Default | Used By |
| --- | --- | --- |
| `AGENT_GUARD_METRICS_PATH` | `~/.agent-guard-hooks/metrics.jsonl` | `lib/metrics.py`, `hooks/log_skill_use.py`, `hooks/usage_report.py` |
| `AGENT_GUARD_AGENT` | *(auto-detected)* | `lib/hook_io.py` (optional fallback: `claude`, `codex`, or `agy`) |
| `AGENT_GUARD_GH_REPO` | *(current git repo or `--repo`)* | `hooks/prevent_repeated_workflow_trigger.py` |
| `AGENT_GUARD_FAILURE_STREAK_LIMIT` | `2` | `hooks/prevent_repeated_workflow_trigger.py` |
| `AGENT_GUARD_ALLOW_REPEATED_TRIGGER` | *(unset)* | Set to `1` to override `prevent_repeated_workflow_trigger.py` |
| `AGENT_GUARD_PROTECT_OVERWRITE_GLOBS` | *(unset; hook is no-op)* | Comma-separated globs (e.g., `tasks/*.md,docs/adr/*.md`) for `prevent_file_overwrite.py` |
| `AGENT_GUARD_PROTECT_OVERWRITE_DIRS` | *(unset; hook is no-op)* | Comma-separated protected directories for `prevent_file_overwrite.py` |
| `AGENT_GUARD_BG_WARN_SEC` | `600` | Warning threshold (seconds) for `check_background_agent_timeout.py` |
| `AGENT_GUARD_BG_TIMEOUT_SEC` | `900` | Overdue threshold (seconds) for `check_background_agent_timeout.py` |

## Privacy and Scope Notes

- `log_skill_use.py` and `lib/metrics.py` record only structured metadata (timestamp, agent label, event name, hook or vetted resource name, repository folder basename, short SHA-256 session correlation prefix, and controlled decision labels). Prompt contents, file contents, command arguments, and secrets are never written to the metrics log.
- Hooks are best-effort client-side guardrails. They help catch common mistakes early, but they should be paired with repository `.gitignore` rules, pre-commit checks, and server-side CI secret scanning rather than treated as a sole security boundary.

## Official Hook Documentation References

Verified on **2026-12-15**:

- Claude Code Hooks Reference: https://code.claude.com/docs/en/hooks (also available at https://docs.anthropic.com/en/docs/claude-code/hooks)
- OpenAI Codex CLI Hooks: https://learn.chatgpt.com/docs/hooks
- Google Antigravity Hooks: https://antigravity.google/docs/hooks (Markdown mirror: https://antigravity.google/docs/hooks.md)

## Limitations

These hooks are best-effort guardrails that parse shell command text. They are not a security boundary: a determined or adversarial agent can bypass them (for example through indirect execution, variable expansion, encoded commands, or tools the parser does not model). Antigravity CLI fails open when a hook errors or times out, so a crashing hook does not block the action. Use real access controls (permissions, sandboxing, branch protection, secret scanning) for anything that must be enforced.

## Running Tests

```bash
python -m venv .venv
.venv/bin/python -m pip install pytest
.venv/bin/python -B -m pytest -q
```

## License

MIT License. See [`LICENSE`](LICENSE).
