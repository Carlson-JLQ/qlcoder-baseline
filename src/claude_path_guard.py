#!/usr/bin/env python3
"""Claude PreToolUse hook enforcing QLCoder's per-run filesystem boundary."""

import json
import os
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse


READ_TOOLS = {"Read", "Glob", "Grep"}
WRITE_TOOLS = {"Edit", "Write", "NotebookEdit"}
SHELL_TOOLS = {"Bash", "PowerShell"}


def _inside(path: str, root: str) -> bool:
    try:
        resolved_path = os.path.realpath(path)
        resolved_root = os.path.realpath(root)
        return os.path.commonpath([resolved_path, resolved_root]) == resolved_root
    except (OSError, ValueError, TypeError):
        return False


def _resolve_path(raw_path: str, cwd: str) -> str:
    if not raw_path:
        return os.path.realpath(cwd)
    if raw_path.startswith("file:"):
        parsed = urlparse(raw_path)
        raw_path = unquote(parsed.path)
    if not os.path.isabs(raw_path):
        raw_path = os.path.join(cwd, raw_path)
    return os.path.realpath(raw_path)


def _glob_anchor(pattern: str, base_dir: str) -> str | None:
    """Resolve the non-wildcard directory prefix searched by a Glob call."""
    parts = Path(pattern).parts
    if ".." in parts:
        return None
    prefix = []
    for part in parts:
        if any(marker in part for marker in ("*", "?", "[")):
            break
        prefix.append(part)
    if os.path.isabs(pattern):
        anchor = os.path.join(os.path.sep, *prefix[1:]) if prefix else os.path.sep
    else:
        anchor = os.path.join(base_dir, *prefix)
    return os.path.realpath(anchor)


def denied_reason(event: dict, results_dir: str, cve_dir: str) -> str | None:
    """Return a denial reason, or ``None`` when the call is within policy."""
    tool_name = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    cwd = event.get("cwd") or results_dir

    if tool_name in SHELL_TOOLS:
        return "Shell execution is disabled for hidden-label experiments."

    if tool_name in READ_TOOLS:
        key = "file_path" if tool_name == "Read" else "path"
        requested = _resolve_path(str(tool_input.get(key) or ""), cwd)
        if not (_inside(requested, results_dir) or _inside(requested, cve_dir)):
            return "File reads are limited to this run's results and current CVE directory."
        if tool_name == "Glob":
            anchor = _glob_anchor(str(tool_input.get("pattern") or ""), requested)
            if not anchor or not (
                _inside(anchor, results_dir) or _inside(anchor, cve_dir)
            ):
                return "Glob searches are limited to results/ and the current CVE directory."
        return None

    if tool_name in WRITE_TOOLS:
        key = "notebook_path" if tool_name == "NotebookEdit" else "file_path"
        requested = _resolve_path(str(tool_input.get(key) or ""), cwd)
        if not _inside(requested, results_dir):
            return "File writes are limited to this run's results directory."
        return None

    if tool_name.startswith("mcp__codeql__"):
        # LSP operations may only inspect or modify candidate queries in results/.
        for key in ("file_uri", "uri", "file_path", "workspace", "workspace_uri"):
            value = tool_input.get(key)
            if value and not _inside(_resolve_path(str(value), cwd), results_dir):
                return "CodeQL LSP file access is limited to candidate queries in results/."

    return None


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError):
        return 0

    results_dir = os.environ.get("QLCODER_AGENT_RESULTS_DIR", "")
    cve_dir = os.environ.get("QLCODER_AGENT_CVE_DIR", "")
    if not results_dir or not cve_dir:
        reason = "QLCoder path policy is not configured; refusing tool access."
    else:
        reason = denied_reason(event, results_dir, cve_dir)

    if reason:
        json.dump(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            },
            sys.stdout,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
