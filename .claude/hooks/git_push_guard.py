#!/usr/bin/env python3
"""PreToolUse gate: block `git push` to GitHub when new commits leak data.

The GitHub write paths (issues, PRs, wiki) are covered by
gh_sanitize_guard.py. This hook closes the remaining hole: source that is
pushed into the public repository.

Only pushes whose target is a github.com remote are inspected. Pushes to a
Gitea or other local remote are not affected, because those environments
intentionally allow raw environment data.

The scan covers the ADDED lines of the commits that are about to be pushed,
plus their commit messages. Already-published content is not re-reported.

Exit codes:
  0  allowed
  2  blocked
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sanitize_common import (  # noqa: E402
    Finding,
    load_config,
    read_file_payload,
    run_git,
    scan_text,
    split_segments,
    strip_prefixes,
    tokenize,
)

REMEDIATION = """\
This push would publish private environment data into a PUBLIC repository.

Rewrite the added lines using the symbolic tokens from
.claude/env-map.local.md (e.g. ${PRIMARY_HOST}, ${NAS_IP}, ${DATA_ROOT}) and
repo-relative paths (e.g. templates/, internal/).

If a value is a genuine, non-sensitive default (a documented example such as
192.0.2.10 or 198.51.100.5), use a documentation-range address instead of a
real private one, or add it to `allow_exact` in .claude/sanitize-patterns.json.

Never commit real private IPs, host paths, personal e-mail addresses, API
tokens or webhook URLs."""


def _finding_lines(findings: Sequence[Finding]) -> str:
    return "\n".join(
        "  - rule: {:<26} value: {:<30} in: {}".format(
            f["rule"], f["value"], f["where"]
        )
        for f in findings
    )


def _block(findings: Sequence[Finding]) -> int:
    if not findings:
        return 0
    print(
        "BLOCKED: this git push would publish private or personal data.\n"
        + _finding_lines(findings)
        + "\n\n"
        + REMEDIATION,
        file=sys.stderr,
    )
    return 2


def _git_tokens(command: str):
    """Return the token list of the first `git push` in the command."""
    for segment in split_segments(command):
        tokens = strip_prefixes(tokenize(segment))
        if not tokens:
            continue
        if os.path.basename(tokens[0].value) != "git":
            continue
        args = [t.value for t in tokens[1:]]
        if "push" not in args:
            continue
        return tokens
    return None


def _push_targets(tokens) -> List[str]:
    """Remote names that this push writes to."""
    args = [t.value for t in tokens[1:]]
    try:
        index = args.index("push")
    except ValueError:
        return []
    rest = args[index + 1:]
    remotes: List[str] = []
    for value in rest:
        if value.startswith("-"):
            continue
        if "/" in value or value == "HEAD":
            continue
        remotes.append(value)
    if not remotes:
        remotes = ["origin"]
    return remotes


def _is_github_remote(remote: str, cwd: str) -> bool:
    code, out = run_git(["remote", "get-url", remote], cwd)
    if code != 0:
        return False
    return "github.com" in out.lower()


def _upstream_ref(remote: str, cwd: str) -> str:
    """Resolve the ref this push will be compared against.

    Tries the configured upstream first, then the remote's default branch,
    then the current branch on the remote.
    """
    code, out = run_git(
        ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"], cwd
    )
    if code == 0 and out.strip():
        return out.strip()

    code, out = run_git(["symbolic-ref", "--short", f"refs/remotes/{remote}/HEAD"], cwd)
    if code == 0 and out.strip():
        return out.strip()

    code, out = run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd)
    branch = out.strip() if code == 0 else ""
    if branch:
        code, out = run_git(["rev-parse", "--verify", f"{remote}/{branch}"], cwd)
        if code == 0 and out.strip():
            return f"{remote}/{branch}"

    return ""


def _added_lines(base: str, head: str, cwd: str) -> str:
    code, out = run_git(["diff", "--unified=0", f"{base}...{head}"], cwd)
    if code != 0:
        return ""
    kept: List[str] = []
    for line in out.split("\n"):
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            kept.append(line[1:])
    return "\n".join(kept)


def _commit_messages(base: str, head: str, cwd: str) -> str:
    code, out = run_git(["log", "--format=%B", f"{base}..{head}"], cwd)
    if code != 0:
        return ""
    return out


def handle_push(command: str, cwd: str) -> List[Finding]:
    cfg = load_config()
    tokens = _git_tokens(command)
    if tokens is None:
        return []

    findings: List[Finding] = []
    for remote in _push_targets(tokens):
        if not _is_github_remote(remote, cwd):
            continue
        base = _upstream_ref(remote, cwd)
        head = "HEAD"
        code, out = run_git(["rev-parse", "--verify", head], cwd)
        if code != 0:
            continue

        if base:
            added = _added_lines(base, head, cwd)
            messages = _commit_messages(base, head, cwd)
        else:
            # No base to compare against: the whole tree is being published.
            code, out = run_git(["ls-files"], cwd)
            if code != 0:
                continue
            added = ""
            chunks: List[str] = []
            for name in out.split():
                content, _ = read_file_payload(name, cwd)
                if content:
                    chunks.append(content)
            added = "\n".join(chunks)
            messages = _commit_messages(head + "~1", head, cwd) if code == 0 else ""

        # Source diffs may legitimately contain documented private-range
        # defaults, so the generic RFC1918 rule is not applied here; only
        # high-confidence leaks (tokens, host paths, personal e-mails,
        # internal hostnames and banned literals) are reported.
        findings.extend(scan_text(added, cfg, where="pushed diff", include_net=False))
        findings.extend(scan_text(messages, cfg, where="commit message", include_net=False))

    return findings


def main() -> int:
    try:
        raw = sys.stdin.read()
    except Exception:
        raw = ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}

    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    cwd = str(payload.get("cwd") or os.getcwd())

    if tool_name != "Bash":
        return 0

    try:
        findings = handle_push(str(tool_input.get("command") or ""), cwd)
    except Exception as exc:  # fail closed on unexpected errors
        print(
            "BLOCKED: the push sanitisation gate could not analyse the diff "
            f"({exc.__class__.__name__}). Refusing to push unverified content "
            "to a public remote.\n\n" + REMEDIATION,
            file=sys.stderr,
        )
        return 2

    return _block(findings)


if __name__ == "__main__":
    sys.exit(main())
