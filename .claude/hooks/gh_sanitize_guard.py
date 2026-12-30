#!/usr/bin/env python3
"""PreToolUse gate: block outbound GitHub writes that leak private data.

Intercepts ONLY outbound GitHub write operations:
  * Bash   `gh issue|pr|release|gist|repo|api ...` write subcommands
  * Bash   `curl` / `wget` calls targeting api.github.com with a write body
  * MCP    `mcp__github__*` write tools

Everything else is untouched: local git, Gitea commands, file reads and writes,
`gh` read commands, and any non-GitHub network call.

Exit codes:
  0  allowed
  2  blocked (a rule matched; remediation is printed on stderr)
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sanitize_common import (  # noqa: E402
    Finding,
    GH_FILE_FLAGS,
    GH_PAYLOAD_FLAGS,
    GH_WRITE_GROUPS,
    GITHUB_API_HOSTS,
    MCP_READ_ONLY,
    MCP_WRITE_HINTS,
    SAFE_EXPANSIONS,
    WRITE_HTTP_METHODS,
    Token,
    extract_heredocs,
    flag_value,
    gh_subcommand,
    load_config,
    read_file_payload,
    resolve_substitution,
    scan_text,
    split_segments,
    strip_prefixes,
    symbolic_tokens,
    tokenize,
)

REMEDIATION = """\
Outbound GitHub payloads must not contain private environment data.

Rewrite the payload using the symbolic tokens from .claude/env-map.local.md
(e.g. ${PRIMARY_HOST}, ${NAS_IP}, ${LOCAL_DOMAIN}, ${DATA_ROOT}) and
repo-relative paths (e.g. templates/, internal/).

A symbolic token must survive the shell, so wrap it in SINGLE quotes:
    --body 'down at ${NAS_IP}'
Double quotes (or no quotes) make Bash expand the variable before it reaches
GitHub, which publishes the real value or drops the placeholder.

Never paste raw private IPs, host paths, e-mail addresses, API tokens or
webhook URLs into an issue, comment, PR, README, wiki page or release note."""

_SYMBOLIC_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _finding_lines(findings: Sequence[Finding]) -> str:
    lines = []
    for finding in findings:
        lines.append(
            "  - rule: {:<26} value: {:<30} in: {}".format(
                finding["rule"], finding["value"], finding["where"]
            )
        )
    return "\n".join(lines)


def _block(findings: Sequence[Finding]) -> int:
    if not findings:
        return 0
    print(
        "BLOCKED: outbound GitHub payload contains private or personal data.\n"
        + _finding_lines(findings)
        + "\n\n"
        + REMEDIATION,
        file=sys.stderr,
    )
    return 2


# --------------------------------------------------------------------------
# Shell expansion checking
# --------------------------------------------------------------------------

def _check_expansions(
    tokens: List[Token], cfg: Dict[str, Any], where: str
) -> List[Finding]:
    """Flag variables the shell would expand inside an outbound payload.

    Single-quoted text is literal, so only double-quoted and unquoted
    references are recorded by the tokenizer and reach this function.
    """
    findings: List[Finding] = []
    known = symbolic_tokens()
    for token in tokens:
        for name in token.vars:
            if name in SAFE_EXPANSIONS:
                continue
            if name in known or _SYMBOLIC_NAME_RE.match(name):
                findings.append(
                    Finding(
                        rule="symbolic_token_would_expand",
                        value=name,
                        where=f"{where} (${name})",
                    )
                )
                continue
            value = os.environ.get(name)
            if value and scan_text(value, cfg, where=f"{where} (${name})"):
                findings.append(
                    Finding(
                        rule="env_expansion_leak",
                        value=value,
                        where=f"{where} (${name})",
                    )
                )
    return findings


# --------------------------------------------------------------------------
# gh CLI
# --------------------------------------------------------------------------

def _gh_is_write(tokens: List[Token]) -> bool:
    group, action = gh_subcommand(tokens)
    if group == "api":
        return True
    actions = GH_WRITE_GROUPS.get(group)
    if not actions:
        return False
    return action in actions


def _api_is_write(tokens: List[Token]) -> bool:
    method = flag_value(tokens, "--method") or flag_value(tokens, "-X")
    if method:
        return method.value.upper() in WRITE_HTTP_METHODS
    for flag in ("--field", "-F", "--raw-field", "-f", "--input", "--input-file"):
        if flag_value(tokens, flag) is not None:
            return True
    return False


def _pipe_source(segments: List[str], index: int) -> str:
    """Best-effort lookup of the file feeding a pipe into segment `index`."""
    if index <= 0:
        return ""
    previous = segments[index - 1]
    match = re.search(r"(?:^|[|])\s*(?:cat|head|tail)\s+(?:-n\s*\d+\s+)?([^\s|;&]+)", previous)
    if match:
        return match.group(1).strip("'\"")
    return ""


def _collect_gh_payloads(
    tokens: List[Token],
    cwd: str,
    heredoc_bodies: List[str],
    pipe_source: str,
) -> Tuple[List[Tuple[str, str]], List[Finding]]:
    """Return ((where, text), ...) plus hard failures (fail closed)."""
    payloads: List[Tuple[str, str]] = []
    failures: List[Finding] = []
    group, action = gh_subcommand(tokens)

    for flag in GH_PAYLOAD_FLAGS:
        value = flag_value(tokens, flag)
        if value is None:
            continue
        where = f"gh {group} {action} {flag}".strip()

        if flag in GH_FILE_FLAGS:
            path = value.value.strip()
            if path == "-":
                if heredoc_bodies:
                    payloads.append((f"{where} (stdin heredoc)", heredoc_bodies[0]))
                elif pipe_source:
                    content, _ = read_file_payload(pipe_source, cwd)
                    if content is None:
                        failures.append(
                            Finding(
                                rule="unreadable_payload",
                                value=pipe_source,
                                where=where,
                            )
                        )
                    else:
                        payloads.append((f"{where} (stdin pipe)", content))
                else:
                    failures.append(
                        Finding(
                            rule="unverifiable_stdin_payload",
                            value="--body-file -",
                            where=where,
                        )
                    )
                continue
            content, _ = read_file_payload(path, cwd)
            if content is None:
                failures.append(
                    Finding(rule="unreadable_payload", value=path, where=where)
                )
                continue
            payloads.append((where, content))
            continue

        if value.subst:
            resolved: List[str] = []
            for expression in value.subst:
                content, error = resolve_substitution(expression, cwd)
                if content is None:
                    failures.append(
                        Finding(
                            rule="unverifiable_substitution",
                            value=expression[:80],
                            where=where,
                        )
                    )
                    continue
                resolved.append(content)
            if resolved and not failures:
                payloads.append((f"{where} (substitution)", "\n".join(resolved)))
            continue

        payloads.append((where, value.value))

    # `gh gist create <file>` publishes the file content itself.
    if group == "gist" and action == "create":
        for token in tokens[1:]:
            if token.raw.startswith("-"):
                continue
            candidate = Path(token.value)
            if candidate.is_absolute() or "/" in token.value:
                content, _ = read_file_payload(token.value, cwd)
                if content is not None:
                    payloads.append((f"gh gist create {token.value}", content))

    return payloads, failures


# --------------------------------------------------------------------------
# curl / wget
# --------------------------------------------------------------------------

def _is_github_target(text: str) -> bool:
    return any(host in text for host in GITHUB_API_HOSTS)


def _http_is_write(tokens: List[Token]) -> bool:
    method = flag_value(tokens, "--request") or flag_value(tokens, "-X")
    if method:
        return method.value.upper() in WRITE_HTTP_METHODS
    method = flag_value(tokens, "--method")
    if method:
        return method.value.upper() in WRITE_HTTP_METHODS
    for flag in (
        "--data", "-d", "--data-raw", "--data-binary", "--data-urlencode",
        "--form", "-F", "--form-string", "--json", "--post-data", "--post-file",
    ):
        if flag_value(tokens, flag) is not None:
            return True
    return False


def _collect_http_payloads(
    tokens: List[Token], cwd: str
) -> Tuple[List[Tuple[str, str]], List[Finding]]:
    payloads: List[Tuple[str, str]] = []
    failures: List[Finding] = []

    for token in tokens:
        if token.value.startswith(("http://", "https://")) and _is_github_target(token.value):
            payloads.append(("curl/wget url", token.value))

    for flag in (
        "--data", "-d", "--data-raw", "--data-binary", "--data-urlencode",
        "--form", "-F", "--form-string", "--json", "--post-data", "--post-file",
    ):
        value = flag_value(tokens, flag)
        if value is None:
            continue
        where = f"curl/wget {flag}"
        text = value.value
        if text.startswith("@"):
            content, _ = read_file_payload(text[1:], cwd)
            if content is None:
                failures.append(
                    Finding(rule="unreadable_payload", value=text[1:], where=where)
                )
            else:
                payloads.append((where, content))
            continue
        payloads.append((where, text))

    return payloads, failures


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def handle_bash(command: str, cwd: str) -> List[Finding]:
    cfg = load_config()
    findings: List[Finding] = []
    heredoc_bodies, stripped = extract_heredocs(command)

    segments = split_segments(stripped)
    for index, segment in enumerate(segments):
        tokens = strip_prefixes(tokenize(segment))
        if not tokens:
            continue
        program = os.path.basename(tokens[0].value)

        if program == "gh":
            if not _gh_is_write(tokens):
                continue
            group, _ = gh_subcommand(tokens)
            if group == "api" and not _api_is_write(tokens):
                continue
            payloads, failures = _collect_gh_payloads(
                tokens, cwd, heredoc_bodies, _pipe_source(segments, index)
            )
            findings.extend(failures)
            for where, text in payloads:
                findings.extend(scan_text(text, cfg, where))
            findings.extend(_check_expansions(tokens, cfg, "gh"))
            continue

        if program in ("curl", "wget"):
            if not _is_github_target(" ".join(t.value for t in tokens)):
                continue
            if not _http_is_write(tokens):
                continue
            payloads, failures = _collect_http_payloads(tokens, cwd)
            findings.extend(failures)
            for where, text in payloads:
                findings.extend(scan_text(text, cfg, where))
            findings.extend(_check_expansions(tokens, cfg, "curl/wget"))
            continue

    return findings


def handle_mcp(tool_name: str, tool_input: Dict[str, Any]) -> List[Finding]:
    cfg = load_config()
    findings: List[Finding] = []

    lowered = tool_name.lower()
    if any(marker in lowered for marker in MCP_READ_ONLY):
        return findings
    if not any(marker in lowered for marker in MCP_WRITE_HINTS):
        return findings

    def walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            findings.extend(scan_text(node, cfg, where=f"{tool_name}.{path}"))
        elif isinstance(node, dict):
            for key, value in node.items():
                walk(value, f"{path}.{key}" if path else str(key))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{path}[{index}]")

    walk(tool_input, "")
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

    try:
        if tool_name == "Bash":
            findings = handle_bash(str(tool_input.get("command") or ""), cwd)
        elif tool_name.startswith("mcp__github__"):
            findings = handle_mcp(
                tool_name, tool_input if isinstance(tool_input, dict) else {}
            )
        else:
            findings = []
    except Exception as exc:  # fail closed on unexpected errors
        print(
            "BLOCKED: the outbound sanitisation gate could not analyse the "
            f"payload ({exc.__class__.__name__}). Refusing to send unverified "
            "content to GitHub.\n\n" + REMEDIATION,
            file=sys.stderr,
        )
        return 2

    return _block(findings)


if __name__ == "__main__":
    sys.exit(main())
