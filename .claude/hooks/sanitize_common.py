#!/usr/bin/env python3
"""Shared logic for the repo-local outbound sanitisation gate.

Project-local only: nothing in this file touches global Claude Code settings.

The gate exists because this repository is PUBLIC. It intercepts outbound
GitHub write operations (issues, comments, PRs, releases, gists, file writes
and any api.github.com call) and refuses payloads that contain private
environment data or personal information.

Pattern sources, in order of precedence:
  1. built-in rules below (generic, never project specific)
  2. .claude/sanitize-patterns.json      (tracked, GENERIC ONLY)
  3. .claude/sanitize-patterns.local.json (git-ignored, real values)
  4. .claude/env-map.local.md           (git-ignored, real values)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_DIR = Path(
    os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).resolve().parents[2]
)
CLAUDE_DIR = PROJECT_DIR / ".claude"

# --------------------------------------------------------------------------
# Built-in rules. Generic on purpose: no real host, domain, IP or e-mail.
# --------------------------------------------------------------------------

IP_RULES: Tuple[Tuple[str, str], ...] = (
    ("rfc1918_ipv4", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
    ("cgnat_ipv4", r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ("linklocal_ipv4", r"\b169\.254\.\d{1,3}\.\d{1,3}\b"),
    ("private_ipv6", r"\b(?:fc[0-9a-f]{2}:|fd[0-9a-f]{2}:)[0-9a-f:]+\b"),
    ("linklocal_ipv6", r"\bfe80:[0-9a-f:]+\b"),
)

PATH_RULES: Tuple[Tuple[str, str], ...] = (
    ("host_path_posix", r"(?:/Users|/home|/root|/Volumes|/private/var/root)/[A-Za-z0-9._\-]+"),
    ("host_path_windows", r"[A-Za-z]:\\+Users\\+[A-Za-z0-9._\-]+"),
)

TOKEN_RULES: Tuple[Tuple[str, str], ...] = (
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    ("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ("anthropic_key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    ("bitbucket_token", r"\b(?:ATBB|ATCTT)[A-Za-z0-9_\-]{16,}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{30,}"),
    ("docker_token", r"\bdckr_pat_[A-Za-z0-9_\-]{20,}"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_\-]{16,}"),
    ("google_oauth", r"\bya29\.[A-Za-z0-9_\-]{20,}"),
    ("generic_bearer", r"\b[Bb]earer\s+[A-Za-z0-9_\-\.=]{16,}"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("discord_webhook", r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}"),
    ("slack_webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]{20,}"),
    ("telegram_bot", r"https://api\.telegram\.org/bot\d{6,}:[A-Za-z0-9_\-]{20,}"),
    ("url_basic_auth", r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@\S+"),
    ("secret_assignment", r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-./+=]{8,}"),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")

# `gh` subcommands that publish content to GitHub.
GH_WRITE_GROUPS: Dict[str, Tuple[str, ...]] = {
    "issue": ("create", "edit", "comment", "close", "reopen"),
    "pr": ("create", "edit", "comment", "merge", "review", "close", "reopen"),
    "release": ("create", "edit", "upload"),
    "gist": ("create", "edit"),
    "repo": ("edit",),
}

# gh flags whose value becomes part of the published payload.
GH_PAYLOAD_FLAGS: Tuple[str, ...] = (
    "--body", "-b", "--body-file", "--title", "-t", "--notes", "--notes-file",
    "--description", "--comment", "--field", "-F", "--raw-field", "-f",
    "--input", "--input-file",
)
GH_FILE_FLAGS: Tuple[str, ...] = ("--body-file", "--notes-file", "--input", "--input-file")

WRITE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
GITHUB_API_HOSTS = ("api.github.com", "uploads.github.com")

MCP_WRITE_HINTS = (
    "create", "update", "edit", "comment", "add_", "merge", "close", "reopen",
    "upload", "push", "write", "delete", "replace",
)
MCP_READ_ONLY = ("get_", "list_", "search_", "read_", "fetch_", "view_")

# Variables that are safe to expand inside an outbound payload.
SAFE_EXPANSIONS = frozenset({
    "PATH", "HOME", "PWD", "SHELL", "USER", "LANG", "LC_ALL", "TERM", "TZ",
    "CI", "GITHUB_ACTIONS", "GITHUB_WORKFLOW", "GITHUB_RUN_ID",
    "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_HEAD_REF",
    "GITHUB_BASE_REF", "GITHUB_SHA", "GITHUB_REF", "GITHUB_OUTPUT",
})


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

def _read_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_config() -> Dict[str, Any]:
    """Merge the tracked generic config with the git-ignored local config."""
    cfg = _read_json(CLAUDE_DIR / "sanitize-patterns.json")
    local = _read_json(CLAUDE_DIR / "sanitize-patterns.local.json")
    for key in (
        "internal_host_suffixes",
        "allowed_email_domains",
        "allow_exact",
        "doc_ip_ranges",
        "custom_domains",
        "banned_literals",
        "extra_emails",
        "public_in_repo",
    ):
        merged: List[str] = []
        for source in (cfg.get(key), local.get(key)):
            if isinstance(source, list):
                merged.extend(str(item) for item in source)
        cfg[key] = merged
    return cfg


_TOKEN_CELL_RE = re.compile(r"`\$\{([A-Z0-9_]+)\}`")


def env_maps() -> List[Tuple[str, Dict[str, str]]]:
    """Parse the two-tier symbolic context files into {TOKEN: value} maps.

    `.claude/env-map.local.md` holds the real values. `.claude/env-map.example.md`
    is the tracked template: it contributes token NAMES only, because its
    second column is a description rather than a value.
    """
    maps: List[Tuple[str, Dict[str, str]]] = []
    for name in ("env-map.local.md", "env-map.example.md"):
        path = CLAUDE_DIR / name
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue
        is_local = name == "env-map.local.md"
        tokens: Dict[str, str] = {}
        for line in text.splitlines():
            match = _TOKEN_CELL_RE.search(line)
            if not match:
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 2:
                continue
            value = cells[1].strip("`").strip() if is_local else ""
            tokens[match.group(1)] = value
        maps.append((name, tokens))
    return maps


def symbolic_tokens() -> Dict[str, str]:
    """Token name -> value.

    The local map wins over the template, so a real value is never replaced
    by a template description.
    """
    out: Dict[str, str] = {}
    for name, tokens in env_maps():
        for token, value in tokens.items():
            if value or token not in out:
                out[token] = value
    return out


def sensitive_values() -> List[str]:
    """Real values from the git-ignored env-map that must never be published."""
    out: List[str] = []
    for name, tokens in env_maps():
        if "local" not in name:
            continue
        for value in tokens.values():
            if value and _looks_sensitive(value):
                out.append(value)
    return out


def _looks_sensitive(value: str) -> bool:
    # An SSH remote or a public URL is not private infrastructure.
    if "github.com" in value.lower() or "gitlab.com" in value.lower():
        return False
    if "@" in value:
        return True
    if value.startswith(("/", "./", "../", "~/")) or re.match(r"^[A-Za-z]:[\\/]", value):
        return True
    if IPV4_RE.search(value):
        return True
    if re.search(r"\.(?:local|lan|internal|intranet|home\.arpa)\b", value, re.I):
        return True
    return False


def banned_literals(cfg: Dict[str, Any]) -> List[str]:
    """Literals that must never appear in an outbound payload.

    Values listed under `public_in_repo` are exempt: they already ship in a
    tracked file, so publishing them again leaks nothing new.
    """
    public = {str(v).strip() for v in cfg.get("public_in_repo", [])}
    out = [str(v) for v in cfg.get("banned_literals", []) if str(v).strip()]
    out.extend(sensitive_values())
    seen: set = set()
    uniq: List[str] = []
    for item in out:
        if item in public or item in seen:
            continue
        seen.add(item)
        uniq.append(item)
    return uniq


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

class Finding(dict):
    """A single policy violation: rule name plus the offending text."""

    @property
    def rule(self) -> str:
        return str(self["rule"])

    @property
    def value(self) -> str:
        return str(self["value"])


def _mask(value: str) -> str:
    """Never echo the full secret back into the transcript."""
    text = value.strip()
    if len(text) <= 4:
        return "*" * len(text)
    if IPV4_RE.fullmatch(text):
        parts = text.split(".")
        return f"{parts[0]}.{parts[1]}.x.x"
    if "@" in text:
        local, _, domain = text.partition("@")
        return f"{local[:2]}***@{domain[:3]}***"
    return f"{text[:3]}***"


def _dedupe(findings: Sequence[Finding]) -> List[Finding]:
    seen: set = set()
    out: List[Finding] = []
    for finding in findings:
        key = (finding["rule"], finding["value"])
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def scan_text(
    text: str,
    cfg: Dict[str, Any],
    where: str = "payload",
    include_net: bool = True,
) -> List[Finding]:
    """Scan a text blob for anything that must not leave the machine.

    `include_net` covers generic RFC1918/CGNAT addresses. It is enabled for
    outbound issue/PR payloads but disabled for source diffs, where a private
    range may legitimately be a documented default.
    """
    if not text:
        return []
    allow = {str(v).strip() for v in cfg.get("allow_exact", [])}
    # Values that already ship in a tracked file are public already.
    public = {str(v).strip() for v in cfg.get("public_in_repo", [])}
    # A CIDR in allow_exact also exempts its bare network address.
    for entry in list(allow):
        if "/" in entry:
            allow.add(entry.split("/", 1)[0])
    for entry in list(public):
        if "/" in entry:
            public.add(entry.split("/", 1)[0])
    findings: List[Finding] = []

    if include_net:
        for rule, pattern in IP_RULES:
            for match in re.finditer(pattern, text):
                value = match.group(0)
                if value in allow or value in public:
                    continue
                findings.append(Finding(rule=rule, value=value, where=where))

    for rule, pattern in PATH_RULES:
        for match in re.finditer(pattern, text):
            value = match.group(0)
            if value in allow:
                continue
            findings.append(Finding(rule=rule, value=value, where=where))

    for rule, pattern in TOKEN_RULES:
        for match in re.finditer(pattern, text):
            value = match.group(0)
            if value in allow:
                continue
            findings.append(Finding(rule=rule, value=value, where=where))

    allowed_domains = {d.lower() for d in cfg.get("allowed_email_domains", [])}
    for match in EMAIL_RE.finditer(text):
        value = match.group(0)
        if value in allow or value in public:
            continue
        domain = value.rsplit("@", 1)[1].lower()
        # An allowed domain also covers its subdomains, so `anthropic.com`
        # covers `noreply.anthropic.com`.
        if any(
            domain == allowed or domain.endswith("." + allowed)
            for allowed in allowed_domains
        ):
            continue
        findings.append(Finding(rule="personal_email", value=value, where=where))

    suffixes = cfg.get("internal_host_suffixes", [])
    if suffixes:
        alternation = "|".join(re.escape(str(s)) for s in suffixes)
        # The negative lookahead keeps file names such as `env-map.local.md`
        # from being read as a hostname.
        pattern = re.compile(
            r"\b(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+(?:"
            + alternation
            + r")(?![.\w])",
            re.I,
        )
        for match in pattern.finditer(text):
            value = match.group(0)
            if value in allow or value in public:
                continue
            findings.append(Finding(rule="internal_hostname", value=value, where=where))

    for domain in cfg.get("custom_domains", []):
        domain = str(domain).strip()
        if not domain or domain in allow:
            continue
        for match in re.finditer(re.escape(domain), text, re.I):
            findings.append(
                Finding(rule="internal_domain", value=match.group(0), where=where)
            )

    for email in cfg.get("extra_emails", []):
        email = str(email).strip()
        if not email or email in allow:
            continue
        for match in re.finditer(re.escape(email), text, re.I):
            findings.append(
                Finding(rule="internal_email", value=match.group(0), where=where)
            )

    for literal in banned_literals(cfg):
        if literal in allow:
            continue
        if IPV4_RE.fullmatch(literal):
            pattern = re.compile(r"(?<![\d.])" + re.escape(literal) + r"(?![\d.])")
        else:
            pattern = re.compile(re.escape(literal), re.I)
        for match in pattern.finditer(text):
            findings.append(
                Finding(rule="banned_literal", value=match.group(0), where=where)
            )

    return _dedupe(findings)


# --------------------------------------------------------------------------
# Shell lexing
# --------------------------------------------------------------------------

class Token:
    """One shell token, with the expansions the shell would perform on it."""

    __slots__ = ("raw", "value", "vars", "subst")

    def __init__(self, raw: str = "", value: str = "") -> None:
        self.raw = raw
        self.value = value
        self.vars: List[str] = []   # variable names the shell would expand
        self.subst: List[str] = []  # command substitutions the shell would run

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Token(raw={self.raw!r}, value={self.value!r})"


def split_segments(command: str) -> List[str]:
    """Split a shell command on `&&`, `||`, `;`, `|`, `&` and newlines.

    Quoted regions are never split, so a payload containing `;` stays intact.
    """
    segments: List[str] = []
    current: List[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            current.append(ch)
            if ch == "\\" and i + 1 < n:
                current.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
            current.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            current.append(ch)
            current.append(command[i + 1])
            i += 2
            continue
        if ch == "\n" or ch == ";":
            segments.append("".join(current))
            current = []
            i += 1
            continue
        if command.startswith("&&", i) or command.startswith("||", i):
            segments.append("".join(current))
            current = []
            i += 2
            continue
        if ch in "|&":
            segments.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    segments.append("".join(current))
    return [s for s in (seg.strip() for seg in segments) if s]


_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def extract_heredocs(command: str) -> Tuple[List[str], str]:
    """Return (bodies, command_without_bodies).

    Heredoc bodies are literal text in the command, so they can be scanned.
    """
    bodies: List[str] = []
    lines = command.split("\n")
    out_lines: List[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = _HEREDOC_RE.search(line)
        if not match:
            out_lines.append(line)
            index += 1
            continue
        delimiter = match.group(2)
        body: List[str] = []
        index += 1
        while index < len(lines) and lines[index].strip() != delimiter:
            body.append(lines[index])
            index += 1
        bodies.append("\n".join(body))
        out_lines.append(line)
        index += 1
    return bodies, "\n".join(out_lines)


def _read_var(text: str, i: int) -> Tuple[bool, str, Optional[str], int]:
    """Parse a `$VAR`, `${VAR}` or `$(...)` reference at position i."""
    if text.startswith("$(", i):
        depth = 0
        j = i
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        inner = text[i + 2:j]
        return True, f"$({inner})", None, min(j + 1, len(text))
    if text.startswith("${", i):
        j = text.find("}", i)
        if j == -1:
            return False, "", None, i
        name = text[i + 2:j]
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return False, "", None, i
        return True, f"${{{name}}}", name, j + 1
    if i + 1 < len(text) and re.match(r"^[A-Za-z_]", text[i + 1]):
        j = i + 1
        while j < len(text) and re.match(r"^[A-Za-z0-9_]", text[j]):
            j += 1
        return True, f"${text[i + 1:j]}", text[i + 1:j], j
    return False, "", None, i


def tokenize(text: str) -> List[Token]:
    """Split a shell fragment into tokens, tracking expansions.

    Single-quoted text is literal: no expansion happens and no variable
    reference is recorded. Double-quoted and unquoted text may be expanded
    by the shell, so their variable references are recorded.
    """
    tokens: List[Token] = []
    current: Optional[Token] = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            if current:
                tokens.append(current)
                current = None
            i += 1
            continue
        if current is None:
            current = Token()
        if ch == "'":
            j = text.find("'", i + 1)
            if j == -1:
                j = n
            current.raw += text[i:j + 1]
            current.value += text[i + 1:j]
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            buf: List[str] = []
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == '"':
                    break
                if text[j] == "$":
                    handled, replacement, name, nxt = _read_var(text, j)
                    if handled:
                        buf.append(replacement)
                        if name:
                            current.vars.append(name)
                        else:
                            current.subst.append(replacement)
                        j = nxt
                        continue
                buf.append(text[j])
                j += 1
            current.raw += text[i:min(j + 1, n)]
            current.value += "".join(buf)
            i = min(j + 1, n)
            continue
        if ch == "\\" and i + 1 < n:
            current.raw += text[i:i + 2]
            current.value += text[i + 1]
            i += 2
            continue
        if ch == "$":
            handled, replacement, name, nxt = _read_var(text, i)
            if handled:
                current.raw += text[i:nxt]
                current.value += replacement
                if name:
                    current.vars.append(name)
                else:
                    current.subst.append(replacement)
                i = nxt
                continue
        current.raw += ch
        current.value += ch
        i += 1
    if current:
        tokens.append(current)
    return tokens


# --------------------------------------------------------------------------
# Shell helpers
# --------------------------------------------------------------------------

def gh_subcommand(tokens: List[Token]) -> Tuple[str, str]:
    """Return the (group, action) of a `gh` invocation, e.g. ("issue", "create")."""
    args = tokens[1:]
    index = 0
    while index < len(args):
        raw = args[index].raw
        if raw in ("--repo", "--hostname", "-R"):
            index += 2
            continue
        if raw.startswith("-"):
            index += 1
            continue
        break
    if index >= len(args):
        return "", ""
    group = args[index].value
    action = ""
    if index + 1 < len(args) and not args[index + 1].raw.startswith("-"):
        action = args[index + 1].value
    return group, action


def strip_prefixes(tokens: List[Token]) -> List[Token]:
    """Drop `FOO=bar` assignments and wrapper programs (env, command, sudo)."""
    index = 0
    while index < len(tokens):
        raw = tokens[index].raw
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", raw):
            index += 1
            continue
        if raw in ("env", "command", "nohup", "time", "exec"):
            index += 1
            continue
        break
    return tokens[index:]


def flag_value(tokens: List[Token], flag: str) -> Optional[Token]:
    """Find the value of a flag, supporting `--flag value` and `--flag=value`."""
    for index, token in enumerate(tokens):
        raw = token.raw
        if raw == flag:
            return tokens[index + 1] if index + 1 < len(tokens) else None
        if raw.startswith(flag + "="):
            return Token(value=token.value.split("=", 1)[1])
    return None


def read_file_payload(path: str, cwd: str) -> Tuple[Optional[str], Optional[str]]:
    """Read a payload file. Returns (content, error)."""
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path(cwd or str(PROJECT_DIR)) / candidate
    try:
        return candidate.read_text(encoding="utf-8", errors="replace"), None
    except Exception as exc:
        return None, f"{path}: {exc.__class__.__name__}"


def run_git(args: Sequence[str], cwd: str) -> Tuple[int, str]:
    """Run a git command inside the project. Returns (returncode, stdout)."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd or str(PROJECT_DIR),
            capture_output=True,
            text=True,
            timeout=20,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return 1, ""


def resolve_substitution(
    expression: str, cwd: str
) -> Tuple[Optional[str], Optional[str]]:
    """Resolve a `$(...)` substitution when it is a plain `cat <file>`.

    Returns (content, error). When the substitution is not a plain file read
    the content is unknown and the caller must fail closed.
    """
    inner = expression.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    match = re.match(r"^cat\s+(.+)$", inner.strip())
    if not match:
        return None, "unsupported substitution"
    path = match.group(1).strip().strip("'\"")
    return read_file_payload(path, cwd)
