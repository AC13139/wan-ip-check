# Environment Map — Template

Symbolic tokens for a local deployment of **wan-ip-check**.

> Copy this file to `.claude/env-map.local.md` and fill in the real values.
> `.claude/env-map.local.md` is **git-ignored** and must never be committed.
> This template is **tracked** and must never contain a real value.

| Token | Meaning | Example value (documentation range) |
|---|---|---|
| `${PRIMARY_HOST}` | Main WAN-facing hostname | `wan.example.net` |
| `${NAS_IP}` | NAS device LAN address | `192.0.2.10` |
| `${LOCAL_DOMAIN}` | Internal DNS suffix | `lan.example.net` |
| `${DATA_ROOT}` | Host path of the SQLite data directory | `/srv/wan-ip-check/data` |
| `${LAN_SUBNET}` | LAN CIDR | `192.0.2.0/24` |
| `${GATEWAY_IP}` | Default gateway | `192.0.2.1` |
| `${UPSTREAM_HOST}` | Upstream or proxy endpoint | `proxy.example.net` |
| `${WAN_IFACE}` | Primary WAN interface name | `eth0` |
| `${MCP_ENDPOINT}` | MCP server URL | `https://mcp.example.net/mcp` |
| `${CF_ACCOUNT_ID}` | Cloudflare account ID | `acct_0000000000000000` |
| `${CF_ZONE_ID}` | Cloudflare zone ID | `zone_0000000000000000` |
| `${CF_DNS_RECORD_ID}` | Cloudflare DNS record ID | `rec_0000000000000000` |
| `${PBR_GATEWAY}` | PBR next hop | `192.0.2.254` |
| `${PBR_TABLE}` | PBR routing table ID | `100` |
| `${MAINTAINER_EMAIL}` | Maintainer contact address | `maintainer@[example-domain]` |
| `${REPO_REMOTE}` | Git remote URL | `git@github.com:AC13139/wan-ip-check.git` |

## Rules

- Use `${TOKEN}` verbatim in GitHub issues, comments, PRs, READMEs and wiki pages.
- Use repo-relative paths (`templates/`, `internal/`) for anything inside the repository.
- Never paste raw private IPs, host paths, personal e-mail addresses, API tokens
  or webhook URLs into any outbound artefact.
- Never store passwords, API tokens or keys in this file. It describes
  topology only; secrets stay in the environment or a secret manager.
- When a symbolic token appears inside a shell command, wrap it in **single
  quotes** so Bash does not expand it:
  `gh issue create --title 'gateway ${GATEWAY_IP} is down' --body '...'`
- The agent resolves `${TOKEN}` against `.claude/env-map.local.md` when it
  needs the real local value, and writes the token — never the value — into
  anything published.
