# DCR Website Health — MCP server

Free, open-source [Model Context Protocol](https://modelcontextprotocol.io)
server (stdio, **zero dependencies**, Node.js ≥ 18) that audits a public domain
from your AI agent — the checks an IT support team runs before a client calls
to say "the site is down" or "our email lands in spam":

| Tool | What it answers |
|---|---|
| `audit_website(domain)` | Full report: HTTPS status/response time, TLS expiry & issuer, security headers, MX/SPF/DMARC, **0–100 score** and prioritised issues |
| `check_tls(domain)` | "Is the certificate about to expire?" — validity, days remaining, issuer |
| `check_email_dns(domain)` | "Why does our email land in spam?" — MX, SPF and DMARC records/policy |

All tools are **read-only** (`readOnlyHint: true`), need **no API key**, never
log in, and reject private/internal targets (localhost, LAN ranges,
IPv4-mapped/NAT64 forms, hostnames resolving to private IPs — the HTTPS probe
is pinned to a validated public IP, so DNS rebinding does not help).

## Install

Once published to npm, any MCP client can run it with `npx`:

```json
{
  "mcpServers": {
    "dcr-website-health": {
      "command": "npx",
      "args": ["-y", "@dcrsuporte/website-health-mcp"]
    }
  }
}
```

Or from a clone of this repository (works today, no install step):

```json
{
  "mcpServers": {
    "dcr-website-health": {
      "command": "node",
      "args": ["/absolute/path/to/website-health-mcp/server.js"]
    }
  }
}
```

Then ask your agent, for example: *"Audit example.com and tell me what to fix
first"* or *"Check the TLS certificate and email DNS of our client's domain"*.

## Example output (illustrative, trimmed)

```json
{
  "domain": "example.com",
  "checked_at": "2026-12-24T03:00:00.000Z",
  "ips": ["93.184.215.14"],
  "https": {
    "status": 200,
    "response_ms": 180,
    "tls": { "days_remaining": 76, "issuer": "…", "authorized": true },
    "headers": { "hsts": true, "csp": false, "x_content_type_options": true, "x_frame_options": false }
  },
  "email_dns": { "mx": ["mail.example.com"], "spf": "v=spf1 …", "dmarc": "v=DMARC1; p=quarantine" },
  "score": 92,
  "issues": [
    { "code": "missing_csp", "severity": "low", "message": "Missing Content-Security-Policy" }
  ]
}
```

## Honest limits

- **One HTTPS probe** of `/` on one validated IP; redirects are reported
  (`location`), not followed, and page content is never stored.
- **No DKIM check** — DKIM needs a selector name, which cannot be guessed.
- TLS is probed with verification reported (`authorized`), not enforced, so an
  expired/mismatched certificate still returns its expiry date for triage.
- The score is a prioritisation heuristic, not a ranking or security grade.
- Only audit domains you own or are authorised to check.

## Need it as a hosted API?

Batch audits (up to 10 domains per call), quotas and an SLA-friendly endpoint
live in the paid **Website Health API on RapidAPI**:
<https://rapidapi.com/DCRSUPORTE/api/website-health-api>

This MCP server stays free and fully functional for single-domain checks —
the API is for automation at volume, not a paywall on the basics.

## Development

```bash
node server.js        # speaks MCP JSON-RPC over stdio
npm test              # offline tests (node --test)
```

No build step, no dependencies to audit. `src/audit.js` is the engine;
`server.js` is the MCP transport. Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## About

Built by [DCR Suporte em Tecnologia](https://dcrsuporte.com.br) (Brazil) —
IT support, networks and websites for small businesses. If this server saves
you a client call, sponsoring the maintainer (when GitHub Sponsors is enabled
on the account) or trying the RapidAPI version above is appreciated — neither
is required, and no support SLA is promised either way.

MIT © DCR Suporte em Tecnologia — see [LICENSE](LICENSE).
