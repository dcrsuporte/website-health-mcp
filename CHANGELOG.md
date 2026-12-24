# Changelog

## 0.1.0 — unreleased
- Initial release: `audit_website`, `check_tls` and `check_email_dns` MCP
  tools over stdio, zero dependencies.
- SSRF guard: private/internal domains and IPs rejected in every spelling
  (including IPv4-mapped and NAT64 IPv6); HTTPS probe pinned to a validated
  public IP; mixed public/private DNS answers rejected.
- Protocol negotiation for MCP revisions 2024-11-05 through 2025-11-25,
  tool annotations (`readOnlyHint`) and output schemas.
