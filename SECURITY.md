# Security policy

This server is read-only and rejects private/internal targets by design
(SSRF guard). If you find a way to make it probe a private address, follow a
redirect into one, or leak anything beyond the public DNS/TLS facts it
reports, please report it privately first:

- GitHub: open a private security advisory on this repository, or
- Email: dcrsuporte@gmail.com with subject `website-health-mcp security`.

Please do not open a public issue for an unpatched SSRF bypass. We aim to
acknowledge reports within a few business days. Only the latest release is
supported with fixes.
