# Contributing

Thanks for helping. Ground rules that keep this server trustworthy:

1. **Zero dependencies.** Node.js built-ins only — no `dependencies` in
   `package.json`, ever. That is a feature users can audit.
2. **Read-only and SSRF-safe.** New tools must reject private/internal
   targets the same way `src/audit.js` does, never log in, and never store
   page content.
3. **Honest limits.** If a check cannot see something (DKIM selectors,
   JavaScript-rendered content, redirects), say so in the tool description
   and README instead of implying coverage.
4. **Tests offline.** `npm test` must pass without network access; add a
   regression test for every bug fix.
5. Keep `package.json` `mcpName`, `server.json` `name` and both `version`
   fields in sync (the test suite enforces this), and bump the version for
   any published change — MCP Registry versions are immutable.

Run `npm test` before opening a pull request.
