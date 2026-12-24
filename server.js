#!/usr/bin/env node
'use strict';
// DCR Website Health — MCP server over stdio (JSON-RPC 2.0), zero dependencies.
// Read-only tools that audit a public domain: HTTPS status, TLS expiry/issuer,
// security headers, MX/SPF/DMARC, a 0-100 score and machine-readable issues.
// Private/internal targets are rejected (SSRF guard in src/audit.js).
//
// Protocol: implements the initialize-handshake revisions
// (2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25). It deliberately does NOT
// claim newer stateless revisions it does not implement; negotiation answers
// with the newest supported revision when the client asks for anything else.
const readline = require('node:readline');
const { auditDomain, checkEmailDns, checkTls } = require('./src/audit');

const SERVER_INFO = { name: 'dcr-website-health', title: 'DCR Website Health', version: '0.1.0' };
const SUPPORTED_PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const TOOL_TIMEOUT_MS = 20_000;

const domainInput = {
  type: 'object',
  properties: {
    domain: {
      type: 'string',
      description: 'Public domain to audit, e.g. "example.com" (a full https:// URL is accepted and reduced to its host). IP literals and private/internal names are rejected.',
    },
  },
  required: ['domain'],
  additionalProperties: false,
};
const issueList = {
  type: 'array',
  items: {
    type: 'object',
    properties: {
      code: { type: 'string' },
      severity: { type: 'string', enum: ['high', 'medium', 'low'] },
      message: { type: 'string' },
    },
    required: ['code', 'severity', 'message'],
  },
};
const readOnly = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

const TOOLS = [
  {
    name: 'audit_website',
    title: 'Audit website health',
    description: 'Full health audit of a public domain in one call: HTTPS status and response time, TLS certificate expiry/issuer/validity, security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options), email DNS (MX, SPF, DMARC), a 0-100 score and prioritised issues. Read-only; no login, no page content stored.',
    inputSchema: domainInput,
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        checked_at: { type: 'string' },
        ips: { type: 'array', items: { type: 'string' } },
        https: { type: 'object' },
        email_dns: { type: 'object' },
        score: { type: 'number' },
        issues: issueList,
      },
      required: ['domain', 'checked_at', 'score', 'issues'],
    },
    annotations: { title: 'Audit website health', ...readOnly },
    run: auditDomain,
  },
  {
    name: 'check_tls',
    title: 'Check TLS certificate',
    description: 'HTTPS/TLS-only check of a public domain: certificate validity, days remaining, issuer, HTTPS status and response time. Use it to answer "is the certificate about to expire?" without a full audit. Read-only.',
    inputSchema: domainInput,
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        checked_at: { type: 'string' },
        https: { type: 'object' },
        issues: issueList,
      },
      required: ['domain', 'checked_at', 'issues'],
    },
    annotations: { title: 'Check TLS certificate', ...readOnly },
    run: checkTls,
  },
  {
    name: 'check_email_dns',
    title: 'Check email DNS (MX/SPF/DMARC)',
    description: 'Email-authentication DNS check of a public domain: MX records, SPF record and DMARC record/policy, with issues for anything missing or monitoring-only (p=none). DKIM is not checked (it needs a selector). Read-only.',
    inputSchema: domainInput,
    outputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        checked_at: { type: 'string' },
        email_dns: { type: 'object' },
        issues: issueList,
      },
      required: ['domain', 'checked_at', 'issues'],
    },
    annotations: { title: 'Check email DNS (MX/SPF/DMARC)', ...readOnly },
    run: checkEmailDns,
  },
];

function reply(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
}
function replyError(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\n');
}

async function handle(message) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) return; // no batch support
  const { id, method, params } = message;
  const isNotification = id === undefined || id === null;
  switch (method) {
    case 'initialize': {
      const requested = params && params.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOLS.includes(requested)
        ? requested
        : SUPPORTED_PROTOCOLS[0];
      return reply(id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: 'Audit public domains with audit_website (full report), check_tls (certificate) or check_email_dns (MX/SPF/DMARC). All tools are read-only and reject private/internal targets.',
      });
    }
    case 'notifications/initialized':
    case 'notifications/cancelled':
      return;
    case 'ping':
      return reply(id, {});
    case 'tools/list':
      return reply(id, {
        tools: TOOLS.map(({ run, ...tool }) => tool),
      });
    case 'tools/call': {
      const tool = TOOLS.find((t) => t.name === (params && params.name));
      if (!tool) return replyError(id, -32602, `Unknown tool: ${params && params.name}`);
      const domain = params.arguments && params.arguments.domain;
      try {
        const result = await Promise.race([
          tool.run(domain),
          new Promise((_, reject) => {
            const timer = setTimeout(
              () => reject(new Error(`Timed out after ${TOOL_TIMEOUT_MS / 1000}s auditing ${domain}`)),
              TOOL_TIMEOUT_MS,
            );
            if (timer.unref) timer.unref();
          }),
        ]);
        return reply(id, {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        });
      } catch (err) {
        // Tool-level failure the model can read and fix (bad domain, DNS, ...).
        return reply(id, {
          content: [{ type: 'text', text: `Error: ${err.message}` }],
          isError: true,
        });
      }
    }
    default:
      if (!isNotification) return replyError(id, -32601, `Method not found: ${method}`);
  }
}

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return; // ignore malformed lines; stdout must stay pure JSON-RPC
  }
  handle(message).catch((err) => {
    process.stderr.write(`dcr-website-health: ${err && err.stack || err}\n`);
  });
});
