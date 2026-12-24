'use strict';
// Offline protocol tests: no network access required. Domain-validation
// errors are produced before any DNS/HTTPS traffic, so they are safe here.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');

const root = path.join(__dirname, '..');
let proc;
let buffer = '';
const pending = new Map();

function send(message) {
  proc.stdin.write(JSON.stringify(message) + '\n');
}
function request(id, method, params) {
  return new Promise((resolve, reject) => {
    pending.set(id, resolve);
    setTimeout(() => reject(new Error(`timeout waiting for id ${id}`)), 5000).unref?.();
    send({ jsonrpc: '2.0', id, method, params });
  });
}

before(() => {
  proc = spawn(process.execPath, [path.join(root, 'server.js')], {
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  proc.stdout.on('data', (chunk) => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      if (!line.trim()) continue;
      const message = JSON.parse(line);
      if (pending.has(message.id)) {
        pending.get(message.id)(message);
        pending.delete(message.id);
      }
    }
  });
});
after(() => proc.kill());

test('initialize negotiates a supported protocol version', async () => {
  const ok = await request(1, 'initialize', { protocolVersion: '2025-06-18' });
  assert.equal(ok.result.protocolVersion, '2025-06-18');
  assert.equal(ok.result.serverInfo.name, 'dcr-website-health');
  assert.ok(ok.result.capabilities.tools);
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  // A revision this server does not implement must not be echoed back.
  const future = await request(2, 'initialize', { protocolVersion: '2026-07-28' });
  assert.equal(future.result.protocolVersion, '2025-11-25');
});

test('tools/list exposes three read-only tools with schemas', async () => {
  const res = await request(3, 'tools/list');
  const names = res.result.tools.map((t) => t.name);
  assert.deepEqual(names, ['audit_website', 'check_tls', 'check_email_dns']);
  for (const tool of res.result.tools) {
    assert.equal(tool.annotations.readOnlyHint, true, tool.name);
    assert.equal(tool.annotations.destructiveHint, false, tool.name);
    assert.deepEqual(tool.inputSchema.required, ['domain'], tool.name);
    assert.ok(tool.outputSchema, tool.name);
    assert.ok(tool.description.length > 40, tool.name);
  }
});

test('invalid and private domains fail as tool errors, without network', async () => {
  for (const [id, domain] of [[4, 'localhost'], [5, 'not a domain'], [6, '127.0.0.1'], [7, '']]) {
    const res = await request(id, 'tools/call', {
      name: 'audit_website',
      arguments: { domain },
    });
    assert.equal(res.result.isError, true, domain);
    assert.match(res.result.content[0].text, /Error:/);
  }
  const tls = await request(8, 'tools/call', {
    name: 'check_tls',
    arguments: { domain: 'db.internal' },
  });
  assert.equal(tls.result.isError, true);
});

test('unknown tool and unknown method return JSON-RPC errors; ping works', async () => {
  const unknownTool = await request(9, 'tools/call', { name: 'nope', arguments: {} });
  assert.equal(unknownTool.error.code, -32602);
  const unknownMethod = await request(10, 'resources/list');
  assert.equal(unknownMethod.error.code, -32601);
  const ping = await request(11, 'ping');
  assert.deepEqual(ping.result, {});
});

test('package.json, server.json and server version agree (Registry rules)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const server = JSON.parse(fs.readFileSync(path.join(root, 'server.json'), 'utf8'));
  assert.equal(pkg.mcpName, server.name, 'mcpName must equal server.json name');
  assert.equal(pkg.version, server.version);
  assert.equal(server.packages[0].identifier, pkg.name);
  assert.equal(server.packages[0].version, pkg.version);
  assert.equal(server.packages[0].transport.type, 'stdio');
  assert.ok(server.description.length <= 100, `description is ${server.description.length} chars (max 100)`);
  assert.equal(pkg.publishConfig.access, 'public', 'scoped package must publish publicly');
  assert.ok(fs.existsSync(path.join(root, 'LICENSE')));
  assert.ok(fs.existsSync(path.join(root, 'README.md')));
});

test('audit engine rejects private IPs in every spelling', () => {
  const { isPrivateIp, normalizeDomain } = require('../src/audit');
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '198.18.0.1', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1',
    '64:ff9b::a9fe:a9fe', 'fe80::1', 'fd00::1', 'ff02::1']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:808:808']) {
    assert.equal(isPrivateIp(ip), false, ip);
  }
  assert.equal(normalizeDomain('https://Example.COM/path'), 'example.com');
  assert.throws(() => normalizeDomain('localhost'), /invalid domain|not allowed/);
  assert.throws(() => normalizeDomain('foo.internal'), /not allowed/);
});
