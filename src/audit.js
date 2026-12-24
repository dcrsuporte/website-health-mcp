'use strict';
// Website Health audit engine: zero dependencies, Node.js built-ins only.
// Read-only probes of a public domain (HTTPS/TLS, security headers,
// MX/SPF/DMARC). SSRF-safe: the domain must resolve to public IPs only and
// the HTTPS probe is pinned to a validated IP (DNS-rebinding resistant).
const dns = require('node:dns').promises;
const https = require('node:https');
const net = require('node:net');
const { domainToASCII } = require('node:url');

function normalizeDomain(input) {
  if (typeof input !== 'string' || !input.trim()) throw new Error('domain is required (e.g. "example.com")');
  let d = input.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  d = domainToASCII(d); // IDN -> punycode; '' when unconvertible
  if (!/^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)) {
    throw new Error('invalid domain: pass a public domain like "example.com" (no IP literal, no port)');
  }
  if (d.endsWith('.local') || d.endsWith('.internal') || d.endsWith('.home.arpa') || d === 'localhost') {
    throw new Error('domain not allowed: private/internal names are rejected');
  }
  return d;
}
function isPrivateIPv4(a, b, c) {
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
    || (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19))
    || (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113) || a >= 224;
}
function expandIPv6(host) {
  let h = host.toLowerCase();
  const v4 = h.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const hi = ((Number(v4[1]) << 8) | Number(v4[2])).toString(16);
    const lo = ((Number(v4[3]) << 8) | Number(v4[4])).toString(16);
    h = `${h.slice(0, v4.index)}${hi}:${lo}`;
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && head.length !== 8) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 0) return null;
  const groups = [...head, ...Array(missing).fill('0'), ...tail].map((g) => parseInt(g, 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) { const [a, b, c] = ip.split('.').map(Number); return isPrivateIPv4(a, b, c); }
  if (net.isIPv6(ip)) {
    const g = expandIPv6(ip);
    if (!g) return true; // fail closed
    if (g.every((x) => x === 0)) return true;
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true;
    const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
    const nat64 = g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0);
    if (mapped || nat64) return isPrivateIPv4(g[6] >> 8, g[6] & 0xff, g[7] >> 8);
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    if ((g[0] & 0xff00) === 0xff00) return true;
    if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
    return false;
  }
  return true;
}
function withTimeout(promise, ms, label) {
  return Promise.race([promise, new Promise((_, reject) =>
    setTimeout(() => reject(new Error(`${label} timed out after ${ms} ms`)), ms).unref?.())]);
}
async function resolvePublic(domain) {
  const [a, aaaa] = await Promise.allSettled([
    withTimeout(dns.resolve4(domain), 5000, 'DNS A lookup'),
    withTimeout(dns.resolve6(domain), 5000, 'DNS AAAA lookup'),
  ]);
  const ips = [...(a.status==='fulfilled'?a.value:[]), ...(aaaa.status==='fulfilled'?aaaa.value:[])];
  const pub = ips.filter(ip => !isPrivateIp(ip));
  // Any private answer poisons the name (rebinding/mixed records): reject
  // the whole domain instead of cherry-picking the public address.
  if (ips.length && pub.length !== ips.length) {
    throw new Error('domain resolves to a private/internal address and was rejected');
  }
  if (!pub.length) throw new Error('domain does not resolve to a public IP');
  return pub;
}
function httpsProbe(domain, ip) {
  return new Promise(resolve => {
    const started = Date.now();
    let peerCert = null;
    const req = https.request({host:domain, port:443, path:'/', method:'GET', servername:domain, rejectUnauthorized:false, timeout:5000,
      lookup:(h,o,cb)=>{const family=net.isIPv6(ip)?6:4; if(o&&o.all)return cb(null,[{address:ip,family}]); return cb(null,ip,family);},
      headers:{'user-agent':'DCR-Website-Health/1.0','accept':'text/html,*/*;q=0.1'}}, res => {
      const cert = peerCert || (res.socket.getPeerCertificate ? res.socket.getPeerCertificate() : {});
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
      const out = {status:res.statusCode, response_ms:Date.now()-started, location:res.headers.location||null,
        tls:{valid_from:cert.valid_from||null, valid_to:cert.valid_to||null,
          days_remaining:validTo?Math.floor((validTo-Date.now())/86400000):null,
          issuer:cert.issuer?Object.values(cert.issuer).join(' / '):null,
          authorized:res.socket.authorized===true},
        headers:{hsts:!!res.headers['strict-transport-security'], csp:!!res.headers['content-security-policy'],
          x_content_type_options:!!res.headers['x-content-type-options'], x_frame_options:!!res.headers['x-frame-options']}};
      let bytes=0; res.on('data',c=>{bytes+=c.length; if(bytes>65536)res.destroy();}); res.on('end',()=>resolve(out)); res.on('error',()=>resolve(out)); res.on('close',()=>resolve(out));
    });
    req.on('socket', socket => { socket.on('secureConnect', () => { try { peerCert = socket.getPeerCertificate(); } catch (_) {} }); });
    req.on('timeout',()=>{req.destroy(); resolve({error:'https timeout'});});
    req.on('error',e=>resolve({error:String(e.code||e.message)}));
    req.end();
  });
}
async function emailDns(domain) {
  const [mx, txt, dmarc] = await Promise.allSettled([
    withTimeout(dns.resolveMx(domain), 5000, 'DNS MX lookup'),
    withTimeout(dns.resolveTxt(domain), 5000, 'DNS TXT lookup'),
    withTimeout(dns.resolveTxt('_dmarc.' + domain), 5000, 'DNS DMARC lookup'),
  ]);
  const flat = r => r.status==='fulfilled' ? r.value.map(x=>Array.isArray(x)?x.join(''):x) : [];
  const txts = flat(txt), dmarcs = flat(dmarc);
  return {mx: mx.status==='fulfilled'?mx.value.map(x=>x.exchange).filter(Boolean):[],
    spf: txts.find(x=>x.toLowerCase().startsWith('v=spf1'))||null,
    dmarc: dmarcs.find(x=>x.toLowerCase().startsWith('v=dmarc1'))||null};
}
async function auditDomain(input) {
  const domain = normalizeDomain(input);
  const ips = await resolvePublic(domain);
  const [httpsResult, email] = await Promise.all([httpsProbe(domain, ips[0]), emailDns(domain)]);
  const issues = [];
  if (httpsResult.error) issues.push({code:'https_unreachable', severity:'high', message:'HTTPS did not respond: '+httpsResult.error});
  else {
    if (!httpsResult.tls.authorized) issues.push({code:'tls_not_authorized', severity:'high', message:'TLS certificate chain/hostname not authorized'});
    if (httpsResult.tls.days_remaining!==null && httpsResult.tls.days_remaining<21) issues.push({code:'tls_expiring', severity:'medium', message:'TLS expires in '+httpsResult.tls.days_remaining+' days'});
    if (httpsResult.status>=400) issues.push({code:'http_error_status', severity:'medium', message:'HTTPS returned '+httpsResult.status});
    if (!httpsResult.headers.hsts) issues.push({code:'missing_hsts', severity:'low', message:'Missing Strict-Transport-Security'});
    if (!httpsResult.headers.csp) issues.push({code:'missing_csp', severity:'low', message:'Missing Content-Security-Policy'});
  }
  if (!email.mx.length) issues.push({code:'missing_mx', severity:'medium', message:'No MX records found'});
  if (!email.spf) issues.push({code:'missing_spf', severity:'medium', message:'No SPF record found'});
  if (!email.dmarc) issues.push({code:'missing_dmarc', severity:'medium', message:'No DMARC record found'});
  else if (/p\s*=\s*none/i.test(email.dmarc)) issues.push({code:'dmarc_monitoring_only', severity:'low', message:'DMARC policy is p=none (monitoring only)'});
  const penalty = issues.reduce((s,i)=>s+({high:30,medium:12,low:4}[i.severity]||0),0);
  return {domain, checked_at:new Date().toISOString(), ips, https:httpsResult, email_dns:email,
    score:Math.max(0,100-penalty), issues};
}
// Narrower tools built on the same engine (used by the MCP server).
async function checkEmailDns(input) {
  const domain = normalizeDomain(input);
  const email = await emailDns(domain);
  const issues = [];
  if (!email.mx.length) issues.push({code: 'missing_mx', severity: 'medium', message: 'No MX records found'});
  if (!email.spf) issues.push({code: 'missing_spf', severity: 'medium', message: 'No SPF record found'});
  if (!email.dmarc) issues.push({code: 'missing_dmarc', severity: 'medium', message: 'No DMARC record found'});
  else if (/p\s*=\s*none/i.test(email.dmarc)) issues.push({code: 'dmarc_monitoring_only', severity: 'low', message: 'DMARC policy is p=none (monitoring only)'});
  return {domain, checked_at: new Date().toISOString(), email_dns: email, issues};
}
async function checkTls(input) {
  const domain = normalizeDomain(input);
  const ips = await resolvePublic(domain);
  const httpsResult = await httpsProbe(domain, ips[0]);
  const issues = [];
  if (httpsResult.error) issues.push({code: 'https_unreachable', severity: 'high', message: 'HTTPS did not respond: ' + httpsResult.error});
  else {
    if (!httpsResult.tls.authorized) issues.push({code: 'tls_not_authorized', severity: 'high', message: 'TLS certificate chain/hostname not authorized'});
    if (httpsResult.tls.days_remaining !== null && httpsResult.tls.days_remaining < 21) {
      issues.push({code: 'tls_expiring', severity: 'medium', message: 'TLS expires in ' + httpsResult.tls.days_remaining + ' days'});
    }
  }
  return {domain, checked_at: new Date().toISOString(), https: httpsResult, issues};
}

module.exports = {normalizeDomain, isPrivateIp, auditDomain, checkEmailDns, checkTls};
