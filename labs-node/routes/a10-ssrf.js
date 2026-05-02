// A10 — SSRF (stub-with-payload).
// Demonstrates: unrestricted server-side fetch, plus a patched allow-list version.
const express = require('express');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const dns = require('dns').promises;
const net = require('net');
const router = express.Router();

const fetchSimple = (urlStr) => new Promise((resolve, reject) => {
  const u = new URL(urlStr);
  const lib = u.protocol === 'https:' ? https : http;
  const req = lib.get(urlStr, { timeout: 3000 }, (res) => {
    let body = '';
    res.on('data', c => { body += c; if (body.length > 64 * 1024) { req.destroy(); } });
    res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
  });
  req.on('timeout', () => { req.destroy(new Error('timeout')); });
  req.on('error', reject);
});

router.get('/', (req, res) => {
  res.send(`
    <h1>A10 — Server-Side Request Forgery</h1>
    <ul>
      <li><a href="/a10/fetch?url=http://example.com">/a10/fetch?url=http://example.com</a></li>
      <li><a href="/a10/fetch?url=http://internal-only:9000/secret.txt">/a10/fetch?url=http://internal-only:9000/secret.txt</a> — internal compose service</li>
      <li><a href="/a10/fetch?url=http://127.0.0.1:3000/a01/admin">…/a01/admin</a> — pivot via localhost</li>
      <li><a href="/a10/fetch?url=http://169.254.169.254/latest/meta-data/">cloud metadata</a> (won't resolve locally; demonstrates intent)</li>
    </ul>
    <h3>Try bypasses against the patched version</h3>
    <ul>
      <li>Decimal IP: <code>http://2130706433/</code> (= 127.0.0.1)</li>
      <li>IPv6: <code>http://[::1]/</code></li>
      <li>URL parser confusion: <code>http://example.com#@127.0.0.1/</code></li>
      <li>DNS rebinding: a name that resolves to public, then loopback (use <a href="https://lock.cmpxchg8b.com/rebinder.html" target="_blank" rel="noopener">rebinder</a>).</li>
    </ul>
    <p>Patched: <a href="/a10/patched/fetch?url=http://example.com">/a10/patched/fetch</a> validates the resolved IP.</p>
    <p><a href="/">← back</a></p>
  `);
});

router.get('/fetch', async (req, res) => {
  try {
    const r = await fetchSimple(req.query.url);
    res.type('text/plain').send(`HTTP ${r.status}\n${JSON.stringify(r.headers, null, 2)}\n\n${r.body.slice(0, 4000)}`);
  } catch (e) { res.status(500).type('text/plain').send(String(e)); }
});

const isPrivate = (ip) => {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;          // link-local incl. AWS IMDS
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 0) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80') || lower.startsWith('::ffff:');
  }
  return true; // unknown -> deny
};

router.get('/patched/fetch', async (req, res) => {
  let u;
  try { u = new URL(req.query.url || ''); } catch { return res.status(400).send('bad url'); }
  if (!['http:', 'https:'].includes(u.protocol)) return res.status(400).send('bad scheme');
  let addrs;
  try { addrs = await dns.lookup(u.hostname, { all: true }); } catch { return res.status(400).send('dns'); }
  if (!addrs.length || addrs.some(a => isPrivate(a.address))) return res.status(400).send('blocked: private/loopback/link-local');
  // Rebuild URL with the resolved IP and original Host header to defeat DNS rebinding.
  const ip = addrs[0].address;
  const port = u.port || (u.protocol === 'https:' ? 443 : 80);
  const lib = u.protocol === 'https:' ? https : http;
  const opts = {
    host: ip, port, path: u.pathname + u.search,
    headers: { Host: u.hostname }, timeout: 3000,
  };
  const r = lib.request(opts, (resp) => {
    let body = '';
    resp.on('data', c => { body += c; if (body.length > 64 * 1024) r.destroy(); });
    resp.on('end', () => res.type('text/plain').send(`HTTP ${resp.statusCode}\n\n${body.slice(0, 4000)}`));
  });
  r.on('error', e => res.status(502).send(String(e)));
  r.end();
});

module.exports = router;
