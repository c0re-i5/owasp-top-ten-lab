// A06 — Vulnerable & Outdated Components (stub).
// In a real exercise, pin a known-vulnerable dep version. Here we simulate
// a "report-renderer" with a CVE-style template-injection bug, plus a
// deps-listing endpoint to practise SBOM review.
const express = require('express');
const router = express.Router();

// Simulated 3rd-party library at version 1.2.3 (fictional CVE-2024-XXXXX:
// template injection — `{{...}}` evaluated as JavaScript).
const fakeRender = (template, ctx) => template.replace(/\{\{([^}]+)\}\}/g, (_, expr) => {
  // Vulnerable: eval-style evaluation of user input.
  try { return new Function(...Object.keys(ctx), `return (${expr});`)(...Object.values(ctx)); }
  catch (e) { return `[err: ${e.message}]`; }
});

router.get('/', (req, res) => {
  res.send(`
    <h1>A06 — Vulnerable & Outdated Components</h1>
    <p>Imagine the package <code>report-renderer@1.2.3</code> is in our deps.
       It has a known template-injection bug.</p>
    <h3>Try it</h3>
    <p><a href="/a06/render?tpl=Hello%20%7B%7Bname%7D%7D&amp;name=world">/a06/render?tpl=Hello {{name}}&amp;name=world</a></p>
    <p>Now exfiltrate env vars: <a href="/a06/render?tpl=%7B%7Bprocess.env.JWT_SECRET%7D%7D">/a06/render?tpl={{process.env.JWT_SECRET}}</a> (set JWT_SECRET first).</p>
    <p>Or spawn a process: <code>?tpl={{require('child_process').execSync('id').toString()}}</code></p>
    <h3>Practise the workflow</h3>
    <ol>
      <li>List deps via <a href="/a06/sbom">/a06/sbom</a> (mock SBOM).</li>
      <li>Identify the vulnerable component.</li>
      <li>Look up "CVE for report-renderer 1.2.x".</li>
      <li>Write the exploit (above).</li>
      <li>Patch by upgrading or sandboxing.</li>
    </ol>
    <p><a href="/">← back</a></p>
  `);
});

router.get('/render', (req, res) => {
  const out = fakeRender(req.query.tpl || '', { name: req.query.name || '' });
  res.type('text/plain').send(out);
});

router.get('/sbom', (req, res) => {
  res.json({
    bomFormat: 'CycloneDX',
    components: [
      { name: 'express', version: '4.21.0' },
      { name: 'report-renderer', version: '1.2.3', advisories: ['CVE-2024-XXXXX (template injection)'] },
      { name: 'better-sqlite3', version: '11.3.0' },
      { name: 'jsonwebtoken', version: '9.0.2' },
    ],
  });
});

module.exports = router;
