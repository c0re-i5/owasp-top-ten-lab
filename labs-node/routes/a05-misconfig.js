// A05 — Security Misconfiguration (stub-with-payload).
// Demonstrates: exposed .env, verbose debug, default creds, missing headers.
const express = require('express');
const router = express.Router();

const FAKE_ENV = `# .env (committed by mistake)
DB_HOST=db.internal
DB_USER=app
DB_PASS=Sup3rS3cret!
JWT_SECRET=lab-secret-change-me
STRIPE_KEY=sk_live_FAKEFAKEFAKEFAKE
SLACK_WEBHOOK=https://hooks.slack.com/services/T000/B000/XXXX
`;

router.get('/', (req, res) => {
  // Notably missing: CSP, X-Content-Type-Options, X-Frame-Options, HSTS, Referrer-Policy.
  res.send(`
    <h1>A05 — Security Misconfiguration</h1>
    <ul>
      <li><a href="/a05/.env">/a05/.env</a> — exposed secrets file</li>
      <li><a href="/a05/debug">/a05/debug</a> — verbose error / stack trace</li>
      <li><a href="/a05/admin">/a05/admin</a> — try default creds <code>admin/admin</code></li>
      <li>Inspect response headers — none of the standard security headers are set.</li>
    </ul>
    <p><b>Patched:</b> see <code>/a05/patched</code> for headers + masked errors + rejected default creds.</p>
    <p><a href="/">← back</a></p>
  `);
});

router.get('/.env', (req, res) => res.type('text/plain').send(FAKE_ENV));

router.get('/debug', (req, res) => {
  try { JSON.parse('not json'); } catch (e) {
    res.status(500).type('text/plain').send(
      `Express ${require('express/package.json').version}\n` +
      `Node ${process.version}\n` +
      `cwd ${process.cwd()}\n\n${e.stack}`
    );
  }
});

router.post('/admin', (req, res) => {
  if (req.body.user === 'admin' && req.body.pass === 'admin') return res.send('Welcome admin');
  res.status(401).send('nope');
});
router.get('/admin', (req, res) => res.send(`
  <form method="post"><input name="user" /><input name="pass" type="password" /><button>Login</button></form>`));

router.get('/patched', (req, res) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'",
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  });
  res.send('Patched: headers set, no .env, no stack traces, default creds rejected at startup.');
});

module.exports = router;
