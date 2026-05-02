// A09 — Logging & Monitoring Failures.
// "Vulnerable": only some events are logged, free-text, no context.
const express = require('express');
const fs = require('fs');
const path = require('path');
const router = express.Router();

const LOG_PATH = path.join(__dirname, '..', 'data', 'app.log');
const log = (msg) => fs.appendFileSync(LOG_PATH, msg + '\n');

router.get('/', (req, res) => {
  res.send(`
    <h1>A09 — Logging & Monitoring Failures</h1>
    <p>Try the (deliberately under-logged) endpoints below, then read the log.</p>
    <ul>
      <li>POST <code>/a09/login</code> — only successful logins are logged.</li>
      <li>POST <code>/a09/transfer</code> — large transfers go un-flagged.</li>
      <li>GET  <code>/a09/log</code>  — view the application log.</li>
    </ul>
    <h3>Exercise</h3>
    <ol>
      <li>Run a brute-force: 100 wrong logins, 1 right one. Check the log — only the success appears.</li>
      <li>Transfer $1,000,000. Nothing is logged.</li>
      <li>Now look at <code>/a09/patched</code>: structured JSON logs, all events, redacted secrets.</li>
    </ol>
    <p><a href="/">← back</a></p>
  `);
});

router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password FROM users WHERE username=?').get(username);
  if (!u || u.password !== password) {
    // BUG: failed logins not logged.
    return res.status(401).send('nope');
  }
  log(`User ${username} logged in`);
  res.send('ok');
});

router.post('/transfer', express.json(), (req, res) => {
  // BUG: nothing logged at all.
  res.json({ ok: true, transferred: req.body.amount });
});

router.get('/log', (req, res) => {
  res.type('text/plain').send(fs.existsSync(LOG_PATH) ? fs.readFileSync(LOG_PATH, 'utf8') : '(empty)');
});

router.post('/patched/login', (req, res) => {
  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password FROM users WHERE username=?').get(username);
  const ok = u && u.password === password;
  log(JSON.stringify({
    ts: new Date().toISOString(), event: 'auth.login',
    outcome: ok ? 'success' : 'failure',
    username, ip: req.ip, ua: req.get('user-agent'),
    requestId: req.get('x-request-id') || null,
  }));
  res.status(ok ? 200 : 401).send(ok ? 'ok' : 'invalid credentials');
});

router.post('/patched/transfer', express.json(), (req, res) => {
  const amount = Number(req.body.amount || 0);
  log(JSON.stringify({
    ts: new Date().toISOString(), event: 'finance.transfer',
    user: req.session?.user?.username || null,
    amount, large: amount >= 100_000,
    ip: req.ip,
  }));
  res.json({ ok: true });
});

module.exports = router;
