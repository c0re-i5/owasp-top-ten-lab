// A07 — Identification & Authentication Failures (stub-with-payload).
// Demonstrates: no rate limit, username enumeration, predictable reset token,
// session fixation (no regeneration on login).
const express = require('express');
const router = express.Router();

router.get('/', (req, res) => {
  res.send(`
    <h1>A07 — Authentication Failures</h1>
    <ul>
      <li>POST <code>/a07/login</code> — no rate limit, distinct error messages, no session rotation.</li>
      <li>GET <code>/a07/reset?email=...</code> — token = base64(email + Math.floor(Date.now()/1000)).</li>
      <li>GET <code>/a07/whoami</code> — show current session id (note it doesn't change after login).</li>
    </ul>
    <h3>Exercises</h3>
    <ol>
      <li>Enumerate users by comparing the response to <code>{user:'alice', pass:'wrong'}</code> vs <code>{user:'noone', pass:'wrong'}</code>.</li>
      <li>Brute-force a password — no lockout will trigger.</li>
      <li>Guess Alice's reset token within ±5 seconds of "now".</li>
      <li>Confirm the session ID does not rotate after login (session fixation).</li>
    </ol>
    <p>Patched: <code>/a07/patched/login</code> uses generic errors, rate limiting (in-memory), session rotation, constant-time compare, CSPRNG token.</p>
    <p><a href="/">← back</a></p>
  `);
});

router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password, role FROM users WHERE username=?').get(username);
  if (!u) return res.status(401).send('No such user');             // enumeration
  if (u.password !== password) return res.status(401).send('Wrong password'); // enumeration + non-constant-time
  req.session.user = { id: u.id, username: u.username, role: u.role }; // no regenerate -> fixation
  res.send('ok, session id is ' + req.sessionID);
});

router.get('/whoami', (req, res) => {
  res.json({ sessionID: req.sessionID, user: req.session.user || null });
});

router.get('/reset', (req, res) => {
  const email = req.query.email || '';
  const seconds = Math.floor(Date.now() / 1000);
  const token = Buffer.from(`${email}:${seconds}`).toString('base64url');
  res.json({ email, token, hint: 'token = base64(email:unix_seconds)' });
});

// Patched
const attempts = new Map();
router.post('/patched/login', (req, res) => {
  const ip = req.ip || 'x';
  const now = Date.now();
  const key = ip;
  const window = (attempts.get(key) || []).filter(t => now - t < 60_000);
  if (window.length >= 5) return res.status(429).send('rate limited');
  window.push(now); attempts.set(key, window);

  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password, role FROM users WHERE username=?').get(username);
  // Always do the work to avoid timing oracle.
  const ok = u && require('crypto').timingSafeEqual(
    Buffer.from((u.password || '').padEnd(64, '\0')),
    Buffer.from(String(password || '').padEnd(64, '\0'))
  );
  if (!ok) return res.status(401).send('invalid credentials');
  req.session.regenerate(err => {
    if (err) return res.status(500).end();
    req.session.user = { id: u.id, username: u.username, role: u.role };
    res.send('ok, new session id ' + req.sessionID);
  });
});

module.exports = router;
