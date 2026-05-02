// A01 — Broken Access Control
// Demonstrates: IDOR, missing role check, mass assignment, path traversal.
const express = require('express');
const path = require('path');
const fs = require('fs');
const router = express.Router();

// Quick login helper for demos. NOT secure (plaintext compare; see A07/A02).
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = req.app.locals.db
    .prepare('SELECT id, username, role FROM users WHERE username=? AND password=?')
    .get(username, password);
  if (!user) return res.status(401).send('Invalid credentials');
  req.session.user = user;
  res.redirect('/a01');
});
router.post('/logout', (req, res) => { req.session.destroy(() => res.redirect('/a01')); });

router.get('/', (req, res) => {
  const u = req.session.user;
  res.send(`
    <h1>A01 — Broken Access Control</h1>
    <p>Logged in as: <b>${u ? u.username + ' (' + u.role + ')' : 'anonymous'}</b></p>
    ${!u ? `
      <form method="post" action="/a01/login">
        <input name="username" placeholder="username" />
        <input name="password" type="password" placeholder="password" />
        <button>Login</button>
      </form>
      <p>Try <code>alice / password123</code>.</p>
    ` : `
      <form method="post" action="/a01/logout"><button>Logout</button></form>
      <ul>
        <li><a href="/a01/orders/1">/a01/orders/1</a> — your order</li>
        <li><a href="/a01/orders/2">/a01/orders/2</a> — IDOR: someone else's order</li>
        <li><a href="/a01/orders/5">/a01/orders/5</a> — IDOR: admin's order</li>
        <li><a href="/a01/admin">/a01/admin</a> — forced browsing</li>
        <li><a href="/a01/file?name=app.db">/a01/file?name=app.db</a> — path traversal: try <code>?name=../seed.js</code></li>
        <li>POST mass assignment:
          <pre>curl -b cookie.txt -c cookie.txt -X POST -H "Content-Type: application/json" \\
  -d '{"role":"admin","email":"x"}' http://localhost:3000/a01/profile</pre>
        </li>
      </ul>
      <h3>Patched comparisons</h3>
      <ul>
        <li><a href="/a01/patched/orders/2">/a01/patched/orders/2</a> — proper ownership check</li>
        <li><a href="/a01/patched/admin">/a01/patched/admin</a> — proper role check</li>
        <li><a href="/a01/patched/file?name=app.db">/a01/patched/file?name=...</a> — path traversal blocked</li>
      </ul>
    `}
    <p><a href="/">← back to lab index</a></p>
  `);
});

// VULNERABLE: requires login, but does not check that the order belongs to the user.
router.get('/orders/:id', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first');
  const order = req.app.locals.db.prepare('SELECT * FROM orders WHERE id=?').get(req.params.id);
  if (!order) return res.status(404).send('Not found');
  res.json(order);
});

// VULNERABLE: no role check.
router.get('/admin', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first');
  const users = req.app.locals.db.prepare('SELECT id, username, role, ssn FROM users').all();
  res.json({ secret: 'flag{forced-browsing}', users });
});

// VULNERABLE: mass assignment — copies every field from body to user.
router.post('/profile', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first');
  const db = req.app.locals.db;
  const fields = Object.keys(req.body).map(k => `${k}=?`).join(',');
  const vals = [...Object.values(req.body), req.session.user.id];
  // SECURITY: never let the user choose column names. Demo only.
  db.prepare(`UPDATE users SET ${fields} WHERE id=?`).run(...vals);
  const updated = db.prepare('SELECT id, username, role, email FROM users WHERE id=?').get(req.session.user.id);
  req.session.user = { id: updated.id, username: updated.username, role: updated.role };
  res.json(updated);
});

// VULNERABLE: path traversal.
router.get('/file', (req, res) => {
  const filePath = path.join(__dirname, '..', 'data', req.query.name || '');
  fs.readFile(filePath, (err, data) => {
    if (err) return res.status(404).send(err.message);
    res.type('text/plain').send(data.toString('utf8').slice(0, 500));
  });
});

// ===== Patched references =====
router.get('/patched/orders/:id', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first');
  const order = req.app.locals.db.prepare('SELECT * FROM orders WHERE id=?').get(req.params.id);
  if (!order || order.user_id !== req.session.user.id) {
    // Same response for "not yours" and "not found" — avoid existence disclosure.
    return res.status(404).send('Not found');
  }
  res.json(order);
});
router.get('/patched/admin', (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).send('Forbidden');
  res.json({ ok: true });
});
router.get('/patched/file', (req, res) => {
  const ALLOW = /^[\w.-]+$/;
  const name = req.query.name || '';
  if (!ALLOW.test(name)) return res.status(400).send('bad name');
  const base = path.resolve(__dirname, '..', 'data');
  const resolved = path.resolve(base, name);
  if (!resolved.startsWith(base + path.sep)) return res.status(400).send('bad path');
  fs.readFile(resolved, (err, data) => err ? res.status(404).end() : res.type('text/plain').send(data.toString('utf8').slice(0, 500)));
});

module.exports = router;
