// A03 — Injection
// Demonstrates: SQLi (auth bypass + UNION exfil), reflected XSS, stored XSS, command injection.
const express = require('express');
const { exec, execFile } = require('child_process');
const router = express.Router();

router.get('/', (req, res) => {
  res.send(`
    <h1>A03 — Injection</h1>
    <h3>SQLi auth bypass</h3>
    <pre>curl -d "username=admin' OR '1'='1' --&amp;password=x" http://localhost:3000/a03/login</pre>

    <h3>SQLi UNION exfil</h3>
    <p><a href="/a03/search?q=' UNION SELECT username, password FROM users --">/a03/search?q=' UNION SELECT username, password FROM users --</a></p>

    <h3>Reflected XSS</h3>
    <p><a href="/a03/greet?name=%3Cscript%3Ealert(document.domain)%3C/script%3E">/a03/greet?name=&lt;script&gt;alert(document.domain)&lt;/script&gt;</a></p>

    <h3>Stored XSS</h3>
    <p><a href="/a03/comments">/a03/comments</a> — post a comment containing HTML/JS, then refresh.</p>

    <h3>Command injection</h3>
    <p><a href="/a03/ping?host=8.8.8.8;%20id">/a03/ping?host=8.8.8.8; id</a></p>

    <h3>Patched references</h3>
    <ul>
      <li><a href="/a03/patched/search?q=test">/a03/patched/search</a> — parameterised + encoded</li>
      <li><a href="/a03/patched/greet?name=test">/a03/patched/greet</a> — encoded output</li>
      <li><a href="/a03/patched/ping?host=8.8.8.8">/a03/patched/ping</a> — execFile + allow-list</li>
    </ul>
    <p><a href="/">← back</a></p>
  `);
});

// VULNERABLE: string-concatenated SQL.
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const sql = `SELECT id, username, role FROM users WHERE username='${username}' AND password='${password}'`;
  try {
    const row = req.app.locals.db.prepare(sql).get();
    if (!row) return res.status(401).send('nope');
    res.json({ ok: true, user: row, sql });
  } catch (e) { res.status(500).send(e.message + '\nSQL was: ' + sql); }
});

// VULNERABLE: SQLi via search; also reflects q un-encoded.
router.get('/search', (req, res) => {
  const q = req.query.q || '';
  const sql = `SELECT id, item FROM orders WHERE item LIKE '%${q}%'`;
  try {
    const rows = req.app.locals.db.prepare(sql).all();
    res.send(`<h2>Results for ${q}</h2><pre>${JSON.stringify(rows, null, 2)}</pre>`);
  } catch (e) { res.status(500).send(`<pre>${e.message}\nSQL: ${sql}</pre>`); }
});

// VULNERABLE: reflected XSS.
router.get('/greet', (req, res) => {
  res.send(`<h1>Hello, ${req.query.name || 'stranger'}!</h1>`);
});

// VULNERABLE: stored XSS — body rendered un-escaped.
router.get('/comments', (req, res) => {
  const rows = req.app.locals.db.prepare('SELECT * FROM comments ORDER BY id DESC').all();
  res.send(`
    <h2>Comments</h2>
    <form method="post" action="/a03/comments">
      <input name="author" placeholder="name" />
      <textarea name="body" placeholder="comment"></textarea>
      <button>Post</button>
    </form>
    ${rows.map(r => `<div><b>${r.author}:</b> ${r.body} <small>${r.created_at}</small></div>`).join('')}
  `);
});
router.post('/comments', (req, res) => {
  req.app.locals.db.prepare('INSERT INTO comments (author, body) VALUES (?, ?)').run(req.body.author || 'anon', req.body.body || '');
  res.redirect('/a03/comments');
});

// "Internal admin secret" — useful as exfil target for the stored XSS demo.
router.get('/admin/secret', (req, res) => {
  res.type('text/plain').send('flag{xss-stole-the-admin-secret}');
});

// VULNERABLE: shell injection.
router.get('/ping', (req, res) => {
  const host = req.query.host || '';
  exec(`ping -c 1 -W 1 ${host}`, { timeout: 3000 }, (err, stdout, stderr) => {
    res.type('text/plain').send(stdout + (stderr || '') + (err ? '\n' + err.message : ''));
  });
});

// ===== Patched =====
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

router.get('/patched/search', (req, res) => {
  const q = req.query.q || '';
  const rows = req.app.locals.db.prepare('SELECT id, item FROM orders WHERE item LIKE ?').all('%' + q + '%');
  res.send(`<h2>Results for ${escapeHtml(q)}</h2><pre>${escapeHtml(JSON.stringify(rows, null, 2))}</pre>`);
});
router.get('/patched/greet', (req, res) => {
  res.send(`<h1>Hello, ${escapeHtml(req.query.name || 'stranger')}!</h1>`);
});
router.get('/patched/ping', (req, res) => {
  const host = req.query.host || '';
  if (!/^[a-zA-Z0-9.\-]{1,255}$/.test(host)) return res.status(400).send('bad host');
  execFile('ping', ['-c', '1', '-W', '1', host], { timeout: 3000 }, (err, stdout, stderr) =>
    res.type('text/plain').send(stdout + (stderr || '')));
});

module.exports = router;
