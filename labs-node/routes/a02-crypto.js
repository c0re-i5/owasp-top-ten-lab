// A02 — Cryptographic Failures
// Demonstrates: weak hash, JWT alg:none, predictable token, ECB.
const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const router = express.Router();

const JWT_SECRET = 'lab-secret-change-me';

router.get('/', (req, res) => {
  res.send(`
    <h1>A02 — Cryptographic Failures</h1>
    <h3>Weak hash login</h3>
    <p>This endpoint trusts a SHA-1 hash from the client (no salt, no slow KDF).
       Crack <code>d033e22ae348aeb5660fc2140aec35850c4da997</code> with rockyou — it's the admin's password — then log in.</p>
    <pre>curl -d 'username=admin&amp;hash=d033e22ae348aeb5660fc2140aec35850c4da997' http://localhost:3000/a02/login</pre>

    <h3>JWT alg:none</h3>
    <p>POST username + password to <code>/a02/jwt-login</code> to get a token. Then forge an admin token by setting <code>{"alg":"none"}</code> and dropping the signature, and call <code>/a02/jwt-whoami</code>.</p>
    <pre>curl -d 'username=alice&amp;password=password123' http://localhost:3000/a02/jwt-login
curl -H 'Authorization: Bearer &lt;forged&gt;' http://localhost:3000/a02/jwt-whoami</pre>

    <h3>Predictable reset token</h3>
    <p><a href="/a02/reset?email=alice@example.com">/a02/reset?email=alice@example.com</a> — uses Math.random(); given one token you can predict the next.</p>

    <h3>ECB mode demo</h3>
    <p>POST any text to <code>/a02/ecb</code> with mode=ecb|cbc and observe how identical 16-byte blocks produce identical ciphertext under ECB.</p>

    <h3>Patched</h3>
    <p><code>/a02/patched/login</code> uses a slow KDF; <code>/a02/patched/jwt-whoami</code> verifies signature with pinned algorithm; <code>/a02/patched/reset</code> uses crypto.randomBytes.</p>
    <p><a href="/">← back</a></p>
  `);
});

// VULNERABLE: trusts a SHA-1 hash provided by the client.
router.post('/login', (req, res) => {
  const { username, hash } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password_sha1 FROM users WHERE username=?').get(username);
  if (!u || u.password_sha1 !== (hash || '').toLowerCase()) return res.status(401).send('nope');
  res.json({ ok: true, user: u.username });
});

// VULNERABLE: signs a JWT but later accepts alg:none on the read side.
router.post('/jwt-login', (req, res) => {
  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, role FROM users WHERE username=? AND password=?').get(username, password);
  if (!u) return res.status(401).send('nope');
  const token = jwt.sign({ sub: u.id, username: u.username, role: u.role }, JWT_SECRET, { algorithm: 'HS256' });
  res.json({ token });
});

// VULNERABLE: decodes without verification.
router.get('/jwt-whoami', (req, res) => {
  const auth = req.headers.authorization || '';
  const token = auth.replace(/^Bearer\s+/, '');
  try {
    // BUG: no verify, no algorithm pin.
    const payload = jwt.decode(token, { complete: false });
    res.json({ payload });
  } catch (e) { res.status(400).send(e.message); }
});

// VULNERABLE: predictable PRNG.
router.get('/reset', (req, res) => {
  const token = Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 10);
  res.json({ email: req.query.email, token, hint: 'Math.random() — predictable' });
});

// ECB demo.
router.post('/ecb', express.json(), (req, res) => {
  const { text = '', mode = 'ecb' } = req.body;
  const key = crypto.createHash('sha256').update('lab-key').digest();
  const buf = Buffer.from(text, 'utf8');
  if (mode === 'ecb') {
    const cipher = crypto.createCipheriv('aes-256-ecb', key, null);
    res.json({ mode, hex: Buffer.concat([cipher.update(buf), cipher.final()]).toString('hex') });
  } else {
    const iv = Buffer.alloc(16, 0);
    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
    res.json({ mode, hex: Buffer.concat([cipher.update(buf), cipher.final()]).toString('hex') });
  }
});

// ===== Patched =====
router.post('/patched/login', (req, res) => {
  // Use scrypt as a stand-in for bcrypt (no extra deps). In real code: bcrypt/argon2.
  const { username, password } = req.body;
  const u = req.app.locals.db.prepare('SELECT id, username, password FROM users WHERE username=?').get(username);
  if (!u) {
    // Constant-time-ish: hash anyway to avoid timing oracle.
    crypto.scryptSync(password || '', 'salt', 64);
    return res.status(401).send('invalid credentials');
  }
  const expected = crypto.scryptSync(u.password, 'salt-' + u.username, 64);
  const provided = crypto.scryptSync(password || '', 'salt-' + u.username, 64);
  if (!crypto.timingSafeEqual(expected, provided)) return res.status(401).send('invalid credentials');
  res.json({ ok: true });
});
router.get('/patched/jwt-whoami', (req, res) => {
  const auth = req.headers.authorization || '';
  const token = auth.replace(/^Bearer\s+/, '');
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    res.json({ payload });
  } catch (e) { res.status(401).send(e.message); }
});
router.get('/patched/reset', (req, res) => {
  res.json({ email: req.query.email, token: crypto.randomBytes(32).toString('base64url') });
});

module.exports = router;
