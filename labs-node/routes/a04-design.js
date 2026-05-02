// A04 — Insecure Design (stub).
// This category is hard to demo with a single endpoint. Instead, a design-review
// document is served. Read it, list the flaws, then compare with /annotated.
const express = require('express');
const router = express.Router();

const REVIEW_DOC = `
FEATURE PROPOSAL — "Free-Trial Signup with Email Verification"

1. User submits email + chosen password on /signup.
2. We INSERT a row into users with status='pending' and password (hashed, bcrypt).
3. We email a 6-digit numeric verification code valid for 24h.
4. User enters the code on /verify; status -> 'active'; trial begins (30 days, full features).
5. After trial: email reminder, account suspends if not converted to paid.

Implementation notes:
- Reset password endpoint reuses the same 6-digit codes (for convenience).
- We do not rate-limit /signup, /verify, or /resend-code (admins felt it would hurt UX).
- Account lockout after 10 failed logins (per-account, 30 min).
- A user can request unlimited trials by signing up with new emails — that's
  considered a marketing concern, not a security concern.
- Trial accounts have full API access including outbound webhook configuration
  pointing at any URL.
`;

const ANNOTATED = `
DESIGN FLAWS

1. 6-digit numeric code with no rate limit -> brute-forceable (1M combos, 24h).
2. Same code for verification AND password reset -> attacker forces a reset, the
   code is now valid for both flows, and they take over the account.
3. Per-account lockout enables targeted lockout DoS by an attacker.
4. Unlimited free trials = abuse + Sybil; weakens any trust signals.
5. Outbound webhooks during free trial -> SSRF surface (see A10) handed to
   anonymous attackers who can churn through trials.
6. No mention of email-confirmation link expiry resilience to enumeration.
7. No CAPTCHA / proof-of-work / device-binding on /signup.

REDESIGN
- Signed, opaque, single-purpose tokens (separate verify vs reset, different keys).
- 128-bit random codes in URL OR 6-digit code with strict per-IP and per-account
  rate limits + CAPTCHA after N failures.
- Lockout becomes exponential backoff + risk-based + admin alerting, not a hard lock.
- Trial features gated: outbound webhooks require payment-method-on-file.
`;

router.get('/', (req, res) => {
  const u = req.session.user;
  res.send(`
    <h1>A04 — Insecure Design</h1>

    <h2>Part 1 — Design review (paper exercise)</h2>
    <p>Read the proposal below. Identify the design flaws BEFORE viewing the annotation.</p>
    <pre>${REVIEW_DOC}</pre>
    <details><summary>Show annotated review</summary><pre>${ANNOTATED}</pre></details>

    <h2>Part 2 — Voucher race condition (working lab)</h2>
    <p>Logged in as: <b>${u ? u.username : 'anonymous — log in via /a01 first'}</b></p>
    <p>The redeem endpoint reads the voucher, sleeps, then writes — a TOCTOU window.
       Fire many concurrent redemptions of the same code and watch the balance multiply.</p>
    <pre># exploit (parallel like Burp Intruder)
seq 20 | xargs -n1 -P20 -I{} curl -s -b cookie.txt \\
  -X POST -d 'code=FREE100' http://localhost:3000/a04/redeem
curl -b cookie.txt http://localhost:3000/a04/balance</pre>
    <ul>
      <li><a href="/a04/balance">/a04/balance</a> — your current balance</li>
      <li><a href="/a04/reset-vouchers">/a04/reset-vouchers</a> — reset state</li>
    </ul>
    <p>Patched: <code>POST /a04/patched/redeem</code> uses an atomic conditional UPDATE.</p>
    <p><a href="/">← back</a></p>
  `);
});

router.post('/redeem', async (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first via /a01');
  const db = req.app.locals.db;
  const code = (req.body.code || '').toString();
  const v = db.prepare('SELECT code, amount_cents, used FROM vouchers WHERE code=?').get(code);
  if (!v) return res.status(404).send('no such voucher');
  if (v.used) return res.status(400).send('already used');
  await new Promise(r => setTimeout(r, 50)); // widens race window
  db.prepare('UPDATE balances SET balance_cents = balance_cents + ? WHERE user_id=?')
    .run(v.amount_cents, req.session.user.id);
  db.prepare('UPDATE vouchers SET used=1 WHERE code=?').run(code);
  const bal = db.prepare('SELECT balance_cents FROM balances WHERE user_id=?').get(req.session.user.id);
  res.json({ credited: v.amount_cents, balance_cents: bal.balance_cents });
});

router.post('/patched/redeem', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first via /a01');
  const db = req.app.locals.db;
  const code = (req.body.code || '').toString();
  const txn = db.transaction(() => {
    const r = db.prepare('UPDATE vouchers SET used=1 WHERE code=? AND used=0').run(code);
    if (r.changes === 0) return null;
    const v = db.prepare('SELECT amount_cents FROM vouchers WHERE code=?').get(code);
    db.prepare('UPDATE balances SET balance_cents = balance_cents + ? WHERE user_id=?')
      .run(v.amount_cents, req.session.user.id);
    return v.amount_cents;
  });
  const credited = txn();
  if (credited == null) return res.status(400).send('already used or unknown');
  const bal = db.prepare('SELECT balance_cents FROM balances WHERE user_id=?').get(req.session.user.id);
  res.json({ credited, balance_cents: bal.balance_cents });
});

router.get('/balance', (req, res) => {
  if (!req.session.user) return res.status(401).send('Login first via /a01');
  const bal = req.app.locals.db.prepare('SELECT balance_cents FROM balances WHERE user_id=?').get(req.session.user.id);
  res.json(bal);
});

router.get('/reset-vouchers', (req, res) => {
  const db = req.app.locals.db;
  db.prepare('UPDATE vouchers SET used=0').run();
  db.prepare('UPDATE balances SET balance_cents=0').run();
  res.send('reset OK');
});

module.exports = router;
