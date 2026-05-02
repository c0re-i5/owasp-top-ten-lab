"""A04 — Insecure Design: design review + voucher race-condition lab."""
import time
from flask import Blueprint, current_app, jsonify, request, session

bp = Blueprint('a04', __name__, url_prefix='/a04')

REVIEW_DOC = """
FEATURE PROPOSAL — "Free-Trial Signup with Email Verification"

1. User submits email + password on /signup.
2. We INSERT a row with status='pending' and bcrypt-hashed password.
3. We email a 6-digit numeric code valid for 24h.
4. User enters the code on /verify; status -> 'active'.
5. After 30-day trial: convert to paid or suspend.

Notes:
- Reset password endpoint reuses the same 6-digit codes.
- No rate limit on /signup, /verify, or /resend-code.
- Lockout after 10 failed logins per account, 30 min.
- Trials get full API access including outbound webhooks to any URL.
"""

ANNOTATED = """
1. 6-digit code, no rate limit -> brute-forceable in seconds.
2. Same code for verify AND reset -> trigger reset, use the code, take over the account.
3. Per-account lockout -> targeted lockout DoS.
4. Unlimited free trials -> Sybil + abuse.
5. Webhooks during trial -> SSRF surface for anonymous attackers.
6. Implement: opaque per-purpose tokens, per-IP + per-account rate limits,
   CAPTCHA after N failures, exponential backoff (not hard lock), payment-on-file
   gate for outbound network features.
"""


@bp.get('/')
def index():
    u = session.get('user')
    return f"""
    <h1>A04 — Insecure Design</h1>
    <h2>Part 1 — Design review</h2>
    <pre>{REVIEW_DOC}</pre>
    <details><summary>Show annotated review</summary><pre>{ANNOTATED}</pre></details>

    <h2>Part 2 — Voucher race condition</h2>
    <p>Logged in as: <b>{u['username'] if u else 'anonymous — log in via /a01 first'}</b></p>
    <pre>seq 20 | xargs -n1 -P20 -I{{}} curl -s -b cookie.txt \\
  -X POST -d 'code=FREE100' http://localhost:5000/a04/redeem
curl -b cookie.txt http://localhost:5000/a04/balance</pre>
    <ul>
      <li><a href='/a04/balance'>/a04/balance</a></li>
      <li><a href='/a04/reset-vouchers'>/a04/reset-vouchers</a></li>
    </ul>
    <p>Patched: <code>POST /a04/patched/redeem</code> uses an atomic conditional UPDATE.</p>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/redeem')
def redeem():
    u = session.get('user')
    if not u:
        return 'Login first via /a01', 401
    db = current_app.get_db()
    code = request.form.get('code', '')
    row = db.execute('SELECT code, amount_cents, used FROM vouchers WHERE code=?', (code,)).fetchone()
    if not row:
        return 'no such voucher', 404
    if row['used']:
        return 'already used', 400
    time.sleep(0.05)  # widen race window
    db.execute('UPDATE balances SET balance_cents = balance_cents + ? WHERE user_id=?',
               (row['amount_cents'], u['id']))
    db.execute('UPDATE vouchers SET used=1 WHERE code=?', (code,))
    db.commit()
    bal = db.execute('SELECT balance_cents FROM balances WHERE user_id=?', (u['id'],)).fetchone()
    return jsonify({'credited': row['amount_cents'], 'balance_cents': bal['balance_cents']})


@bp.post('/patched/redeem')
def patched_redeem():
    u = session.get('user')
    if not u:
        return 'Login first via /a01', 401
    db = current_app.get_db()
    code = request.form.get('code', '')
    cur = db.execute('UPDATE vouchers SET used=1 WHERE code=? AND used=0', (code,))
    if cur.rowcount == 0:
        db.commit()
        return 'already used or unknown', 400
    v = db.execute('SELECT amount_cents FROM vouchers WHERE code=?', (code,)).fetchone()
    db.execute('UPDATE balances SET balance_cents = balance_cents + ? WHERE user_id=?',
               (v['amount_cents'], u['id']))
    db.commit()
    bal = db.execute('SELECT balance_cents FROM balances WHERE user_id=?', (u['id'],)).fetchone()
    return jsonify({'credited': v['amount_cents'], 'balance_cents': bal['balance_cents']})


@bp.get('/balance')
def balance():
    u = session.get('user')
    if not u:
        return 'Login first via /a01', 401
    bal = current_app.get_db().execute('SELECT balance_cents FROM balances WHERE user_id=?', (u['id'],)).fetchone()
    return jsonify(dict(bal))


@bp.get('/reset-vouchers')
def reset_vouchers():
    db = current_app.get_db()
    db.execute('UPDATE vouchers SET used=0')
    db.execute('UPDATE balances SET balance_cents=0')
    db.commit()
    return 'reset OK'
