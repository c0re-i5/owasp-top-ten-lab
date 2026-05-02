"""A07 — Authentication Failures (Python)."""
import base64
import hashlib
import hmac
import time
from collections import defaultdict, deque
from flask import Blueprint, current_app, jsonify, request, session

bp = Blueprint('a07', __name__, url_prefix='/a07')


@bp.get('/')
def index():
    return """
    <h1>A07 — Authentication Failures</h1>
    <ul>
      <li>POST <code>/a07/login</code> — no rate limit, distinct error messages, no session rotation.</li>
      <li>GET <code>/a07/reset?email=...</code> — token = base64(email + unix_seconds).</li>
      <li>GET <code>/a07/whoami</code></li>
    </ul>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/login')
def login():
    row = current_app.get_db().execute(
        'SELECT id, username, password, role FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    if not row:
        return 'No such user', 401            # enumeration
    if row['password'] != request.form.get('password'):
        return 'Wrong password', 401          # enumeration + non-CT
    session['user'] = {'id': row['id'], 'username': row['username'], 'role': row['role']}
    return f"ok, session sid {session.sid if hasattr(session, 'sid') else '(opaque)'}"


@bp.get('/whoami')
def whoami():
    return jsonify({'user': session.get('user')})


@bp.get('/reset')
def reset():
    email = request.args.get('email', '')
    token = base64.urlsafe_b64encode(f'{email}:{int(time.time())}'.encode()).decode().rstrip('=')
    return jsonify({'email': email, 'token': token, 'hint': 'token = base64(email:unix_seconds)'})


_attempts: dict = defaultdict(deque)


@bp.post('/patched/login')
def patched_login():
    ip = request.remote_addr or 'x'
    now = time.time()
    q = _attempts[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= 5:
        return 'rate limited', 429
    q.append(now)

    row = current_app.get_db().execute(
        'SELECT id, username, password, role FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    pw = (request.form.get('password') or '').encode()
    target = (row['password'] if row else 'x' * 32).encode()
    ok = hmac.compare_digest(hashlib.sha256(pw).digest(), hashlib.sha256(target).digest()) if row else False
    if not ok:
        return 'invalid credentials', 401
    # Flask's default session is signed-client-side; in real apps use server-side
    # store + regenerate the session ID on login.
    session.clear()
    session['user'] = {'id': row['id'], 'username': row['username'], 'role': row['role']}
    return 'ok'
