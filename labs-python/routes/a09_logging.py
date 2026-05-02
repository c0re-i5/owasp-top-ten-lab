"""A09 — Logging Failures (Python)."""
import json
import os
from datetime import datetime, timezone
from flask import Blueprint, current_app, request

bp = Blueprint('a09', __name__, url_prefix='/a09')

LOG_PATH = os.path.join(os.path.dirname(__file__), '..', 'data', 'app.log')


def _log(msg):
    with open(LOG_PATH, 'a') as fh:
        fh.write(msg + '\n')


@bp.get('/')
def index():
    return """
    <h1>A09 — Logging Failures</h1>
    <ul>
      <li>POST <code>/a09/login</code> — only successes logged.</li>
      <li>POST <code>/a09/transfer</code> — nothing logged.</li>
      <li>GET <code>/a09/log</code> — view the log.</li>
    </ul>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/login')
def login():
    row = current_app.get_db().execute(
        'SELECT id, username, password FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    if not row or row['password'] != request.form.get('password'):
        return 'nope', 401   # BUG: no log
    _log(f"User {row['username']} logged in")
    return 'ok'


@bp.post('/transfer')
def transfer():
    return {'ok': True, 'transferred': (request.get_json(silent=True) or {}).get('amount')}


@bp.get('/log')
def view_log():
    if not os.path.exists(LOG_PATH):
        return '(empty)', 200, {'Content-Type': 'text/plain'}
    with open(LOG_PATH) as fh:
        return fh.read(), 200, {'Content-Type': 'text/plain'}


@bp.post('/patched/login')
def patched_login():
    row = current_app.get_db().execute(
        'SELECT id, username, password FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    ok = row is not None and row['password'] == request.form.get('password')
    _log(json.dumps({
        'ts': datetime.now(timezone.utc).isoformat(),
        'event': 'auth.login',
        'outcome': 'success' if ok else 'failure',
        'username': request.form.get('username'),
        'ip': request.remote_addr,
        'ua': request.headers.get('user-agent'),
        'request_id': request.headers.get('x-request-id'),
    }))
    return ('ok' if ok else 'invalid credentials'), (200 if ok else 401)
