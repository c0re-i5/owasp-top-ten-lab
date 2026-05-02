"""A02 — Cryptographic Failures (Python)."""
import base64
import hashlib
import hmac
import os
import random
import secrets
import time
from flask import Blueprint, current_app, jsonify, request
import jwt

bp = Blueprint('a02', __name__, url_prefix='/a02')

JWT_SECRET = 'lab-secret-change-me'


@bp.get('/')
def index():
    return """
    <h1>A02 — Cryptographic Failures</h1>
    <h3>Weak hash login</h3>
    <p>This endpoint trusts a SHA-1 hash from the client (no salt, no slow KDF).
       Crack <code>d033e22ae348aeb5660fc2140aec35850c4da997</code> with rockyou — it's the admin's password — then log in.</p>
    <pre>curl -d 'username=admin&hash=d033e22ae348aeb5660fc2140aec35850c4da997' http://localhost:5000/a02/login</pre>
    <h3>JWT alg:none</h3>
    <pre>curl -d 'username=alice&password=password123' http://localhost:5000/a02/jwt-login
curl -H 'Authorization: Bearer &lt;forged&gt;' http://localhost:5000/a02/jwt-whoami</pre>
    <h3>Predictable token</h3>
    <p><a href='/a02/reset?email=alice@example.com'>/a02/reset?email=alice@example.com</a></p>
    <h3>Patched</h3>
    <ul>
      <li><code>/a02/patched/login</code> — scrypt + constant-time compare</li>
      <li><code>/a02/patched/jwt-whoami</code> — verify with pinned algorithm</li>
      <li><code>/a02/patched/reset</code> — secrets.token_urlsafe</li>
    </ul>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/login')
def login():
    row = current_app.get_db().execute(
        'SELECT id, username, password_sha1 FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    if not row or row['password_sha1'] != (request.form.get('hash') or '').lower():
        return 'nope', 401
    return jsonify({'ok': True, 'user': row['username']})


@bp.post('/jwt-login')
def jwt_login():
    row = current_app.get_db().execute(
        'SELECT id, username, role FROM users WHERE username=? AND password=?',
        (request.form.get('username'), request.form.get('password')),
    ).fetchone()
    if not row:
        return 'nope', 401
    token = jwt.encode({'sub': row['id'], 'username': row['username'], 'role': row['role']}, JWT_SECRET, algorithm='HS256')
    return jsonify({'token': token})


@bp.get('/jwt-whoami')
def jwt_whoami():
    token = (request.headers.get('Authorization') or '').replace('Bearer ', '')
    try:
        # BUG: signature verification disabled.
        payload = jwt.decode(token, options={'verify_signature': False})
        return jsonify({'payload': payload})
    except Exception as e:
        return str(e), 400


@bp.get('/reset')
def reset():
    random.seed(int(time.time()))  # makes the demo deterministic per second
    token = ''.join(random.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(16))
    return jsonify({'email': request.args.get('email'), 'token': token, 'hint': 'random.seed(time.time()) — predictable'})


# Patched
@bp.post('/patched/login')
def patched_login():
    row = current_app.get_db().execute(
        'SELECT username, password FROM users WHERE username=?',
        (request.form.get('username'),),
    ).fetchone()
    pw = (request.form.get('password') or '').encode()
    salt = b'salt-' + (row['username'].encode() if row else b'noone')
    expected = hashlib.scrypt((row['password'] if row else 'x').encode(), salt=salt, n=2**14, r=8, p=1, dklen=64)
    provided = hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1, dklen=64)
    if not row or not hmac.compare_digest(expected, provided):
        return 'invalid credentials', 401
    return jsonify({'ok': True})


@bp.get('/patched/jwt-whoami')
def patched_jwt_whoami():
    token = (request.headers.get('Authorization') or '').replace('Bearer ', '')
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return jsonify({'payload': payload})
    except Exception as e:
        return str(e), 401


@bp.get('/patched/reset')
def patched_reset():
    return jsonify({'email': request.args.get('email'), 'token': secrets.token_urlsafe(32)})
