"""A01 — Broken Access Control (Python)."""
import os
from flask import Blueprint, current_app, redirect, request, session, jsonify

bp = Blueprint('a01', __name__, url_prefix='/a01')


@bp.get('/')
def index():
    u = session.get('user')
    if not u:
        return f"""
        <h1>A01 — Broken Access Control</h1>
        <form method='post' action='/a01/login'>
          <input name='username' /><input name='password' type='password' /><button>Login</button>
        </form>
        <p>Try <code>alice / password123</code>.</p>
        """
    return f"""
    <h1>A01 — Broken Access Control</h1>
    <p>You are <b>{u['username']} ({u['role']})</b></p>
    <form method='post' action='/a01/logout'><button>Logout</button></form>
    <ul>
      <li><a href='/a01/orders/1'>/a01/orders/1</a> — your order</li>
      <li><a href='/a01/orders/2'>/a01/orders/2</a> — IDOR (someone else)</li>
      <li><a href='/a01/admin'>/a01/admin</a> — forced browsing</li>
      <li><a href='/a01/file?name=app.db'>/a01/file?name=app.db</a> — try <code>../seed.py</code></li>
      <li>Mass assignment: <pre>curl -b cookie.txt -c cookie.txt -X POST -H 'Content-Type: application/json' \\
  -d '{{"role":"admin"}}' http://localhost:5000/a01/profile</pre></li>
    </ul>
    <h3>Patched</h3>
    <ul>
      <li><a href='/a01/patched/orders/2'>/a01/patched/orders/2</a></li>
      <li><a href='/a01/patched/admin'>/a01/patched/admin</a></li>
      <li><a href='/a01/patched/file?name=app.db'>/a01/patched/file?name=...</a></li>
    </ul>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/login')
def login():
    db = current_app.get_db()
    row = db.execute(
        'SELECT id, username, role FROM users WHERE username=? AND password=?',
        (request.form.get('username'), request.form.get('password')),
    ).fetchone()
    if not row:
        return 'Invalid credentials', 401
    session['user'] = dict(row)
    return redirect('/a01')


@bp.post('/logout')
def logout():
    session.pop('user', None)
    return redirect('/a01')


@bp.get('/orders/<int:oid>')
def order(oid):
    if not session.get('user'):
        return 'Login first', 401
    row = current_app.get_db().execute('SELECT * FROM orders WHERE id=?', (oid,)).fetchone()
    if not row:
        return 'Not found', 404
    return jsonify(dict(row))  # BUG: no ownership check


@bp.get('/admin')
def admin():
    if not session.get('user'):
        return 'Login first', 401
    rows = current_app.get_db().execute('SELECT id, username, role, ssn FROM users').fetchall()
    return jsonify({'secret': 'flag{forced-browsing}', 'users': [dict(r) for r in rows]})


@bp.post('/profile')
def profile():
    u = session.get('user')
    if not u:
        return 'Login first', 401
    body = request.get_json(silent=True) or {}
    db = current_app.get_db()
    if not body:
        return 'no fields', 400
    fields = ', '.join(f'{k}=?' for k in body.keys())
    # SECURITY: never let client choose column names. Demo only.
    db.execute(f'UPDATE users SET {fields} WHERE id=?', (*body.values(), u['id']))
    db.commit()
    row = db.execute('SELECT id, username, role, email FROM users WHERE id=?', (u['id'],)).fetchone()
    session['user'] = {'id': row['id'], 'username': row['username'], 'role': row['role']}
    return jsonify(dict(row))


@bp.get('/file')
def read_file():
    base = os.path.join(os.path.dirname(__file__), '..', 'data')
    name = request.args.get('name', '')
    full = os.path.join(base, name)
    try:
        with open(full, 'rb') as fh:
            return fh.read(500), 200, {'Content-Type': 'text/plain'}
    except Exception as e:
        return str(e), 404


# Patched
@bp.get('/patched/orders/<int:oid>')
def patched_order(oid):
    u = session.get('user')
    if not u:
        return 'Login first', 401
    row = current_app.get_db().execute('SELECT * FROM orders WHERE id=?', (oid,)).fetchone()
    if not row or row['user_id'] != u['id']:
        return 'Not found', 404
    return jsonify(dict(row))


@bp.get('/patched/admin')
def patched_admin():
    u = session.get('user')
    if not u or u['role'] != 'admin':
        return 'Forbidden', 403
    return jsonify({'ok': True})


@bp.get('/patched/file')
def patched_file():
    import re
    name = request.args.get('name', '')
    if not re.fullmatch(r'[\w.\-]+', name):
        return 'bad name', 400
    base = os.path.realpath(os.path.join(os.path.dirname(__file__), '..', 'data'))
    full = os.path.realpath(os.path.join(base, name))
    if not full.startswith(base + os.sep):
        return 'bad path', 400
    try:
        with open(full, 'rb') as fh:
            return fh.read(500), 200, {'Content-Type': 'text/plain'}
    except Exception:
        return '', 404
