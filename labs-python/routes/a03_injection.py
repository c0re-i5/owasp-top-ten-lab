"""A03 — Injection (Python). SQLi + reflected XSS + stored XSS + command injection."""
import html
import re
import subprocess
from flask import Blueprint, current_app, redirect, request

bp = Blueprint('a03', __name__, url_prefix='/a03')


@bp.get('/')
def index():
    return """
    <h1>A03 — Injection</h1>
    <h3>SQLi auth bypass</h3>
    <pre>curl -d "username=admin' OR '1'='1' --&password=x" http://localhost:5000/a03/login</pre>
    <h3>SQLi UNION exfil</h3>
    <p><a href="/a03/search?q=' UNION SELECT username, password FROM users --">/a03/search?q=' UNION SELECT username, password FROM users --</a></p>
    <h3>Reflected XSS</h3>
    <p><a href='/a03/greet?name=%3Cscript%3Ealert(1)%3C/script%3E'>/a03/greet?name=&lt;script&gt;alert(1)&lt;/script&gt;</a></p>
    <h3>Stored XSS</h3>
    <p><a href='/a03/comments'>/a03/comments</a></p>
    <h3>Command injection</h3>
    <p><a href='/a03/ping?host=8.8.8.8;%20id'>/a03/ping?host=8.8.8.8; id</a></p>
    <h3>Patched</h3>
    <ul>
      <li><a href='/a03/patched/search?q=test'>/a03/patched/search</a></li>
      <li><a href='/a03/patched/greet?name=test'>/a03/patched/greet</a></li>
      <li><a href='/a03/patched/ping?host=8.8.8.8'>/a03/patched/ping</a></li>
    </ul>
    <p><a href='/'>← back</a></p>
    """


@bp.post('/login')
def login():
    db = current_app.get_db()
    sql = "SELECT id, username, role FROM users WHERE username='%s' AND password='%s'" % (
        request.form.get('username', ''), request.form.get('password', '')
    )
    try:
        row = db.execute(sql).fetchone()
        if not row:
            return 'nope', 401
        return {'ok': True, 'user': dict(row), 'sql': sql}
    except Exception as e:
        return f'{e}\nSQL: {sql}', 500


@bp.get('/search')
def search():
    q = request.args.get('q', '')
    sql = "SELECT id, item FROM orders WHERE item LIKE '%" + q + "%'"
    try:
        rows = current_app.get_db().execute(sql).fetchall()
        return f'<h2>Results for {q}</h2><pre>{[dict(r) for r in rows]}</pre>'
    except Exception as e:
        return f'<pre>{e}\nSQL: {sql}</pre>', 500


@bp.get('/greet')
def greet():
    return f"<h1>Hello, {request.args.get('name', 'stranger')}!</h1>"


@bp.route('/comments', methods=['GET', 'POST'])
def comments():
    db = current_app.get_db()
    if request.method == 'POST':
        db.execute('INSERT INTO comments (author, body) VALUES (?, ?)',
                   (request.form.get('author', 'anon'), request.form.get('body', '')))
        db.commit()
        return redirect('/a03/comments')
    rows = db.execute('SELECT * FROM comments ORDER BY id DESC').fetchall()
    items = ''.join(f"<div><b>{r['author']}:</b> {r['body']} <small>{r['created_at']}</small></div>" for r in rows)
    return f"""
    <h2>Comments</h2>
    <form method='post'>
      <input name='author' /><textarea name='body'></textarea><button>Post</button>
    </form>
    {items}
    """


@bp.get('/admin/secret')
def admin_secret():
    return 'flag{xss-stole-the-admin-secret}'


@bp.get('/ping')
def ping():
    host = request.args.get('host', '')
    try:
        out = subprocess.run(f'ping -c 1 -W 1 {host}', shell=True, capture_output=True, text=True, timeout=3)
        return f'<pre>{out.stdout}{out.stderr}</pre>'
    except Exception as e:
        return f'<pre>{e}</pre>', 500


# Patched
@bp.get('/patched/search')
def patched_search():
    q = request.args.get('q', '')
    rows = current_app.get_db().execute('SELECT id, item FROM orders WHERE item LIKE ?', ('%' + q + '%',)).fetchall()
    return f'<h2>Results for {html.escape(q)}</h2><pre>{html.escape(str([dict(r) for r in rows]))}</pre>'


@bp.get('/patched/greet')
def patched_greet():
    return f"<h1>Hello, {html.escape(request.args.get('name', 'stranger'))}!</h1>"


@bp.get('/patched/ping')
def patched_ping():
    host = request.args.get('host', '')
    if not re.fullmatch(r'[A-Za-z0-9.\-]{1,255}', host):
        return 'bad host', 400
    out = subprocess.run(['ping', '-c', '1', '-W', '1', host], capture_output=True, text=True, timeout=3)
    return f'<pre>{html.escape(out.stdout)}</pre>'
