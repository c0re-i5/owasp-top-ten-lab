"""OWASP Top 10 — Python labs entrypoint.

LOCAL ONLY. See ../SAFETY.md.
"""
import os
import sqlite3
from flask import Flask, g, render_template_string, session

from routes.a01_access_control import bp as a01_bp
from routes.a02_crypto import bp as a02_bp
from routes.a03_injection import bp as a03_bp
from routes.a04_design import bp as a04_bp
from routes.a05_misconfig import bp as a05_bp
from routes.a06_components import bp as a06_bp
from routes.a07_auth import bp as a07_bp
from routes.a08_integrity import bp as a08_bp
from routes.a09_logging import bp as a09_bp
from routes.a10_ssrf import bp as a10_bp

DB_PATH = os.path.join(os.path.dirname(__file__), 'data', 'app.db')

app = Flask(__name__)
app.secret_key = 'lab-secret-not-for-production'
app.config['DB_PATH'] = DB_PATH


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DB_PATH'])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop('db', None)
    if db is not None:
        db.close()


app.get_db = get_db  # type: ignore[attr-defined]


@app.after_request
def cors(response):
    response.headers['Access-Control-Allow-Origin'] = '*'
    return response


INDEX = """
<!doctype html><html><head><meta charset="utf-8"><title>OWASP Python Labs</title>
<style>body{font-family:system-ui;max-width:800px;margin:2rem auto;padding:0 1rem;background:#0e1116;color:#e6edf3;line-height:1.5}a{color:#38bdf8}h1{color:#f97316}.warn{background:#3a1d1d;border-left:4px solid #ef4444;padding:1rem;margin:1rem 0;border-radius:4px}code{background:#1e252e;padding:.1em .35em;border-radius:3px}.who{font-family:ui-monospace,monospace;background:#161b22;padding:.5rem 1rem;border-radius:4px}</style>
</head><body>
<h1>OWASP Top 10 — Python lab</h1>
<div class="warn"><strong>Local only.</strong> Deliberately vulnerable code. Don't expose.</div>
<p class="who">Session user: {{ session.get('user', {}).get('username', 'anonymous') }}</p>
<h2>Labs</h2>
<ul>
  <li><a href="/a01">A01 — Broken Access Control</a></li>
  <li><a href="/a02">A02 — Cryptographic Failures</a></li>
  <li><a href="/a03">A03 — Injection</a></li>
  <li><a href="/a04">A04 — Insecure Design</a></li>
  <li><a href="/a05">A05 — Security Misconfiguration</a></li>
  <li><a href="/a06">A06 — Vulnerable Components</a></li>
  <li><a href="/a07">A07 — Auth Failures</a></li>
  <li><a href="/a08">A08 — Integrity Failures</a></li>
  <li><a href="/a09">A09 — Logging Failures</a></li>
  <li><a href="/a10">A10 — SSRF</a></li>
</ul>
<h2>Test users</h2>
<ul>
  <li><code>alice / password123</code></li><li><code>bob / hunter2</code></li><li><code>admin / admin</code></li>
</ul>
</body></html>
"""


@app.route('/')
def index():
    return render_template_string(INDEX)


for bp in (a01_bp, a02_bp, a03_bp, a04_bp, a05_bp, a06_bp, a07_bp, a08_bp, a09_bp, a10_bp):
    app.register_blueprint(bp)


if __name__ == '__main__':
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '5000'))
    print(f'OWASP Python labs on http://{host}:{port}  (LOCAL ONLY)')
    app.run(host=host, port=port, debug=False)
