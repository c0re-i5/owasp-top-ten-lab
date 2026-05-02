"""A05 — Security Misconfiguration."""
import flask
from flask import Blueprint, request, Response

bp = Blueprint('a05', __name__, url_prefix='/a05')

FAKE_ENV = """# .env (committed by mistake)
DB_HOST=db.internal
DB_USER=app
DB_PASS=Sup3rS3cret!
JWT_SECRET=lab-secret-change-me
STRIPE_KEY=sk_live_FAKEFAKEFAKEFAKE
SLACK_WEBHOOK=https://hooks.slack.com/services/T000/B000/XXXX
"""


@bp.get('/')
def index():
    return """
    <h1>A05 — Security Misconfiguration</h1>
    <ul>
      <li><a href='/a05/.env'>/a05/.env</a></li>
      <li><a href='/a05/debug'>/a05/debug</a></li>
      <li><a href='/a05/admin'>/a05/admin</a> — try admin/admin</li>
      <li>Inspect headers — none of the standard security headers are set.</li>
    </ul>
    <p><a href='/a05/patched'>/a05/patched</a> sets the right headers.</p>
    <p><a href='/'>← back</a></p>
    """


@bp.get('/.env')
def env_file():
    return Response(FAKE_ENV, mimetype='text/plain')


@bp.get('/debug')
def debug():
    import traceback, sys
    try:
        raise ValueError('something broke')
    except Exception:
        return Response(
            f'Flask {flask.__version__}\nPython {sys.version}\n\n{traceback.format_exc()}',
            status=500, mimetype='text/plain')


@bp.route('/admin', methods=['GET', 'POST'])
def admin():
    if request.method == 'POST':
        if request.form.get('user') == 'admin' and request.form.get('pass') == 'admin':
            return 'Welcome admin'
        return 'nope', 401
    return "<form method='post'><input name='user'/><input name='pass' type='password'/><button>Login</button></form>"


@bp.get('/patched')
def patched():
    r = Response('Patched: headers set, no .env, no stack traces.')
    r.headers['Content-Security-Policy'] = "default-src 'self'"
    r.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    r.headers['X-Content-Type-Options'] = 'nosniff'
    r.headers['X-Frame-Options'] = 'DENY'
    r.headers['Referrer-Policy'] = 'no-referrer'
    return r
