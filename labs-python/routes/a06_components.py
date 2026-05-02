"""A06 — Vulnerable & Outdated Components (simulated)."""
from flask import Blueprint, jsonify, request, Response
import re

bp = Blueprint('a06', __name__, url_prefix='/a06')


# Simulated 3rd-party "report-renderer" 1.2.3 with a template-injection bug.
def _fake_render(template, ctx):
    def sub(m):
        expr = m.group(1).strip()
        # Vulnerable: eval user input.
        try:
            return str(eval(expr, {'__builtins__': __builtins__}, ctx))
        except Exception as e:
            return f'[err: {e}]'
    return re.sub(r'\{\{([^}]+)\}\}', sub, template)


@bp.get('/')
def index():
    return """
    <h1>A06 — Vulnerable & Outdated Components</h1>
    <p>Imagine <code>report-renderer==1.2.3</code> is in our requirements.txt with a known CVE.</p>
    <p><a href='/a06/render?tpl=Hello%20%7B%7Bname%7D%7D&name=world'>basic</a></p>
    <p>Exfil: <a href="/a06/render?tpl=%7B%7B__import__('os').environ.get('PATH')%7D%7D">env vars</a></p>
    <p>RCE: <code>?tpl={{__import__('os').popen('id').read()}}</code></p>
    <p><a href='/a06/sbom'>/a06/sbom</a></p>
    <p><a href='/'>← back</a></p>
    """


@bp.get('/render')
def render():
    return Response(_fake_render(request.args.get('tpl', ''), {'name': request.args.get('name', '')}), mimetype='text/plain')


@bp.get('/sbom')
def sbom():
    return jsonify({
        'bomFormat': 'CycloneDX',
        'components': [
            {'name': 'flask', 'version': '3.0.0'},
            {'name': 'report-renderer', 'version': '1.2.3', 'advisories': ['CVE-2024-XXXXX (template injection)']},
            {'name': 'pyjwt', 'version': '2.8.0'},
        ],
    })
