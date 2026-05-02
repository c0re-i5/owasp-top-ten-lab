"""A10 — SSRF (Python). Mirrors labs-node implementation."""
import ipaddress
import socket
from urllib.parse import urlparse
from urllib.request import urlopen, Request
from flask import Blueprint, request, Response

bp = Blueprint('a10', __name__, url_prefix='/a10')


@bp.get('/')
def index():
    return """
    <h1>A10 — SSRF</h1>
    <ul>
      <li><a href='/a10/fetch?url=http://example.com'>example.com</a></li>
      <li><a href='/a10/fetch?url=http://internal-only:9000/secret.txt'>internal compose service</a></li>
      <li><a href='/a10/fetch?url=http://127.0.0.1:5000/a01/admin'>localhost pivot</a></li>
    </ul>
    <p>Patched: <a href='/a10/patched/fetch?url=http://example.com'>/a10/patched/fetch</a></p>
    <p><a href='/'>← back</a></p>
    """


@bp.get('/fetch')
def fetch():
    url = request.args.get('url', '')
    try:
        with urlopen(url, timeout=3) as r:
            body = r.read(64 * 1024).decode('utf-8', 'replace')
        return Response(body, mimetype='text/plain')
    except Exception as e:
        return str(e), 500


def _is_private(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return True


@bp.get('/patched/fetch')
def patched_fetch():
    url = request.args.get('url', '')
    try:
        u = urlparse(url)
    except ValueError:
        return 'bad url', 400
    if u.scheme not in ('http', 'https') or not u.hostname:
        return 'bad url', 400
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == 'https' else 80))
    except Exception:
        return 'dns', 400
    addrs = {info[4][0] for info in infos}
    if not addrs or any(_is_private(a) for a in addrs):
        return 'blocked: private/loopback', 400
    # NB: full DNS-rebinding-safe fetch needs to connect to the resolved IP and
    # send Host: hostname; left as an exercise — see Node version for one approach.
    req = Request(url, headers={'User-Agent': 'lab-fetcher'})
    try:
        with urlopen(req, timeout=3) as r:
            body = r.read(64 * 1024).decode('utf-8', 'replace')
        return Response(body, mimetype='text/plain')
    except Exception as e:
        return str(e), 502
