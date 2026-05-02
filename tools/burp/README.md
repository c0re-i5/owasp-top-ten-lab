# Pentest Tooling — Request Collections

`requests/` contains one `.http` file per OWASP category, with the headline
exploit requests already filled in for **both** the Node lab (`:3000`) and the
Python lab (`:5000`).

## How to use them

### Burp Suite

1. Pick a request block from any `.http` file.
2. Right-click in Burp Repeater → **Paste from URL** is for URLs only — instead,
   open Repeater → **Paste raw HTTP** and paste the block beginning with the
   verb line (e.g. `POST /a03/login HTTP/1.1`).
3. The `Host:` and `Content-Length:` headers are already correct for the local
   labs. Burp will recompute `Content-Length` automatically when you edit.
4. To browse interactively with Burp's proxy in the loop, set your browser's
   HTTP proxy to `127.0.0.1:8080` and visit `http://127.0.0.1:3000/` etc.

### OWASP ZAP

1. **Tools → Manual Request Editor** → paste the raw HTTP block.
2. Or import the entire file via the **Requester** add-on.
3. The included `zap-context.xml` defines the lab scope and excludes the
   patched endpoints from active scans (so you only fuzz the vulnerable ones).

### VS Code REST Client / IntelliJ HTTP Client

The `.http` files are valid REST Client format. Install the
[REST Client](https://marketplace.visualstudio.com/items?itemName=humao.rest-client)
extension and click **Send Request** above any `###` block.

### curl

Each file also includes a curl one-liner equivalent in a comment block, in case
you prefer the shell.

## File index

| File | Category |
|------|----------|
| `requests/A01-access-control.http` | IDOR, forced browsing, mass assignment, path traversal |
| `requests/A02-crypto.http`         | weak hash login, JWT alg:none, predictable reset token |
| `requests/A03-injection.http`      | SQLi, reflected + stored XSS, command injection |
| `requests/A04-design.http`         | voucher race condition (TOCTOU) |
| `requests/A05-misconfig.http`      | exposed `.env`, debug stack, default creds |
| `requests/A06-components.http`     | template-injection RCE, SBOM disclosure |
| `requests/A07-auth.http`           | enumeration, no rate limit, predictable reset, fixation |
| `requests/A08-integrity.http`      | node-serialize / pickle deserialisation RCE |
| `requests/A09-logging.http`        | brute-force scenario + log inspection |
| `requests/A10-ssrf.http`           | open fetch + bypass attempts vs patched validator |

## Login session cookie

Several labs require an authenticated session. Get one with:

```sh
curl -c cookie.txt -d 'username=alice&password=password123' \
  http://localhost:3000/a01/login
# then attach -b cookie.txt to any subsequent request
```

For Burp, log in via the browser through Burp's proxy and the session cookie
will be reused automatically.
