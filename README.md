# OWASP Top 10 — Interactive Local Lab

A local-only educational repository for studying the **OWASP Top 10 (2021)** web
application risks. Built for hands-on practice: every category has an explainer,
an intentionally vulnerable lab, an exploit walkthrough, a patched reference,
flashcards, and a "spot-the-bug" code review challenge.

> **READ [SAFETY.md](SAFETY.md) BEFORE RUNNING.** The labs contain real,
> exploitable vulnerabilities. They must only be run on `localhost`, never
> exposed to a network you do not fully control.

## Why two stacks?

Each lab is implemented in **both Node.js (Express)** and **Python (Flask)**.
Web pentest targets in the wild come in every flavour; seeing the *same* bug in
two languages teaches you to recognise the pattern instead of memorising syntax.

## What you get per category

| Mode | Where |
|------|-------|
| Concept explainer (CWE refs, real CVEs) | `content/explainers/Axx.md` |
| Vulnerable lab (browser + raw HTTP) | `labs-node/`, `labs-python/` |
| Patched reference | `/aXX/patched` endpoint in each lab |
| Flashcards (spaced-repetition friendly) | Hub → Flashcards |
| Code review "spot the bug" | Hub → Code Review |
| Progress tracker | localStorage in the hub |
| Cheat-sheet export | Hub → Export |

## Quick start

### Option 1 — Make (recommended for native)

```bash
make setup          # install Node + Python deps and seed both DBs
make start          # background hub:8080, node:3000, py:5000
make test-exploits  # run the 50-assertion regression suite
make stop           # stop everything
```

See `make help` for all targets (`reset`, `clean`, per-stack variants, etc.).

### Option 2 — Docker

```bash
docker compose up --build
```

- Hub:          <http://localhost:8080/hub/>
- Node labs:    <http://localhost:3000>
- Python labs:  <http://localhost:5000>
- Internal SSRF target (A10): <http://internal-only:9000> (compose-network only)

### Option 3 — Run natively, by hand

```bash
# hub (static files) — must be served from the REPO ROOT so /content is reachable.
python3 -m http.server 8080
# then open http://localhost:8080/hub/

# node labs
cd labs-node && npm install && npm run seed && npm start

# python labs
cd labs-python && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && python seed.py && python app.py
```

## Recommended study workflow

1. Read the explainer for a category in the hub.
2. Open the lab page — try to exploit it in the browser first.
3. Repeat the exploit using **Burp Suite** or **OWASP ZAP** as the proxy. Every
   lab exposes plain HTTP endpoints (no SPA framework) so requests are clean.
   Pre-built request collections live in [`tools/burp/`](tools/burp/) — one
   `.http` file per category (works with VS Code REST Client, JetBrains HTTP
   client, or paste-into-Burp/Repeater) plus a ZAP context file.
4. Open the patched route side-by-side and read the diff.
5. Do the code-review challenge for that category.
6. Drill the flashcards.
7. Mark the category complete in the hub.

## Coverage status

| ID  | Category | Node lab | Python lab | Code review | Flashcards |
|-----|----------|:--:|:--:|:--:|:--:|
| A01 | Broken Access Control          | full | full | yes | yes |
| A02 | Cryptographic Failures         | full | full | yes | yes |
| A03 | Injection (SQLi + XSS + cmd)   | full | full | yes | yes |
| A04 | Insecure Design                | full | full | yes | yes |
| A05 | Security Misconfiguration      | full | full | yes | yes |
| A06 | Vulnerable & Outdated Components | full | full | yes | yes |
| A07 | Identification & Auth Failures | full | full | yes | yes |
| A08 | Software & Data Integrity      | full | full | yes | yes |
| A09 | Security Logging & Monitoring  | full | full | yes | yes |
| A10 | Server-Side Request Forgery    | full | full | yes | yes |

Every category has at least one working exploit endpoint and a `/patched/...`
reference implementation, on both stacks.

## License

MIT, for educational use only. See [SAFETY.md](SAFETY.md).
