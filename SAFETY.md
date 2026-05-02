# Safety & Legal

## This repository contains intentionally vulnerable code

The labs in `labs-node/` and `labs-python/` deliberately implement:

- SQL injection
- Cross-site scripting (stored and reflected)
- Broken access control / IDOR
- Weak cryptography & JWT `alg:none`
- Command injection
- SSRF
- Insecure deserialisation
- Hardcoded secrets
- ... and more

If you expose these services to an untrusted network, **anyone who reaches them
can compromise the host**.

## Rules

1. **Bind to `localhost` only.** The provided servers and `docker-compose.yml`
   bind to `127.0.0.1`. Do not change this unless you know what you're doing.
2. **Never deploy to a public host.** Not a VPS, not a cloud VM, not a "just
   for a minute" tunnel.
3. **Do not reuse code from this repo in real projects.** The vulnerable
   patterns are obvious to humans but will be cargo-culted by autocomplete.
4. **Use the patched routes** (`/aXX/patched`) only as references for *fixes*.
   They are minimal and not production-hardened.
5. **Only attack systems you own or have written permission to test.** This
   repo is for learning attack/defence patterns, not for practising on third
   parties.

## Reset between sessions

The labs persist state to a SQLite database (`labs-node/data/app.db`,
`labs-python/data/app.db`). Reset with:

```bash
# Node
cd labs-node && npm run seed

# Python
cd labs-python && python seed.py
```

Or, with Docker: `docker compose down -v && docker compose up --build`.
