"""Seed the SQLite DB used by the Python labs. Mirrors labs-node/seed.js."""
import hashlib
import os
import sqlite3

DB = os.path.join(os.path.dirname(__file__), 'data', 'app.db')
os.makedirs(os.path.dirname(DB), exist_ok=True)
if os.path.exists(DB):
    os.unlink(DB)

con = sqlite3.connect(DB)
con.executescript("""
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  password_sha1 TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  email TEXT,
  ssn TEXT
);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  item TEXT NOT NULL,
  amount_cents INTEGER NOT NULL
);
CREATE TABLE comments (
  id INTEGER PRIMARY KEY,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
""")

users = [
    ('alice', 'password123', 'user',  'alice@example.com', '111-22-3333'),
    ('bob',   'hunter2',     'user',  'bob@example.com',   '222-33-4444'),
    ('admin', 'admin',       'admin', 'admin@example.com', '999-99-9999'),
]
for u, p, r, e, s in users:
    con.execute(
        'INSERT INTO users (username, password, password_sha1, role, email, ssn) VALUES (?, ?, ?, ?, ?, ?)',
        (u, p, hashlib.sha1(p.encode()).hexdigest(), r, e, s),
    )

orders = [
    (1, "Pentest reference: Web Hacker's Handbook", 4500),
    (1, 'Yubikey 5C',                                5000),
    (2, 'Wireshark sticker pack',                     800),
    (2, 'Burp Suite Pro license (1y)',              44900),
    (3, 'Internal: Admin replacement laptop',      180000),
]
con.executemany('INSERT INTO orders (user_id, item, amount_cents) VALUES (?, ?, ?)', orders)
con.execute("INSERT INTO comments (author, body) VALUES ('admin', 'Welcome to the Python lab!')")

# A04: voucher table for the race-condition lab.
con.executescript("""
CREATE TABLE vouchers (
  code TEXT PRIMARY KEY,
  amount_cents INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE balances (
  user_id INTEGER PRIMARY KEY,
  balance_cents INTEGER NOT NULL DEFAULT 0
);
""")
con.execute("INSERT INTO vouchers (code, amount_cents, used) VALUES ('FREE100', 10000, 0)")
con.execute("INSERT INTO vouchers (code, amount_cents, used) VALUES ('FREE500', 50000, 0)")
for uid in (1, 2, 3):
    con.execute('INSERT INTO balances (user_id, balance_cents) VALUES (?, 0)', (uid,))

con.commit()
con.close()
print('Seeded', DB)
