// seed.js — (re)create the lab SQLite DB with deterministic users/data.
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const DB_PATH = path.join(__dirname, 'data', 'app.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
if (fs.existsSync(DB_PATH)) fs.unlinkSync(DB_PATH);
const db = new Database(DB_PATH);

db.exec(`
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,             -- A03: stored plaintext on purpose for SQLi demos
  password_sha1 TEXT NOT NULL,        -- A02: weak hash demo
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
  body TEXT NOT NULL,                  -- A03: stored XSS — rendered un-escaped
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const crypto = require('crypto');
const sha1 = (s) => crypto.createHash('sha1').update(s).digest('hex');

const seedUsers = [
  ['alice', 'password123', 'user',  'alice@example.com', '111-22-3333'],
  ['bob',   'hunter2',     'user',  'bob@example.com',   '222-33-4444'],
  ['admin', 'admin',       'admin', 'admin@example.com', '999-99-9999'],
];
const insertUser = db.prepare(
  'INSERT INTO users (username, password, password_sha1, role, email, ssn) VALUES (?, ?, ?, ?, ?, ?)'
);
for (const [u, p, r, e, s] of seedUsers) {
  insertUser.run(u, p, sha1(p), r, e, s);
}

const insertOrder = db.prepare('INSERT INTO orders (user_id, item, amount_cents) VALUES (?, ?, ?)');
insertOrder.run(1, 'Pentest reference: Web Hacker\'s Handbook', 4500);
insertOrder.run(1, 'Yubikey 5C',                                 5000);
insertOrder.run(2, 'Wireshark sticker pack',                      800);
insertOrder.run(2, 'Burp Suite Pro license (1y)',               44900);
insertOrder.run(3, 'Internal: Admin replacement laptop',       180000);

db.prepare('INSERT INTO comments (author, body) VALUES (?, ?)').run('admin', 'Welcome to the lab!');

// A04: voucher table for the race-condition lab.
db.exec(`
CREATE TABLE vouchers (
  code TEXT PRIMARY KEY,
  amount_cents INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE balances (
  user_id INTEGER PRIMARY KEY,
  balance_cents INTEGER NOT NULL DEFAULT 0
);
`);
db.prepare('INSERT INTO vouchers (code, amount_cents, used) VALUES (?, ?, 0)').run('FREE100', 10000);
db.prepare('INSERT INTO vouchers (code, amount_cents, used) VALUES (?, ?, 0)').run('FREE500', 50000);
db.prepare('INSERT INTO balances (user_id, balance_cents) VALUES (?, 0)').run(1);
db.prepare('INSERT INTO balances (user_id, balance_cents) VALUES (?, 0)').run(2);
db.prepare('INSERT INTO balances (user_id, balance_cents) VALUES (?, 0)').run(3);

console.log('Seeded', DB_PATH);
