// OWASP Top 10 — Node labs entrypoint.
// LOCAL ONLY. See ../SAFETY.md.

const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, 'data', 'app.db'));
const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(session({
  secret: 'lab-secret-not-for-production',
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: true }, // intentionally NOT secure: true (local HTTP)
}));

// CORS is intentionally permissive across labs (A05 demo, plus needed by A10).
app.use((req, res, next) => {
  res.set('Access-Control-Allow-Origin', '*');
  next();
});

// Make `db` and a tiny helper accessible to every route module.
app.locals.db = db;

// Index page — links to every lab.
app.get('/', (req, res) => {
  res.render('index', { user: req.session.user });
});

// Mount labs.
app.use('/a01', require('./routes/a01-access-control'));
app.use('/a02', require('./routes/a02-crypto'));
app.use('/a03', require('./routes/a03-injection'));
app.use('/a04', require('./routes/a04-design'));
app.use('/a05', require('./routes/a05-misconfig'));
app.use('/a06', require('./routes/a06-components'));
app.use('/a07', require('./routes/a07-auth'));
app.use('/a08', require('./routes/a08-integrity'));
app.use('/a09', require('./routes/a09-logging'));
app.use('/a10', require('./routes/a10-ssrf'));

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '127.0.0.1';
app.listen(PORT, HOST, () => {
  console.log(`OWASP Node labs listening on http://${HOST}:${PORT}`);
  console.log('LOCAL ONLY — do not expose to networks you do not control.');
});
