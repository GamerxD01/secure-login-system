// server.js
require('dotenv').config();

const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const path = require('path');
const crypto = require('crypto');

const { router: authRouter } = require('./routes/auth');

const app = express();
const PORT = process.env.PORT || 3000;

// Require a real session secret in production; generate a random one for
// local/dev use if none is provided so the app never falls back to a
// hardcoded default.
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

if (!process.env.SESSION_SECRET) {
  console.warn(
    '[WARN] No SESSION_SECRET set in .env - using a random secret for this run only. ' +
      'Sessions will not persist across restarts. Set SESSION_SECRET in production.'
  );
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ---- Security middleware ----
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'], // data: needed for the 2FA QR code
        styleSrc: ["'self'", "'unsafe-inline'"],
        scriptSrc: ["'self'"],
      },
    },
  })
);

app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser());

app.use(
  session({
    secret: SESSION_SECRET,
    name: 'connect.sid',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // not accessible via JS -> mitigates XSS session theft
      secure: process.env.NODE_ENV === 'production', // HTTPS only in prod
      sameSite: 'lax', // CSRF mitigation
      maxAge: 1000 * 60 * 60 * 2, // 2 hours
    },
  })
);

app.use(express.static(path.join(__dirname, 'public')));

// ---- Routes ----
app.get('/', (req, res) => res.redirect(req.session.userId ? '/dashboard' : '/login'));
app.use('/', authRouter);

// 404
app.use((req, res) => {
  res.status(404).send('Not found');
});

// Central error handler - never leak stack traces to the client
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send('Something went wrong.');
});

app.listen(PORT, () => {
  console.log(`Secure login app running at http://localhost:${PORT}`);
});
