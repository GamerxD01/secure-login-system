// routes/auth.js
const express = require('express');
const bcrypt = require('bcrypt');
const { body, validationResult } = require('express-validator');
const rateLimit = require('express-rate-limit');
const { authenticator } = require('otplib');
const qrcode = require('qrcode');

const { stmts } = require('../db/database');

const router = express.Router();
const SALT_ROUNDS = 12;
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes

// Slow down brute-force attempts against login/register endpoints
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again later.' },
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many accounts created from this IP. Try again later.' },
});

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.redirect('/login');
  }
  next();
}

// ---------------- Registration ----------------

router.get('/register', (req, res) => {
  if (req.session.userId) return res.redirect('/dashboard');
  res.render('register', { errors: [], oldInput: {} });
});

router.post(
  '/register',
  registerLimiter,
  [
    body('username')
      .trim()
      .isLength({ min: 3, max: 30 })
      .withMessage('Username must be 3-30 characters')
      .isAlphanumeric()
      .withMessage('Username may only contain letters and numbers'),
    body('email').trim().isEmail().withMessage('A valid email is required').normalizeEmail(),
    body('password')
      .isLength({ min: 10 })
      .withMessage('Password must be at least 10 characters')
      .matches(/[a-z]/)
      .withMessage('Password must contain a lowercase letter')
      .matches(/[A-Z]/)
      .withMessage('Password must contain an uppercase letter')
      .matches(/[0-9]/)
      .withMessage('Password must contain a number'),
    body('confirmPassword').custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Passwords do not match');
      }
      return true;
    }),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('register', {
        errors: errors.array(),
        oldInput: { username: req.body.username, email: req.body.email },
      });
    }

    const { username, email, password } = req.body;

    try {
      // Parameterized lookups - safe from SQL injection
      if (stmts.getUserByUsername.get(username)) {
        return res.status(400).render('register', {
          errors: [{ msg: 'Username already taken' }],
          oldInput: { username, email },
        });
      }
      if (stmts.getUserByEmail.get(email)) {
        return res.status(400).render('register', {
          errors: [{ msg: 'Email already registered' }],
          oldInput: { username, email },
        });
      }

      const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
      stmts.insertUser.run(username, email, passwordHash);

      res.redirect('/login?registered=1');
    } catch (err) {
      console.error('Registration error:', err.message);
      res.status(500).render('register', {
        errors: [{ msg: 'Something went wrong. Please try again.' }],
        oldInput: { username, email },
      });
    }
  }
);

// ---------------- Login ----------------

router.get('/login', (req, res) => {
  if (req.session.userId) return res.redirect('/dashboard');
  res.render('login', {
    errors: [],
    registered: req.query.registered === '1',
  });
});

router.post(
  '/login',
  loginLimiter,
  [
    body('username').trim().notEmpty().withMessage('Username is required'),
    body('password').notEmpty().withMessage('Password is required'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('login', { errors: errors.array(), registered: false });
    }

    const { username, password } = req.body;
    const ip = req.ip;

    try {
      const user = stmts.getUserByUsername.get(username);

      // Generic error message regardless of whether username exists,
      // to avoid leaking which usernames are registered
      const genericError = [{ msg: 'Invalid username or password' }];

      if (!user) {
        stmts.logLoginEvent.run(null, username, 0, ip);
        return res.status(401).render('login', { errors: genericError, registered: false });
      }

      // Check account lockout
      if (user.locked_until && Date.now() < user.locked_until) {
        const minutesLeft = Math.ceil((user.locked_until - Date.now()) / 60000);
        return res.status(423).render('login', {
          errors: [{ msg: `Account locked. Try again in ${minutesLeft} minute(s).` }],
          registered: false,
        });
      }

      const passwordMatches = await bcrypt.compare(password, user.password_hash);

      if (!passwordMatches) {
        stmts.incrementFailedAttempts.run(user.id);
        stmts.logLoginEvent.run(user.id, username, 0, ip);

        const updated = stmts.getUserById.get(user.id);
        if (updated.failed_login_attempts >= MAX_FAILED_ATTEMPTS) {
          stmts.lockAccount.run(Date.now() + LOCK_DURATION_MS, user.id);
          return res.status(423).render('login', {
            errors: [{ msg: 'Too many failed attempts. Account locked for 15 minutes.' }],
            registered: false,
          });
        }

        return res.status(401).render('login', { errors: genericError, registered: false });
      }

      // Password correct - reset failed attempts
      stmts.resetFailedAttempts.run(user.id);

      // If 2FA is enabled, don't fully log in yet - require TOTP code
      if (user.twofa_enabled) {
        req.session.pending2FAUserId = user.id;
        return res.redirect('/login/2fa');
      }

      // Regenerate session to prevent session fixation
      req.session.regenerate((err) => {
        if (err) {
          console.error(err);
          return res.status(500).render('login', {
            errors: [{ msg: 'Login failed. Please try again.' }],
            registered: false,
          });
        }
        req.session.userId = user.id;
        req.session.username = user.username;
        stmts.logLoginEvent.run(user.id, username, 1, ip);
        res.redirect('/dashboard');
      });
    } catch (err) {
      console.error('Login error:', err.message);
      res.status(500).render('login', {
        errors: [{ msg: 'Something went wrong. Please try again.' }],
        registered: false,
      });
    }
  }
);

// ---------------- 2FA verification during login ----------------

router.get('/login/2fa', (req, res) => {
  if (!req.session.pending2FAUserId) return res.redirect('/login');
  res.render('login-2fa', { errors: [] });
});

router.post(
  '/login/2fa',
  loginLimiter,
  [body('token').trim().isLength({ min: 6, max: 6 }).isNumeric().withMessage('Enter the 6-digit code')],
  (req, res) => {
    const userId = req.session.pending2FAUserId;
    if (!userId) return res.redirect('/login');

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('login-2fa', { errors: errors.array() });
    }

    const user = stmts.getUserById.get(userId);
    if (!user || !user.twofa_secret) return res.redirect('/login');

    const valid = authenticator.check(req.body.token, user.twofa_secret);

    if (!valid) {
      stmts.logLoginEvent.run(user.id, user.username, 0, req.ip);
      return res.status(401).render('login-2fa', {
        errors: [{ msg: 'Invalid authentication code' }],
      });
    }

    delete req.session.pending2FAUserId;

    req.session.regenerate((err) => {
      if (err) {
        console.error(err);
        return res.status(500).render('login-2fa', {
          errors: [{ msg: 'Login failed. Please try again.' }],
        });
      }
      req.session.userId = user.id;
      req.session.username = user.username;
      stmts.logLoginEvent.run(user.id, user.username, 1, req.ip);
      res.redirect('/dashboard');
    });
  }
);

// ---------------- Logout ----------------

router.post('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) console.error('Logout error:', err.message);
    res.clearCookie('connect.sid');
    res.redirect('/login');
  });
});

// ---------------- Dashboard (protected) ----------------

router.get('/dashboard', requireAuth, (req, res) => {
  const user = stmts.getUserById.get(req.session.userId);
  res.render('dashboard', { user });
});

// ---------------- 2FA setup (protected) ----------------

router.get('/2fa/setup', requireAuth, async (req, res) => {
  const user = stmts.getUserById.get(req.session.userId);

  if (user.twofa_enabled) {
    return res.render('2fa-setup', { alreadyEnabled: true });
  }

  const secret = authenticator.generateSecret();
  stmts.setTwoFASecret.run(secret, user.id);

  const otpauth = authenticator.keyuri(user.username, 'SecureLoginApp', secret);
  const qrDataUrl = await qrcode.toDataURL(otpauth);

  res.render('2fa-setup', {
    alreadyEnabled: false,
    qrDataUrl,
    secret,
    errors: [],
  });
});

router.post(
  '/2fa/setup',
  requireAuth,
  [body('token').trim().isLength({ min: 6, max: 6 }).isNumeric().withMessage('Enter the 6-digit code')],
  async (req, res) => {
    const user = stmts.getUserById.get(req.session.userId);
    const errors = validationResult(req);

    if (!errors.isEmpty() || !user.twofa_secret) {
      const otpauth = authenticator.keyuri(user.username, 'SecureLoginApp', user.twofa_secret);
      const qrDataUrl = await qrcode.toDataURL(otpauth);
      return res.status(400).render('2fa-setup', {
        alreadyEnabled: false,
        qrDataUrl,
        secret: user.twofa_secret,
        errors: errors.array().length ? errors.array() : [{ msg: 'Setup error, try again' }],
      });
    }

    const valid = authenticator.check(req.body.token, user.twofa_secret);
    if (!valid) {
      const otpauth = authenticator.keyuri(user.username, 'SecureLoginApp', user.twofa_secret);
      const qrDataUrl = await qrcode.toDataURL(otpauth);
      return res.status(400).render('2fa-setup', {
        alreadyEnabled: false,
        qrDataUrl,
        secret: user.twofa_secret,
        errors: [{ msg: 'Invalid code. Please try again.' }],
      });
    }

    stmts.enableTwoFA.run(user.id);
    res.redirect('/dashboard');
  }
);

router.post('/2fa/disable', requireAuth, (req, res) => {
  stmts.disableTwoFA.run(req.session.userId);
  res.redirect('/dashboard');
});

module.exports = { router, requireAuth };
