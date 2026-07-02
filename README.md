# Secure Login System

A secure login web app built with Node.js, Express, and SQLite (via Node's
built-in `node:sqlite` module — no native compilation required).

## Features

- **Registration & login** with passwords hashed using **bcrypt** (12 salt rounds)
- **Server-side input validation** (`express-validator`) on username, email, and password strength
- **SQL injection protection** — every database query uses parameterized prepared statements (`?` placeholders); user input is never concatenated into SQL strings
- **Session management** — `express-session` with `httpOnly`, `sameSite=lax` cookies, session regeneration on login (prevents session fixation), and a logout route that destroys the session
- **Account lockout** after 5 failed login attempts (15-minute lock)
- **Rate limiting** on login/register endpoints to slow brute-force attempts
- **Security headers** via `helmet` (CSP, etc.)
- **Optional Two-Factor Authentication (2FA)** — TOTP-based, compatible with Google Authenticator, Authy, 1Password, etc. Includes QR code setup.
- Generic "invalid username or password" errors (doesn't leak which usernames exist)
- Login attempt logging (`login_events` table)

## Getting started

```bash
npm install
cp .env.example .env
# edit .env and set a strong SESSION_SECRET, e.g.:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
npm start
```

Then open http://localhost:3000

The SQLite database file is created automatically at `db/app.db` on first run.

## Project structure

```
server.js           Express app setup, security middleware, session config
routes/auth.js       All auth routes: register, login, logout, 2FA
db/database.js       SQLite schema + parameterized prepared statements
views/               EJS templates (register, login, 2FA, dashboard)
public/style.css      Styling
```

## How the security requirements are met

| Requirement | Implementation |
|---|---|
| Hashed passwords | `bcrypt.hash()` / `bcrypt.compare()`, 12 salt rounds |
| SQL injection protection | All queries are pre-compiled parameterized statements in `db/database.js`; no string concatenation of user input into SQL |
| Input validation | `express-validator` rules on username (alphanumeric, length), email (format), password (length + complexity) |
| Session management | `express-session` with secure cookie flags, 2-hour expiry, session regeneration on successful login/2FA to prevent fixation |
| Logout | `POST /logout` destroys the session and clears the cookie |
| 2FA (optional) | TOTP via `otplib`, QR provisioning via `qrcode`, enforced as a second step (`/login/2fa`) before a session is granted when enabled |

## Notes for production use

- Set `NODE_ENV=production` so cookies require HTTPS (`secure: true`)
- Set a strong, persistent `SESSION_SECRET` (the app generates a temporary random one if you don't, but sessions won't survive restarts)
- Put this behind HTTPS (e.g., via a reverse proxy like nginx or a platform that terminates TLS)
- Consider a persistent session store (e.g., Redis) instead of the default in-memory store for multi-instance deployments
- `node:sqlite` is still an experimental Node API (stable enough for this use, but keep an eye on Node release notes)
