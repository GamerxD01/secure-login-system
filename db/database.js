// db/database.js
// Uses a lightweight, JSON-backed mock database to support the exact same synchronous API as node:sqlite.
// This allows running the application on older Node.js versions (e.g. Node 20) without native compilation issues.
const fs = require('fs');
const path = require('path');

const DB_PATH = path.join(__dirname, 'app.db.json');

// Initialize database file if it doesn't exist
let data = { users: [], login_events: [] };
if (fs.existsSync(DB_PATH)) {
  try {
    data = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch (err) {
    console.error('Error reading JSON database, resetting:', err);
  }
} else {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), 'utf8');
}

function saveData() {
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), 'utf8');
  } catch (err) {
    console.error('Failed to write JSON database:', err);
  }
}

// DatabaseSync mock interface
const db = {
  exec(sql) {
    // No-op for schema initialization commands
  },
  prepare(sql) {
    // Match the SQL statement to return the corresponding JS implementation
    if (sql.includes('INSERT INTO users')) {
      return {
        run(username, email, password_hash) {
          const id = data.users.length ? Math.max(...data.users.map(u => u.id)) + 1 : 1;
          const newUser = {
            id,
            username,
            email,
            password_hash,
            twofa_secret: null,
            twofa_enabled: 0,
            failed_login_attempts: 0,
            locked_until: null,
            created_at: new Date().toISOString()
          };
          data.users.push(newUser);
          saveData();
          return { changes: 1, lastInsertRowid: id };
        }
      };
    }
    if (sql.includes('SELECT * FROM users WHERE username = ?')) {
      return {
        get(username) {
          if (!username) return undefined;
          return data.users.find(u => u.username.toLowerCase() === username.toLowerCase());
        }
      };
    }
    if (sql.includes('SELECT * FROM users WHERE email = ?')) {
      return {
        get(email) {
          if (!email) return undefined;
          return data.users.find(u => u.email.toLowerCase() === email.toLowerCase());
        }
      };
    }
    if (sql.includes('SELECT * FROM users WHERE id = ?')) {
      return {
        get(id) {
          return data.users.find(u => u.id === Number(id));
        }
      };
    }
    if (sql.includes('UPDATE users SET twofa_secret = ? WHERE id = ?')) {
      return {
        run(secret, id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.twofa_secret = secret;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('UPDATE users SET twofa_enabled = 1 WHERE id = ?')) {
      return {
        run(id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.twofa_enabled = 1;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('UPDATE users SET twofa_enabled = 0, twofa_secret = NULL WHERE id = ?')) {
      return {
        run(id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.twofa_enabled = 0;
            user.twofa_secret = null;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = ?')) {
      return {
        run(id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.failed_login_attempts = (user.failed_login_attempts || 0) + 1;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?')) {
      return {
        run(id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.failed_login_attempts = 0;
            user.locked_until = null;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('UPDATE users SET locked_until = ? WHERE id = ?')) {
      return {
        run(locked_until, id) {
          const user = data.users.find(u => u.id === Number(id));
          if (user) {
            user.locked_until = locked_until;
            saveData();
            return { changes: 1 };
          }
          return { changes: 0 };
        }
      };
    }
    if (sql.includes('INSERT INTO login_events')) {
      return {
        run(user_id, username_attempted, success, ip) {
          const id = data.login_events.length ? Math.max(...data.login_events.map(e => e.id)) + 1 : 1;
          const newEvent = {
            id,
            user_id: user_id ? Number(user_id) : null,
            username_attempted,
            success: Number(success),
            ip,
            created_at: new Date().toISOString()
          };
          data.login_events.push(newEvent);
          saveData();
          return { changes: 1, lastInsertRowid: id };
        }
      };
    }

    throw new Error(`Unsupported SQL query in mock db: ${sql}`);
  }
};

const stmts = {
  insertUser: db.prepare(
    `INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`
  ),
  getUserByUsername: db.prepare(`SELECT * FROM users WHERE username = ?`),
  getUserByEmail: db.prepare(`SELECT * FROM users WHERE email = ?`),
  getUserById: db.prepare(`SELECT * FROM users WHERE id = ?`),
  setTwoFASecret: db.prepare(
    `UPDATE users SET twofa_secret = ? WHERE id = ?`
  ),
  enableTwoFA: db.prepare(
    `UPDATE users SET twofa_enabled = 1 WHERE id = ?`
  ),
  disableTwoFA: db.prepare(
    `UPDATE users SET twofa_enabled = 0, twofa_secret = NULL WHERE id = ?`
  ),
  incrementFailedAttempts: db.prepare(
    `UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = ?`
  ),
  resetFailedAttempts: db.prepare(
    `UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?`
  ),
  lockAccount: db.prepare(
    `UPDATE users SET locked_until = ? WHERE id = ?`
  ),
  logLoginEvent: db.prepare(
    `INSERT INTO login_events (user_id, username_attempted, success, ip) VALUES (?, ?, ?, ?)`
  ),
};

module.exports = { db, stmts };
