const sqlite3 = require('sqlite3').verbose();
const path = require('path');

// Create database file
const dbPath = path.join(__dirname, 'data', 'smart-energy.db');
const db = new sqlite3.Database(dbPath);

// Initialize database schema
function initDatabase() {
  return new Promise((resolve, reject) => {
    db.serialize(() => {
      // Users table
      db.run(`
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          email TEXT UNIQUE NOT NULL,
          name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
      `);

      // Sessions table
      db.run(`
        CREATE TABLE IF NOT EXISTS sessions (
          session_id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          last_active DATETIME DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
      `);

      // Home Assistant connections table
      db.run(`
        CREATE TABLE IF NOT EXISTS ha_connections (
          user_id TEXT PRIMARY KEY,
          ha_url TEXT NOT NULL,
          ha_token TEXT NOT NULL,
          connected BOOLEAN DEFAULT 1,
          last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
      `);

      // Create indexes
      db.run('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)');
      db.run('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)');

      console.log('✓ Database initialized');
      resolve();
    });
  });
}

// User operations
const userDb = {
  async create(user) {
    return new Promise((resolve, reject) => {
      const stmt = db.prepare(`
        INSERT INTO users (id, email, name, password_hash)
        VALUES (?, ?, ?, ?)
      `);
      
      stmt.run([user.id, user.email, user.name, user.passwordHash], function(err) {
        if (err) reject(err);
        else resolve(user);
      });
      
      stmt.finalize();
    });
  },

  async findByEmail(email) {
    return new Promise((resolve, reject) => {
      db.get(
        'SELECT * FROM users WHERE email = ?',
        [email],
        (err, row) => {
          if (err) reject(err);
          else resolve(row);
        }
      );
    });
  },

  async findById(id) {
    return new Promise((resolve, reject) => {
      db.get(
        'SELECT * FROM users WHERE id = ?',
        [id],
        (err, row) => {
          if (err) reject(err);
          else resolve(row);
        }
      );
    });
  }
};

// Session operations
const sessionDb = {
  async create(sessionId, userId) {
    return new Promise((resolve, reject) => {
      const stmt = db.prepare(`
        INSERT INTO sessions (session_id, user_id)
        VALUES (?, ?)
      `);
      
      stmt.run([sessionId, userId], function(err) {
        if (err) reject(err);
        else resolve({ sessionId, userId });
      });
      
      stmt.finalize();
    });
  },

  async get(sessionId) {
    return new Promise((resolve, reject) => {
      db.get(
        'SELECT * FROM sessions WHERE session_id = ?',
        [sessionId],
        (err, row) => {
          if (err) reject(err);
          else resolve(row);
        }
      );
    });
  },

  async updateLastActive(sessionId) {
    return new Promise((resolve, reject) => {
      db.run(
        'UPDATE sessions SET last_active = CURRENT_TIMESTAMP WHERE session_id = ?',
        [sessionId],
        (err) => {
          if (err) reject(err);
          else resolve();
        }
      );
    });
  },

  async delete(sessionId) {
    return new Promise((resolve, reject) => {
      db.run(
        'DELETE FROM sessions WHERE session_id = ?',
        [sessionId],
        (err) => {
          if (err) reject(err);
          else resolve();
        }
      );
    });
  },

  async cleanup() {
    // Delete sessions older than 7 days
    return new Promise((resolve, reject) => {
      db.run(
        `DELETE FROM sessions 
         WHERE last_active < datetime('now', '-7 days')`,
        (err) => {
          if (err) reject(err);
          else resolve();
        }
      );
    });
  }
};

// Home Assistant connection operations
const haDb = {
  async save(userId, haUrl, haToken) {
    return new Promise((resolve, reject) => {
      const stmt = db.prepare(`
        INSERT OR REPLACE INTO ha_connections (user_id, ha_url, ha_token, last_seen)
        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
      `);
      
      stmt.run([userId, haUrl, haToken], function(err) {
        if (err) reject(err);
        else resolve({ userId, haUrl, connected: true });
      });
      
      stmt.finalize();
    });
  },

  async get(userId) {
    return new Promise((resolve, reject) => {
      db.get(
        'SELECT * FROM ha_connections WHERE user_id = ?',
        [userId],
        (err, row) => {
          if (err) reject(err);
          else resolve(row);
        }
      );
    });
  },

  async updateLastSeen(userId) {
    return new Promise((resolve, reject) => {
      db.run(
        'UPDATE ha_connections SET last_seen = CURRENT_TIMESTAMP WHERE user_id = ?',
        [userId],
        (err) => {
          if (err) reject(err);
          else resolve();
        }
      );
    });
  }
};

// Cleanup job - run every hour
setInterval(() => {
  sessionDb.cleanup().catch(err => console.error('Session cleanup error:', err));
}, 60 * 60 * 1000);

module.exports = {
  db,
  initDatabase,
  userDb,
  sessionDb,
  haDb
};