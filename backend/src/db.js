const fs = require("fs");
const path = require("path");
const Database = require("better-sqlite3");

const dataDir = path.join(__dirname, "..", "data");
fs.mkdirSync(dataDir, { recursive: true });

const db = new Database(path.join(dataDir, "fixforge.db"));
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_url TEXT,
    owner TEXT,
    repo TEXT,
    branch TEXT,
    node_results TEXT NOT NULL,
    python_results TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS fix_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_url TEXT,
    owner TEXT,
    repo TEXT,
    branch_name TEXT,
    pr_url TEXT,
    node_results TEXT NOT NULL,
    python_results TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

module.exports = db;

