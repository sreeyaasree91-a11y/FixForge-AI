const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const dataDir = path.join(__dirname, "..", "data");
const usersPath = path.join(dataDir, "users.json");

const defaultUsers = [
  { id: "u-admin", email: "admin@fixforge.ai", password: "password123", role: "Admin", name: "Avery Stone" },
  { id: "u-dev", email: "dev@fixforge.ai", password: "password123", role: "Developer", name: "Mira Patel" },
  { id: "u-sec", email: "security@fixforge.ai", password: "password123", role: "Security Engineer", name: "Noah Kim" }
];

function loadUsers() {
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(usersPath)) {
    fs.writeFileSync(usersPath, JSON.stringify(defaultUsers, null, 2));
  }
  const parsed = JSON.parse(fs.readFileSync(usersPath, "utf8"));
  return Array.isArray(parsed) ? parsed : defaultUsers;
}

const users = loadUsers();

function saveUsers() {
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(usersPath, JSON.stringify(users, null, 2));
}

function base64url(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function sign(input, secret) {
  return crypto.createHmac("sha256", secret).update(input).digest("base64url");
}

function issueToken(user, secret) {
  const header = base64url({ alg: "HS256", typ: "JWT" });
  const payload = base64url({
    sub: user.id,
    email: user.email,
    role: user.role,
    name: user.name,
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 8
  });
  const unsigned = `${header}.${payload}`;
  return `${unsigned}.${sign(unsigned, secret)}`;
}

function verifyToken(token, secret) {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const unsigned = `${parts[0]}.${parts[1]}`;
  if (sign(unsigned, secret) !== parts[2]) return null;
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  if (payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function parseCookies(req) {
  return Object.fromEntries(
    String(req.headers.cookie || "")
      .split(";")
      .map((part) => part.trim().split("="))
      .filter(([key, value]) => key && value)
  );
}

function publicUser(user) {
  return { id: user.id, email: user.email, role: user.role, name: user.name };
}

module.exports = { issueToken, parseCookies, publicUser, saveUsers, users, verifyToken };
