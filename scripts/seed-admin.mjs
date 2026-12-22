import crypto from "node:crypto";

const [, , username, password, role = "admin"] = process.argv;
if (!username || !password || !["admin", "member"].includes(role)) {
  console.error("Usage: node scripts/seed-admin.mjs <username> <password> [admin|member]");
  process.exit(1);
}

const iterations = 100_000; // Cloudflare Workers Web Crypto PBKDF2 cap is 100,000 iterations
const salt = crypto.randomBytes(16);
const derived = crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
const hash = `pbkdf2_sha256$${iterations}$${salt.toString("base64")}$${derived.toString("base64")}`;
const id = crypto.randomUUID();
const escapedUser = username.replaceAll("'", "''");
const escapedRole = role.replaceAll("'", "''");

console.log(
  `INSERT INTO users (id, username, password_hash, role, is_active, token_version) ` +
    `VALUES ('${id}', '${escapedUser}', '${hash}', '${escapedRole}', 1, 1) ` +
    `ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role, is_active = 1, token_version = users.token_version + 1;`
);
