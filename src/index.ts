export interface Env {
  DB: D1Database;
  SESSION_PEPPER?: string; // optional secret set via `wrangler secret put SESSION_PEPPER`
}

type Role = "admin" | "member";

interface AuthUser {
  id: string;
  username: string;
  role: Role;
  token_version: number;
}

const COOKIE_NAME = "pcbp_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MB

const encoder = new TextEncoder();

function json(data: unknown, status = 200, extraHeaders: HeadersInit = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function hashPassword(password: string): Promise<string> {
  const iterations = 100_000;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return `pbkdf2_sha256$${iterations}$${bytesToBase64(salt)}$${bytesToBase64(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
  const iterations = Number(parts[1]);
  if (!Number.isFinite(iterations) || iterations <= 0 || iterations > 100_000) return false;

  const salt = base64ToBytes(parts[2]);
  const expected = base64ToBytes(parts[3]);
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    expected.length * 8
  );
  return constantTimeEqual(new Uint8Array(bits), expected);
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  if (!cookieHeader) return {};
  return Object.fromEntries(
    cookieHeader
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const eq = part.indexOf("=");
        return eq === -1 ? [part, ""] : [part.slice(0, eq), decodeURIComponent(part.slice(eq + 1))];
      })
  );
}

function buildSessionCookie(token: string, maxAgeSeconds: number): string {
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

async function requireAuth(request: Request, env: Env): Promise<AuthUser | null> {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const rawToken = cookies[COOKIE_NAME];
  if (!rawToken) return null;

  const tokenHash = await sha256Hex(`${rawToken}:${env.SESSION_PEPPER ?? ""}`);
  const now = Math.floor(Date.now() / 1000);

  const row = await env.DB.prepare(
    `SELECT u.id, u.username, u.role, u.token_version, s.token_version AS session_version, s.expires_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND u.is_active = 1`
  )
    .bind(tokenHash)
    .first<{
      id: string;
      username: string;
      role: Role;
      token_version: number;
      session_version: number;
      expires_at: number;
    }>();

  if (!row || row.expires_at <= now || row.session_version !== row.token_version) {
    return null;
  }

  return { id: row.id, username: row.username, role: row.role, token_version: row.token_version };
}

function slugify(input: string): string {
  return input
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
}

const LOGIN_SHELL_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>PaceCoBuildPlot — Sign In</title>
  <style>
    :root {
      --bg: #f6f4ef;
      --surface: #ffffff;
      --surface-subtle: #fbfaf7;
      --ink: #17211d;
      --muted: #5c6862;
      --border: #dfe4de;
      --accent: #1f5c4a;
      --accent-hover: #174739;
      --accent-soft: #eaf2ee;
      --danger: #b42318;
      --danger-soft: #fef3f2;
      --shadow: 0 18px 44px -24px rgba(23, 33, 29, 0.28);
      --radius: 14px;
    }
    * { box-sizing: border-box; }
    body {
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
      background:
        radial-gradient(900px 520px at 12% 8%, rgba(31, 92, 74, 0.08), transparent 60%),
        radial-gradient(760px 480px at 88% 92%, rgba(166, 124, 82, 0.09), transparent 60%),
        var(--bg);
      color: var(--ink);
      -webkit-font-smoothing: antialiased;
    }
    .auth-card {
      width: 100%;
      max-width: 400px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 28px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 22px;
    }
    .brand-mark {
      width: 38px;
      height: 38px;
      border-radius: 10px;
      background: var(--accent-soft);
      border: 1px solid rgba(31, 92, 74, 0.2);
      display: grid;
      place-items: center;
      color: var(--accent);
      flex-shrink: 0;
    }
    .brand-title {
      margin: 0;
      font-size: 18px;
      font-weight: 650;
      letter-spacing: -0.015em;
    }
    .brand-sub {
      margin: 2px 0 0;
      font-size: 12.5px;
      color: var(--muted);
    }
    form {
      display: grid;
      gap: 14px;
    }
    .field {
      display: grid;
      gap: 6px;
    }
    label {
      font-size: 12.5px;
      font-weight: 550;
      color: var(--ink);
    }
    input {
      width: 100%;
      padding: 10.5px 12px;
      font-size: 14px;
      color: var(--ink);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 9px;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
    }
    input:focus {
      background: var(--surface);
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(31, 92, 74, 0.14);
    }
    button[type="submit"] {
      margin-top: 4px;
      padding: 11px 14px;
      font-size: 14px;
      font-weight: 600;
      color: #ffffff;
      background: var(--accent);
      border: 1px solid var(--accent);
      border-radius: 9px;
      cursor: pointer;
      transition: background-color 0.15s ease, transform 0.06s ease;
    }
    button[type="submit"]:hover:not(:disabled) {
      background: var(--accent-hover);
    }
    button[type="submit"]:active:not(:disabled) {
      transform: translateY(1px);
    }
    button[type="submit"]:disabled {
      opacity: 0.65;
      cursor: not-allowed;
    }
    #err {
      min-height: 1.2em;
      font-size: 13px;
      color: var(--danger);
      background: var(--danger-soft);
      border: 1px solid rgba(180, 35, 24, 0.18);
      border-radius: 8px;
      padding: 8px 10px;
      display: none;
    }
    #err.visible {
      display: block;
    }
  </style>
</head>
<body>
  <main class="auth-card">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <rect x="3" y="3" width="18" height="18" rx="2" />
          <path d="M9 3v18M3 9h6M15 9h6M15 15h6" />
        </svg>
      </div>
      <div>
        <h1 class="brand-title">PaceCoBuildPlot</h1>
        <p class="brand-sub">Workspace sign in</p>
      </div>
    </div>
    <form id="loginForm">
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" placeholder="Enter username" required />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Enter password" required />
      </div>
      <button type="submit">Sign In</button>
      <div id="err" role="alert" aria-live="polite"></div>
    </form>
  </main>
  <script>
    document.getElementById("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const errEl = document.getElementById("err");
      errEl.textContent = "";
      errEl.classList.remove("visible");
      btn.disabled = true;
      const fd = new FormData(form);
      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }),
        });
        if (res.ok) {
          location.replace("/modules");
        } else {
          errEl.textContent = "Invalid credentials.";
          errEl.classList.add("visible");
        }
      } finally {
        btn.disabled = false;
      }
    });
  </script>
</body>
</html>`;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    // 1. Blank sign-in home page (no module links or bundles leaked pre-auth)
    if (request.method === "GET" && pathname === "/") {
      return new Response(LOGIN_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Frame-Options": "DENY",
        },
      });
    }

    // 2. Login
    if (request.method === "POST" && pathname === "/api/auth/login") {
      const body = await request.json<{ username?: string; password?: string }>().catch(() => ({}));
      const username = (body.username ?? "").trim();
      const password = body.password ?? "";
      if (!username || !password) return json({ error: "Invalid credentials" }, 401);

      const user = await env.DB.prepare(
        "SELECT id, username, password_hash, role, is_active, token_version FROM users WHERE username = ?"
      )
        .bind(username)
        .first<{
          id: string;
          username: string;
          password_hash: string;
          role: Role;
          is_active: number;
          token_version: number;
        }>();

      if (!user || user.is_active !== 1 || !(await verifyPassword(password, user.password_hash))) {
        return json({ error: "Invalid credentials" }, 401);
      }
  
      const rawToken = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
      const tokenHash = await sha256Hex(`${rawToken}:${env.SESSION_PEPPER ?? ""}`);
      const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;

      await env.DB.prepare(
        "INSERT INTO sessions (token_hash, user_id, token_version, expires_at) VALUES (?, ?, ?, ?)"
      )
        .bind(tokenHash, user.id, user.token_version, expiresAt)
        .run();

      return json(
        { username: user.username, role: user.role },
        200,
        { "Set-Cookie": buildSessionCookie(rawToken, SESSION_TTL_SECONDS) }
      );
    }

    // 3. Logout
    if (request.method === "POST" && pathname === "/api/auth/logout") {
      const cookies = parseCookies(request.headers.get("Cookie"));
      const rawToken = cookies[COOKIE_NAME];
      if (rawToken) {
        const tokenHash = await sha256Hex(`${rawToken}:${env.SESSION_PEPPER ?? ""}`);
        await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
      }
      return json({ ok: true }, 200, { "Set-Cookie": buildSessionCookie("", 0) });
    }

    // Auth gate for all remaining routes
    const authUser = await requireAuth(request, env);
    if (!authUser) {
      if (pathname.startsWith("/api/")) return json({ error: "Unauthorized" }, 401);
      return Response.redirect(new URL("/", url.origin).toString(), 302);
    }

    // 4. Modules metadata list (clickable list endpoint)
    if (request.method === "GET" && pathname === "/api/modules") {
      const rows = await env.DB.prepare(
        "SELECT id, slug, title, updated_at FROM modules ORDER BY title ASC"
      ).all<{ id: string; slug: string; title: string; updated_at: string }>();

      return json({ role: authUser.role, modules: rows.results });
    }

    // 5. Gated HTML module content endpoint (never cached in browser)
    const contentMatch = pathname.match(/^\/api\/modules\/([a-zA-Z0-9_-]+)\/content$/);
    if (request.method === "GET" && contentMatch) {
      const idOrSlug = contentMatch[1];
      const mod = await env.DB.prepare(
        "SELECT title, html_content FROM modules WHERE id = ? OR slug = ? LIMIT 1"
      )
        .bind(idOrSlug, idOrSlug)
        .first<{ title: string; html_content: string }>();

      if (!mod) return json({ error: "Module not found" }, 404);

      return new Response(mod.html_content, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate, private",
          "Pragma": "no-cache",
          "X-Content-Type-Options": "nosniff",
          // Sandbox uploaded module scripts from accessing parent session cookies
          "Content-Security-Policy": "default-src 'self' 'unsafe-inline' data: blob:; frame-ancestors 'self';",
        },
      });
    }

    // 6. Admin-only HTML module upload route
    if (request.method === "POST" && pathname === "/api/modules") {
      if (authUser.role !== "admin") {
        return json({ error: "Forbidden: admin role required" }, 403);
      }

      const contentType = request.headers.get("Content-Type") ?? "";
      let title = "";
      let slug = "";
      let htmlContent = "";

      if (contentType.includes("multipart/form-data")) {
        const form = await request.formData();
        const file = form.get("file");
        title = String(form.get("title") ?? "").trim();
        slug = slugify(String(form.get("slug") ?? title));
        if (!(file instanceof File)) return json({ error: "HTML file is required" }, 400);
        if (!file.name.toLowerCase().endsWith(".html") && file.type !== "text/html") {
          return json({ error: "Only .html files are allowed" }, 400);
        }
        if (file.size > MAX_HTML_BYTES) return json({ error: "File exceeds 2 MB limit" }, 413);
        htmlContent = await file.text();
        if (!title) title = file.name.replace(/\.html$/i, "");
      } else {
        const body = await request.json<{ title?: string; slug?: string; html?: string }>().catch(() => ({}));
        title = (body.title ?? "").trim();
        slug = slugify(body.slug ?? title);
        htmlContent = body.html ?? "";
      }

      if (!title || !slug || !htmlContent.trim()) {
        return json({ error: "title and non-empty html are required" }, 400);
      }
      if (encoder.encode(htmlContent).byteLength > MAX_HTML_BYTES) {
        return json({ error: "HTML exceeds 2 MB limit" }, 413);
      }

      const id = crypto.randomUUID();
      await env.DB.prepare(
        `INSERT INTO modules (id, slug, title, html_content, uploaded_by, updated_at)
         VALUES (?, ?, ?, ?, ?, datetime('now'))
         ON CONFLICT(slug) DO UPDATE SET
           title = excluded.title,
           html_content = excluded.html_content,
           uploaded_by = excluded.uploaded_by,
           updated_at = datetime('now')`
      )
        .bind(id, slug, title, htmlContent, authUser.id)
        .run();

      return json({ ok: true, slug, title }, 201);
    }

    // 7. Authenticated Modules page shell (viewer uses sandboxed iframe fetching /api/modules/:id/content)
    if (request.method === "GET" && (pathname === "/modules" || pathname === "/viewer")) {
      const isAdmin = authUser.role === "admin";
      const page = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>PaceCoBuildPlot — Modules</title>
  <style>
    :root {
      --bg: #f6f4ef;
      --surface: #ffffff;
      --surface-subtle: #fbfaf7;
      --ink: #17211d;
      --muted: #5c6862;
      --border: #dfe4de;
      --accent: #1f5c4a;
      --accent-hover: #174739;
      --accent-soft: #eaf2ee;
      --danger: #b42318;
      --radius: 10px;
    }
    * { box-sizing: border-box; }
    body {
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      margin: 0;
      display: grid;
      grid-template-columns: 300px 1fr;
      height: 100vh;
      background: var(--bg);
      color: var(--ink);
      -webkit-font-smoothing: antialiased;
      transition: grid-template-columns 0.18s ease;
    }
    body.sidebar-collapsed {
      grid-template-columns: 0px 1fr;
    }
    aside {
      background: var(--surface);
      border-right: 1px solid var(--border);
      padding: 18px 16px;
      overflow: auto;
      display: flex;
      flex-direction: column;
      gap: 14px;
      min-width: 0;
    }
    body.sidebar-collapsed aside {
      padding: 0;
      border-right: 0;
      overflow: hidden;
    }
    .aside-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .brand-mark {
      width: 30px;
      height: 30px;
      border-radius: 8px;
      background: var(--accent-soft);
      color: var(--accent);
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }
    h2 {
      margin: 0;
      font-size: 15px;
      font-weight: 650;
      letter-spacing: -0.01em;
    }
    .section-label {
      font-size: 11px;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }
    .modules-section {
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--surface-subtle);
      overflow: hidden;
    }
    .modules-toggle {
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px 12px;
      background: transparent;
      border: 0;
      cursor: pointer;
      color: var(--ink);
      text-align: left;
    }
    .modules-toggle:hover {
      background: rgba(23, 33, 29, 0.03);
    }
    .modules-caret {
      font-size: 12px;
      color: var(--muted);
      transition: transform 0.16s ease;
    }
    .modules-section.collapsed .modules-caret {
      transform: rotate(-90deg);
    }
    .modules-body {
      padding: 0 8px 8px;
    }
    .modules-section.collapsed .modules-body {
      display: none;
    }
    #list {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    button.mod {
      display: flex;
      align-items: center;
      justify-content: space-between;
      width: 100%;
      text-align: left;
      padding: 9px 11px;
      font-size: 13.5px;
      font-weight: 500;
      color: var(--ink);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      cursor: pointer;
      transition: background-color 0.14s ease, border-color 0.14s ease, color 0.14s ease;
    }
    button.mod:hover {
      background: var(--surface-subtle);
      border-color: rgba(31, 92, 74, 0.3);
    }
    button.mod.active {
      background: var(--accent-soft);
      border-color: rgba(31, 92, 74, 0.35);
      color: var(--accent);
      font-weight: 600;
    }
    .empty-state {
      font-size: 12.5px;
      color: var(--muted);
      padding: 10px;
      border: 1px dashed var(--border);
      border-radius: 8px;
      text-align: center;
      background: var(--surface);
    }
    .divider {
      border: 0;
      border-top: 1px solid var(--border);
      margin: 2px 0;
    }
    #uploadForm {
      display: grid;
      gap: 8px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 12px;
    }
    #uploadForm input[name="title"] {
      width: 100%;
      padding: 8px 10px;
      font-size: 13px;
      color: var(--ink);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 7px;
      outline: none;
    }
    #uploadForm input[name="title"]:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(31, 92, 74, 0.12);
    }
    #uploadForm input[type="file"] {
      width: 100%;
      font-size: 12px;
      color: var(--muted);
    }
    #uploadForm button[type="submit"] {
      width: 100%;
      padding: 8.5px 12px;
      font-size: 13px;
      font-weight: 600;
      color: #ffffff;
      background: var(--accent);
      border: 1px solid var(--accent);
      border-radius: 7px;
      cursor: pointer;
      transition: background-color 0.14s ease;
    }
    #uploadForm button[type="submit"]:hover {
      background: var(--accent-hover);
    }
    .aside-footer {
      margin-top: auto;
      padding-top: 8px;
    }
    #logoutBtn {
      width: 100%;
      padding: 9px 12px;
      font-size: 13px;
      font-weight: 550;
      color: var(--ink);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      cursor: pointer;
      transition: background-color 0.14s ease, border-color 0.14s ease, color 0.14s ease;
    }
    #logoutBtn:hover {
      border-color: rgba(180, 35, 24, 0.35);
      color: var(--danger);
      background: #fef3f2;
    }
    main {
      display: flex;
      flex-direction: column;
      min-width: 0;
      background: var(--bg);
    }
    .viewer-bar {
      min-height: 48px;
      padding: 6px 18px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-shrink: 0;
    }
    .viewer-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .sidebar-toggle {
      padding: 5px 9px;
      font-size: 12px;
      font-weight: 600;
      color: var(--ink);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 7px;
      cursor: pointer;
      flex-shrink: 0;
    }
    .sidebar-toggle:hover {
      border-color: var(--accent);
      color: var(--accent);
    }
    .viewer-title {
      font-size: 13.5px;
      font-weight: 600;
      color: var(--ink);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .viewer-right {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }
    .user-chip {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12.5px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 4px 10px;
    }
    .user-name {
      color: var(--ink);
      font-weight: 600;
      white-space: nowrap;
    }
    .role-badge {
      font-size: 10.5px;
      font-weight: 650;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--accent);
      background: var(--accent-soft);
      padding: 2px 7px;
      border-radius: 999px;
    }
    .viewer-hint {
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
    }
    .frame-wrap {
      position: relative;
      flex: 1;
      min-height: 0;
      padding: 14px;
    }
    iframe {
      border: 1px solid var(--border);
      border-radius: var(--radius);
      width: 100%;
      height: 100%;
      background: var(--surface);
      box-shadow: 0 6px 20px -14px rgba(23, 33, 29, 0.18);
    }
    @media (max-width: 820px) {
      body,
      body.sidebar-collapsed {
        grid-template-columns: 1fr;
        grid-template-rows: auto 1fr;
      }
      aside {
        max-height: 46vh;
        border-right: 0;
        border-bottom: 1px solid var(--border);
      }
      body.sidebar-collapsed aside {
        max-height: 0;
        padding: 0;
        border-bottom: 0;
      }
      .viewer-hint {
        display: none;
      }
    }
  </style>
</head>
<body>
  <aside>
    <div class="aside-header">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <rect x="3" y="3" width="18" height="18" rx="2" />
            <path d="M9 3v18M3 9h6" />
          </svg>
        </div>
        <h2>PaceCoBuildPlot</h2>
      </div>
    </div>
    <div class="modules-section" id="modulesSection">
      <button type="button" class="modules-toggle" id="modulesToggle" aria-expanded="true" aria-controls="modulesBody">
        <span class="section-label">Modules</span>
        <span class="modules-caret" aria-hidden="true">▾</span>
      </button>
      <div class="modules-body" id="modulesBody">
        <div id="list"></div>
      </div>
    </div>
    ${isAdmin ? `
      <hr class="divider" />
      <form id="uploadForm">
        <div class="section-label">Upload Module</div>
        <input name="title" placeholder="Module title" required />
        <input type="file" name="file" accept=".html,text/html" required />
        <button type="submit">Upload HTML</button>
      </form>` : ""}
    <div class="aside-footer">
      <button id="logoutBtn">Sign Out</button>
    </div>
  </aside>
  <main>
    <div class="viewer-bar">
      <div class="viewer-left">
        <button type="button" class="sidebar-toggle" id="sidebarToggle" aria-expanded="true" title="Toggle sidebar">☰</button>
        <div class="viewer-title" id="activeTitle">Select a module to inspect</div>
      </div>
      <div class="viewer-right">
        <div class="viewer-hint">Sandboxed preview</div>
        <div class="user-chip">
          <span class="user-name">${authUser.username}</span>
          <span class="role-badge">${authUser.role}</span>
        </div>
      </div>
    </div>
    <div class="frame-wrap">
      <iframe id="viewer" sandbox="allow-scripts" referrerpolicy="no-referrer"></iframe>
    </div>
  </main>
  <script>
    let activeSlug = null;

    const modulesSection = document.getElementById("modulesSection");
    const modulesToggle = document.getElementById("modulesToggle");
    modulesToggle.addEventListener("click", () => {
      const collapsed = modulesSection.classList.toggle("collapsed");
      modulesToggle.setAttribute("aria-expanded", String(!collapsed));
    });

    const sidebarToggle = document.getElementById("sidebarToggle");
    sidebarToggle.addEventListener("click", () => {
      const collapsed = document.body.classList.toggle("sidebar-collapsed");
      sidebarToggle.setAttribute("aria-expanded", String(!collapsed));
    });

    async function loadModules() {
      const res = await fetch("/api/modules", { cache: "no-store" });
      if (!res.ok) return location.replace("/");
      const { modules } = await res.json();
      const list = document.getElementById("list");
      list.innerHTML = "";
      if (!modules || modules.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "No modules uploaded yet.";
        list.appendChild(empty);
        return;
      }
      for (const m of modules) {
        const btn = document.createElement("button");
        btn.className = "mod" + (m.slug === activeSlug ? " active" : "");
        btn.textContent = m.title;
        btn.onclick = async () => {
          const r = await fetch("/api/modules/" + encodeURIComponent(m.slug) + "/content", { cache: "no-store" });
          if (!r.ok) return;
          const html = await r.text();
          const blob = new Blob([html], { type: "text/html" });
          const url = URL.createObjectURL(blob);
          const iframe = document.getElementById("viewer");
          iframe.src = url;
          activeSlug = m.slug;
          document.getElementById("activeTitle").textContent = m.title;
          for (const el of list.querySelectorAll("button.mod")) {
            el.classList.toggle("active", el === btn);
          }
          setTimeout(() => URL.revokeObjectURL(url), 5000);
        };
        list.appendChild(btn);
      }
    }
    document.getElementById("uploadForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget);
      const res = await fetch("/api/modules", { method: "POST", body: fd });
      if (res.ok) { e.currentTarget.reset(); loadModules(); }
      else alert("Upload failed");
    });
    document.getElementById("logoutBtn").onclick = async () => {
      await fetch("/api/auth/logout", { method: "POST" });
      location.replace("/");
    };
    loadModules();
  </script>
</body>
</html>`;
      return new Response(page, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Frame-Options": "SAMEORIGIN",
        },
      });
    }

    return json({ error: "Not found" }, 404);
  },
};
