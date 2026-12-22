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
  <title>PaceCoBuildPlot</title>
  <style>
    body { font-family: system-ui, sans-serif; display: grid; place-items: center; min-height: 100vh; margin: 0; background: #fff; color: #111; }
    form { width: 100%; max-width: 340px; display: grid; gap: 12px; padding: 24px; border: 1px solid #e5e7eb; border-radius: 8px; }
    input, button { padding: 10px 12px; font-size: 14px; }
    button { cursor: pointer; }
    #err { color: #b91c1c; min-height: 1.2em; font-size: 13px; }
  </style>
</head>
<body>
  <form id="loginForm">
    <h1 style="margin:0;font-size:18px;">PaceCoBuildPlot</h1>
    <input name="username" autocomplete="username" placeholder="Username" required />
    <input name="password" type="password" autocomplete="current-password" placeholder="Password" required />
    <button type="submit">Sign In</button>
    <div id="err"></div>
  </form>
  <script>
    document.getElementById("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget);
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }),
      });
      if (res.ok) {
        location.replace("/modules");
      } else {
        document.getElementById("err").textContent = "Invalid credentials.";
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
      if (!user || user.is_active !== 1) {
        console.warn("login failed: missing or inactive user", { username });
        return json({ error: "Invalid credentials" }, 401);
      }
      console.log("user" + user);
      console.log("hash " + user.password_hash + " verify " + await verifyPassword(password, user.password_hash))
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
  <title>PaceCoBuildPlot — Modules</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 0; display: grid; grid-template-columns: 280px 1fr; height: 100vh; }
    aside { border-right: 1px solid #e5e7eb; padding: 16px; overflow: auto; }
    main { display: flex; flex-direction: column; }
    iframe { flex: 1; border: 0; width: 100%; }
    button.mod { display: block; width: 100%; text-align: left; padding: 8px; margin: 4px 0; cursor: pointer; }
  </style>
</head>
<body>
  <aside>
    <h2 style="margin:0 0 8px;">Modules</h2>
    <div style="font-size:12px;color:#555;margin-bottom:12px;">${authUser.username} (${authUser.role})</div>
    <div id="list"></div>
    ${isAdmin ? `
      <hr style="margin:16px 0;" />
      <form id="uploadForm">
        <input name="title" placeholder="Module title" required style="width:100%;margin-bottom:6px;" />
        <input type="file" name="file" accept=".html,text/html" required style="width:100%;margin-bottom:6px;" />
        <button type="submit" style="width:100%;">Upload HTML</button>
      </form>` : ""}
    <button id="logoutBtn" style="margin-top:16px;width:100%;">Sign Out</button>
  </aside>
  <main>
    <iframe id="viewer" sandbox="allow-scripts" referrerpolicy="no-referrer"></iframe>
  </main>
  <script>
    async function loadModules() {
      const res = await fetch("/api/modules", { cache: "no-store" });
      if (!res.ok) return location.replace("/");
      const { modules } = await res.json();
      const list = document.getElementById("list");
      list.innerHTML = "";
      for (const m of modules) {
        const btn = document.createElement("button");
        btn.className = "mod";
        btn.textContent = m.title;
        btn.onclick = async () => {
          const r = await fetch("/api/modules/" + encodeURIComponent(m.slug) + "/content", { cache: "no-store" });
          if (!r.ok) return;
          const html = await r.text();
          const blob = new Blob([html], { type: "text/html" });
          const url = URL.createObjectURL(blob);
          const iframe = document.getElementById("viewer");
          iframe.src = url;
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
