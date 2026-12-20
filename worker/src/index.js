const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin || origin !== env.ALLOWED_ORIGIN) return null;

  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin",
  };
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  return base64url(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
}

async function createToken(secret) {
  const payload = base64url(new TextEncoder().encode(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + 8 * 60 * 60,
  })));
  return `${payload}.${await sign(payload, secret)}`;
}

async function verifyToken(token, secret) {
  if (!token || !secret) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return false;
    const payload = JSON.parse(new TextDecoder().decode(decodeBase64url(parts[0])));
    return Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

async function passwordMatches(input, expected) {
  if (!input || !expected) return false;
  const encoder = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(input)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  const x = new Uint8Array(a);
  const y = new Uint8Array(b);
  let difference = 0;
  for (let i = 0; i < x.length; i++) difference |= x[i] ^ y[i];
  return difference === 0;
}

async function readBody(request, maxBytes = 16 * 1024) {
  try {
    const length = Number(request.headers.get("Content-Length") || 0);
    if (length > maxBytes) return null;

    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > maxBytes) return null;

    const body = JSON.parse(raw);
    return body && typeof body === "object" && !Array.isArray(body)
      ? body
      : null;
  } catch {
    return null;
  }
}

function clean(value, max = 1000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function requireAdmin(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";
  return verifyToken(token, env.SESSION_SECRET);
}

async function getLoginIpHash(request, secret) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const digest = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(ip)
  );
  return base64url(digest);
}

async function checkLoginLimit(request, env) {
  const ipHash = await getLoginIpHash(request, env.SESSION_SECRET);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "SELECT attempts, window_start, blocked_until FROM admin_login_attempts WHERE ip_hash = ?"
  ).bind(ipHash).first();

  if (row?.blocked_until > now) {
    return { blocked: true, retryAfter: row.blocked_until - now, ipHash };
  }

  if (!row || now - row.window_start >= 900 || row.blocked_until > 0) {
    await env.DB.prepare(
      "INSERT INTO admin_login_attempts (ip_hash, attempts, window_start, blocked_until) VALUES (?, 0, ?, 0) ON CONFLICT(ip_hash) DO UPDATE SET attempts = 0, window_start = excluded.window_start, blocked_until = 0"
    ).bind(ipHash, now).run();
  }

  return { blocked: false, ipHash };
}

async function recordFailedLogin(env, ipHash) {
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    "INSERT INTO admin_login_attempts (ip_hash, attempts, window_start, blocked_until) VALUES (?, 1, ?, 0) ON CONFLICT(ip_hash) DO UPDATE SET attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END, window_start = CASE WHEN window_start <= ? THEN excluded.window_start ELSE window_start END, blocked_until = CASE WHEN (CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END) >= 5 THEN ? ELSE 0 END"
  ).bind(ipHash, now, now - 900, now - 900, now - 900, now + 900).run();
}

async function clearFailedLogins(env, ipHash) {
  await env.DB.prepare(
    "DELETE FROM admin_login_attempts WHERE ip_hash = ?"
  ).bind(ipHash).run();
}

async function handle(request, env) {
  const originHeaders = corsHeaders(request, env);
  if (!originHeaders) return json({ error: "Origin tidak diizinkan." }, 403);

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: originHeaders });
  }

  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "GET" && path === "/api/health") {
    return json({ ok: true, service: "tpa-almuhajirin-api" }, 200, originHeaders);
  }

  if (request.method === "POST" && path === "/api/register") {
    const body = await readBody(request);
    if (!body) return json({ error: "Format data tidak valid." }, 400, originHeaders);

    const name = clean(body.name, 120);
    const contact = clean(body.contact, 60);
    const program = clean(body.program, 120);
    const message = clean(body.message, 2000);

    if (!name || !contact || !program) {
      return json({ error: "Nama, kontak, dan program wajib diisi." }, 400, originHeaders);
    }

    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO registrations (id, name, contact, program, message, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'Baru', ?)`
    ).bind(id, name, contact, program, message, createdAt).run();

    return json({ ok: true, message: "Pendaftaran berhasil diterima." }, 201, originHeaders);
  }

  if (request.method === "POST" && path === "/api/message") {
    const body = await readBody(request);
    if (!body) return json({ error: "Format data tidak valid." }, 400, originHeaders);

    const name = clean(body.name, 120);
    const contact = clean(body.contact, 60);
    const message = clean(body.message, 2000);

    if (!name || !contact || !message) {
      return json({ error: "Nama, kontak, dan pesan wajib diisi." }, 400, originHeaders);
    }

    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    await env.DB.prepare(
      `INSERT INTO messages (id, name, contact, message, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(id, name, contact, message, createdAt).run();

    return json({ ok: true, message: "Pesan berhasil diterima." }, 201, originHeaders);
  }

  if (request.method === "POST" && path === "/api/admin/login") {
    const body = await readBody(request);
    if (!body || typeof body.password !== "string") {
      return json({ error: "Password wajib diisi." }, 400, originHeaders);
    }

    if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
      return json({ error: "Konfigurasi keamanan server belum lengkap." }, 503, originHeaders);
    }

    const loginLimit = await checkLoginLimit(request, env);

    if (loginLimit.blocked) {
      return json({
        error: "Terlalu banyak percobaan login. Coba lagi dalam 15 menit.",
        retryAfter: loginLimit.retryAfter
      }, 429, {
        ...originHeaders,
        "Retry-After": String(loginLimit.retryAfter)
      });
    }

    if (!(await passwordMatches(body.password, env.ADMIN_PASSWORD))) {
      await recordFailedLogin(env, loginLimit.ipHash);
      return json({ error: "Password admin salah." }, 401, originHeaders);
    }

    await clearFailedLogins(env, loginLimit.ipHash);

    const token = await createToken(env.SESSION_SECRET);
    return json({ ok: true, token, expiresIn: 28800 }, 200, originHeaders);
  }

  if (request.method === "GET" && path === "/api/site/content") {
    const result = await env.DB.prepare(
      "SELECT section, data_json, updated_at FROM site_content ORDER BY section"
    ).all();

    const content = {};
    for (const row of result.results || []) {
      try {
        content[row.section] = JSON.parse(row.data_json);
      } catch {
        return json({ error: "Data konten server tidak valid." }, 500, originHeaders);
      }
    }

    return json({ ok: true, content }, 200, originHeaders);
  }

  if (path.startsWith("/api/admin/")) {
    if (!(await requireAdmin(request, env))) {
      return json({ error: "Sesi admin tidak valid atau sudah berakhir." }, 401, originHeaders);
    }

    const contentMatch = path.match(/^\/api\/admin\/content\/([a-z]+)$/);
    const allowedSections = new Set([
      "settings", "schedules", "teachers", "programs",
      "gallery", "achievements", "news", "curriculum"
    ]);

    if (contentMatch && request.method === "POST") {
      const section = contentMatch[1];
      if (!allowedSections.has(section)) {
        return json({ error: "Bagian konten tidak diizinkan." }, 400, originHeaders);
      }

      const body = await readBody(request, 1_400_000);
      if (!body || !Object.prototype.hasOwnProperty.call(body, "data")) {
        return json({ error: "Data tidak valid atau melebihi batas 1,4 MB." }, 400, originHeaders);
      }
      if (!body.data || typeof body.data !== "object") {
        return json({ error: "Format bagian konten tidak valid." }, 400, originHeaders);
      }

      const dataJson = JSON.stringify(body.data);
      if (new TextEncoder().encode(dataJson).byteLength > 1_350_000) {
        return json({ error: "Ukuran bagian konten melebihi batas aman 1,35 MB." }, 413, originHeaders);
      }

      const result = await env.DB.prepare(
        "INSERT OR IGNORE INTO site_content (section, data_json, updated_at) VALUES (?, ?, ?)"
      ).bind(section, dataJson, Math.floor(Date.now() / 1000)).run();

      return json({ ok: true, section, imported: Number(result.meta?.changes || 0) > 0 }, 200, originHeaders);
    }

    if (contentMatch && request.method === "PUT") {
      const section = contentMatch[1];
      if (!allowedSections.has(section)) {
        return json({ error: "Bagian konten tidak diizinkan." }, 400, originHeaders);
      }

      const body = await readBody(request, 1_400_000);
      if (!body || !Object.prototype.hasOwnProperty.call(body, "data")) {
        return json({ error: "Data tidak valid atau melebihi batas 1,4 MB." }, 400, originHeaders);
      }

      if (!body.data || typeof body.data !== "object") {
        return json({ error: "Format bagian konten tidak valid." }, 400, originHeaders);
      }

      const dataJson = JSON.stringify(body.data);
      if (new TextEncoder().encode(dataJson).byteLength > 1_400_000) {
        return json({ error: "Ukuran bagian konten melebihi batas 1,4 MB." }, 413, originHeaders);
      }

      await env.DB.prepare(
        "INSERT INTO site_content (section, data_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(section) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at"
      ).bind(section, dataJson, Math.floor(Date.now() / 1000)).run();

      return json({ ok: true, section }, 200, originHeaders);
    }

    if (request.method === "GET" && path === "/api/admin/registrations") {
      const result = await env.DB.prepare(
        `SELECT id, name, contact, program, message, status, created_at
         FROM registrations ORDER BY created_at DESC LIMIT 1000`
      ).all();
      return json({ ok: true, data: result.results || [] }, 200, originHeaders);
    }

    if (request.method === "GET" && path === "/api/admin/messages") {
      const result = await env.DB.prepare(
        `SELECT id, name, contact, message, created_at
         FROM messages ORDER BY created_at DESC LIMIT 1000`
      ).all();
      return json({ ok: true, data: result.results || [] }, 200, originHeaders);
    }

    const registrationMatch = path.match(/^\/api\/admin\/registrations\/([a-f0-9-]+)$/i);
    if (registrationMatch && request.method === "PATCH") {
      const body = await readBody(request);
      const status = clean(body?.status, 30);
      if (!["Baru", "Diproses", "Diterima", "Ditolak"].includes(status)) {
        return json({ error: "Status tidak valid." }, 400, originHeaders);
      }
      const result = await env.DB.prepare(
        "UPDATE registrations SET status = ? WHERE id = ?"
      ).bind(status, registrationMatch[1]).run();
      if (!result.meta?.changes) {
        return json({ error: "Data pendaftar tidak ditemukan." }, 404, originHeaders);
      }
      return json({ ok: true }, 200, originHeaders);
    }

    if (registrationMatch && request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM registrations WHERE id = ?")
        .bind(registrationMatch[1]).run();
      return json({ ok: true }, 200, originHeaders);
    }

    const messageMatch = path.match(/^\/api\/admin\/messages\/([a-f0-9-]+)$/i);
    if (messageMatch && request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM messages WHERE id = ?")
        .bind(messageMatch[1]).run();
      return json({ ok: true }, 200, originHeaders);
    }

    return json({ error: "Endpoint admin tidak ditemukan." }, 404, originHeaders);
  }

  return json({ error: "Endpoint tidak ditemukan." }, 404, originHeaders);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.error("API error:", error);
      const headers = corsHeaders(request, env) || {};
      return json({ error: "Terjadi kesalahan server." }, 500, headers);
    }
  },
};
