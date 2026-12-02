/**
 * Mühür Self-Hosted Sync Server for Cloudflare Workers + D1 (SQLite).
 * Byte-compatible with `server-rust` (/v1/*). Stores ONLY client-side E2EE envelopes.
 */

const VALID_HEX32 = /^[0-9a-f]{32}$/;
const VALID_HEX16 = /^[0-9a-f]{16}$/;
const VALID_TOKEN = /^[A-Za-z0-9_-]{43}$/;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function empty(status) {
  return new Response(null, { status });
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function base64UrlNoPad(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomSecret43() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64UrlNoPad(bytes);
}

async function sha256Hex(str) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return bytesToHex(digest);
}

async function devicePublicId(tokenHashHex) {
  const digest = await sha256Hex(`parola-sync/device-id/v1:${tokenHashHex}`);
  return digest.slice(0, 16);
}

async function extractTokenHash(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const raw = auth.slice(7);
  if (!VALID_TOKEN.test(raw)) return null;
  return sha256Hex(raw);
}

async function authorize(db, tokenHash) {
  if (!tokenHash) return false;
  const row = await db
    .prepare("SELECT active FROM devices WHERE token = ? AND active = 1")
    .bind(tokenHash)
    .first();
  if (!row) return false;
  await db
    .prepare("UPDATE devices SET last_seen_at = ? WHERE token = ?")
    .bind(nowSec(), tokenHash)
    .run();
  return true;
}

async function createDevice(db, name = "") {
  const raw = randomSecret43();
  const h = await sha256Hex(raw);
  const pubId = await devicePublicId(h);
  const ts = nowSec();
  const cleanName = String(name || "").trim().slice(0, 64);
  await db
    .prepare(
      "INSERT INTO devices (token, active, id, name, created_at, last_seen_at) VALUES (?, 1, ?, ?, ?, ?)"
    )
    .bind(h, pubId, cleanName, ts, ts)
    .run();
  return raw;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const db = env.DB;

    if (method === "GET" && path === "/health") {
      return empty(204);
    }

    // One-time first-device bootstrap (returns 409 once any device exists)
    if (method === "POST" && path === "/v1/bootstrap") {
      if (env.BOOTSTRAP_SECRET) {
        const provided = request.headers.get("X-Bootstrap-Secret") || "";
        if (provided !== env.BOOTSTRAP_SECRET) return empty(401);
      }
      const existing = await db.prepare("SELECT 1 AS ok FROM devices LIMIT 1").first();
      if (existing) return empty(409);
      const token = await createDevice(db, "bootstrap");
      return json({ token }, 200);
    }

    if (method === "POST" && path === "/v1/pair") {
      const creator = await extractTokenHash(request);
      if (!(await authorize(db, creator))) return empty(401);
      const code = randomSecret43();
      const codeHash = await sha256Hex(code);
      const ts = nowSec();
      await db
        .prepare("DELETE FROM pairing WHERE expires <= ? OR creator = ?")
        .bind(ts, creator)
        .run();
      await db
        .prepare("INSERT INTO pairing (code, creator, expires) VALUES (?, ?, ?)")
        .bind(codeHash, creator, ts + 300)
        .run();
      return json({ code });
    }

    if (method === "POST" && path === "/v1/join") {
      const body = await readJson(request);
      if (!body || !VALID_TOKEN.test(String(body.code || ""))) return empty(401);
      const codeHash = await sha256Hex(body.code);
      const row = await db
        .prepare("SELECT creator FROM pairing WHERE code = ? AND expires > ?")
        .bind(codeHash, nowSec())
        .first();
      if (!row) return empty(401);
      if (!(await authorize(db, row.creator))) return empty(401);
      await db.prepare("DELETE FROM pairing WHERE code = ?").bind(codeHash).run();
      const token = await createDevice(db, body.name || "");
      return json({ token });
    }

    if (method === "POST" && path === "/v1/revoke-self") {
      const tok = await extractTokenHash(request);
      if (!(await authorize(db, tok))) return empty(401);
      await db.prepare("UPDATE devices SET active = 0 WHERE token = ?").bind(tok).run();
      await db.prepare("DELETE FROM pairing WHERE creator = ?").bind(tok).run();
      return empty(204);
    }

    if (method === "GET" && path === "/v1/devices") {
      const tok = await extractTokenHash(request);
      if (!(await authorize(db, tok))) return empty(401);
      const curId = await devicePublicId(tok);
      const { results } = await db
        .prepare(
          "SELECT id, name, active, created_at, last_seen_at FROM devices ORDER BY active DESC, last_seen_at DESC"
        )
        .all();
      const out = (results || []).map((r) => ({
        id: r.id,
        name: r.name,
        active: Boolean(r.active),
        created_at: r.created_at,
        last_seen_at: r.last_seen_at,
        is_current: r.id === curId,
      }));
      return json(out);
    }

    if (method === "POST" && path === "/v1/devices/revoke") {
      const tok = await extractTokenHash(request);
      if (!(await authorize(db, tok))) return empty(401);
      const body = await readJson(request);
      const targetId = String(body?.id || "").trim().toLowerCase();
      if (!VALID_HEX16.test(targetId)) return empty(400);
      const row = await db
        .prepare("SELECT token FROM devices WHERE id = ?")
        .bind(targetId)
        .first();
      if (!row) return empty(404);
      await db.prepare("UPDATE devices SET active = 0 WHERE token = ?").bind(row.token).run();
      await db.prepare("DELETE FROM pairing WHERE creator = ?").bind(row.token).run();
      return empty(204);
    }

    if (method === "POST" && path === "/v1/append") {
      const tok = await extractTokenHash(request);
      if (!(await authorize(db, tok))) return empty(401);
      const body = await readJson(request);
      if (!body) return empty(400);
      const record = String(body.record || "");
      const revision = String(body.revision || "");
      const envelope = String(body.envelope || "");
      if (!VALID_HEX32.test(record) || !VALID_HEX32.test(revision)) return empty(400);
      if (envelope.length < 36 || envelope.length > 90000) return empty(400);

      const existing = await db
        .prepare("SELECT seq, record, envelope FROM revisions WHERE revision = ?")
        .bind(revision)
        .first();
      if (existing) {
        if (existing.record !== record || existing.envelope !== envelope) {
          return empty(409);
        }
        return json({ seq: existing.seq });
      }
      const res = await db
        .prepare("INSERT INTO revisions (revision, record, envelope) VALUES (?, ?, ?)")
        .bind(revision, record, envelope)
        .run();
      return json({ seq: res.meta.last_row_id });
    }

    if (method === "POST" && path === "/v1/pull") {
      const tok = await extractTokenHash(request);
      if (!(await authorize(db, tok))) return empty(401);
      const body = await readJson(request);
      const after = Number(body?.after);
      if (!Number.isInteger(after) || after < 0) return empty(400);
      const { results } = await db
        .prepare(
          "SELECT seq, record, revision, envelope FROM revisions WHERE seq > ? ORDER BY seq ASC LIMIT 16"
        )
        .bind(after)
        .all();
      return json(results || []);
    }

    return empty(404);
  },
};
