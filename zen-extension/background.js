const api = globalThis.browser ?? globalThis.chrome;
const BRIDGE = "http://127.0.0.1:8733";

// Short-lived in-memory pending saves keyed by tabId (never persisted to disk).
const pendingSaves = new Map();
const PENDING_TTL_MS = 90_000;

function parseHttpsOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

function generateStrongPassword(length = 20) {
  const len = Math.max(12, Math.min(64, Number(length) || 20));
  const pools = [
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789",
    "!@#$%^&*-_=+?",
  ];
  const all = pools.join("");
  const randInt = (max) => {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    while (true) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % max;
    }
  };
  const chars = pools.map((p) => p[randInt(p.length)]);
  while (chars.length < len) {
    chars.push(all[randInt(all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

async function getToken() {
  const stored = await api.storage.local.get(["bridgeToken"]);
  return stored.bridgeToken || "";
}

async function bridgeCall(method, path, body = null) {
  const token = await getToken();
  if (!token) return { status: 0, data: { error: "Köprü belirteci ayarlanmadı." } };
  const headers = { "X-Parola-Token": token };
  const opts = { method, headers };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  try {
    const resp = await fetch(BRIDGE + path, opts);
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, data };
  } catch {
    return { status: 0, data: { error: "Yerel köprü (127.0.0.1:8733) çalışmıyor." } };
  }
}

function getPending(tabId) {
  const item = pendingSaves.get(tabId);
  if (!item) return null;
  if (Date.now() - item.createdAt > PENDING_TTL_MS) {
    pendingSaves.delete(tabId);
    return null;
  }
  return item;
}

api.tabs.onRemoved.addListener((tabId) => {
  pendingSaves.delete(tabId);
});

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return false;

  if (msg.type === "GENERATE_PASSWORD") {
    sendResponse({ password: generateStrongPassword(msg.length) });
    return false;
  }

  // All content-script messages must come from a top-level HTTPS frame
  const tabId = sender.tab?.id;
  if (tabId == null || sender.frameId !== 0) {
    sendResponse({ ok: false, error: "Sadece üst HTTPS çerçevesinde çalışır." });
    return false;
  }
  const origin = parseHttpsOrigin(sender.tab?.url || "");
  if (!origin) {
    sendResponse({ ok: false, error: "Sadece HTTPS sitelerde çalışır." });
    return false;
  }

  (async () => {
    switch (msg.type) {
      case "GET_CONTEXT": {
        const token = await getToken();
        if (!token) return { ok: false, configured: false, origin };
        const st = await bridgeCall("GET", "/v1/status");
        if (st.status !== 200) {
          return { ok: false, configured: true, offline: st.status === 0, error: st.data.error, origin };
        }
        if (st.data.locked) {
          return {
            ok: true,
            configured: true,
            locked: true,
            vault: st.data.vault,
            fingerprint_available: st.data.fingerprint_available,
            sensor: st.data.sensor,
            origin,
            matches: [],
          };
        }
        const m = await bridgeCall("POST", "/v1/match", { origin });
        return {
          ok: true,
          configured: true,
          locked: false,
          vault: st.data.vault,
          fingerprint_available: st.data.fingerprint_available,
          origin,
          matches: m.status === 200 ? m.data.matches || [] : [],
        };
      }

      case "UNLOCK_AND_MATCH": {
        const u = await bridgeCall("POST", "/v1/unlock-fingerprint", {});
        if (u.status !== 200 || !u.data.ok) {
          return { ok: false, error: u.data.message || u.data.error || "Parmak izi doğrulanamadı." };
        }
        const m = await bridgeCall("POST", "/v1/match", { origin });
        const matches = m.status === 200 ? m.data.matches || [] : [];
        let autoFill = null;
        if (matches.length === 1) {
          const c = await bridgeCall("POST", "/v1/credential", { id: matches[0].id, origin });
          if (c.status === 200) {
            autoFill = {
              username: c.data.username || "",
              password: c.data.password || "",
              title: c.data.title,
              totp: c.data.totp || "",
              totp_remaining: c.data.totp_remaining || 0,
            };
          }
        }
        return { ok: true, matches, autoFill };
      }

      case "GET_CREDENTIAL": {
        const c = await bridgeCall("POST", "/v1/credential", { id: String(msg.id || ""), origin });
        if (c.status !== 200) return { ok: false, error: c.data.error || "Alınamadı." };
        return {
          ok: true,
          username: c.data.username || "",
          password: c.data.password || "",
          title: c.data.title,
          totp: c.data.totp || "",
          totp_remaining: c.data.totp_remaining || 0,
        };
      }

      case "STAGE_SAVE": {
        const username = String(msg.username || "").trim();
        const password = String(msg.password || "");
        if (!password || password.length < 2) return { ok: false };
        const host = new URL(origin).hostname;
        let mode = "save";
        let entryId = null;
        let title = host;
        // If vault is unlocked, detect either exact duplicate (skip) or changed password (offer update!)
        const m = await bridgeCall("POST", "/v1/match", { origin });
        if (m.status === 200 && Array.isArray(m.data.matches)) {
          const existing = m.data.matches.find(
            (e) => (e.username || "").toLowerCase() === username.toLowerCase() && username !== ""
          );
          if (existing) {
            const cred = await bridgeCall("POST", "/v1/credential", { id: existing.id, origin });
            if (cred.status === 200 && cred.data.password === password) {
              return { ok: true, skippedDuplicate: true };
            }
            mode = "update";
            entryId = existing.id;
            title = existing.title || host;
          }
        }
        pendingSaves.set(tabId, {
          mode,
          entryId,
          origin,
          host,
          title,
          username,
          password,
          createdAt: Date.now(),
        });
        return { ok: true, staged: true, mode, host, title, username };
      }

      case "GET_PENDING_SAVE": {
        const item = getPending(tabId);
        if (!item) return { ok: true, pending: null };
        return {
          ok: true,
          pending: {
            mode: item.mode || "save",
            origin: item.origin,
            host: item.host,
            title: item.title,
            username: item.username,
          },
        };
      }

      case "COMMIT_SAVE": {
        const item = getPending(tabId);
        if (!item) return { ok: false, error: "Kaydedilecek bekleyen bilgi süresi doldu." };
        const title = String(msg.title || item.title || item.host).trim();
        const username = String(msg.username ?? item.username).trim();
        const isUpdate = item.mode === "update" && item.entryId !== null;
        const res = isUpdate
          ? await bridgeCall("POST", "/v1/update", {
              id: String(item.entryId),
              origin: item.origin,
              username,
              password: item.password,
            })
          : await bridgeCall("POST", "/v1/save", {
              origin: item.origin,
              title,
              username,
              password: item.password,
            });
        if (res.status !== 200 || !res.data.ok) {
          return { ok: false, error: res.data.error || "Kaydedilemedi." };
        }
        pendingSaves.delete(tabId);
        return { ok: true, title: res.data.title, updated: Boolean(res.data.updated) };
      }

      case "DISMISS_SAVE": {
        pendingSaves.delete(tabId);
        return { ok: true };
      }

      default:
        return { ok: false, error: "Bilinmeyen istek." };
    }
  })()
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ ok: false, error: String(err?.message || err || "Hata.") }));
  return true;
});
