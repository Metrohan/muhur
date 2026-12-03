const api = globalThis.browser ?? globalThis.chrome;
const BRIDGE = "http://127.0.0.1:8733";

const el = (id) => document.getElementById(id);
const views = ["view-setup", "view-locked", "view-matches", "view-warning"];

let activeTab = null;
let pageOrigin = null;
let bridgeToken = "";
let autoUnlockedThisOpen = false;
let unlockedByUserJustNow = false;

function showView(name) {
  for (const v of views) {
    el(v).classList.toggle("hidden", v !== name);
  }
}

function showToast(msg) {
  const t = el("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
}

function setDot(mode) {
  const d = el("status-dot");
  d.classList.remove("ok", "warn");
  if (mode) d.classList.add(mode);
}

async function bridgeCall(method, path, body = null) {
  const headers = { "X-Parola-Token": bridgeToken };
  const opts = { method, headers };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(BRIDGE + path, opts);
  const data = await resp.json().catch(() => ({}));
  return { status: resp.status, data };
}

function parseHttpsOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return null;
    return u.origin;
  } catch {
    return null;
  }
}

// Executed inside active tab's top frame ONLY after explicit user click.
function fillLoginFormInPage(expectedOrigin, username, password) {
  if (window !== window.top) return { ok: false, reason: "iframe" };
  if (window.location.protocol !== "https:" || window.location.origin !== expectedOrigin) {
    return { ok: false, reason: "origin-mismatch" };
  }

  const isVisible = (node) => {
    if (!node || node.disabled || node.readOnly) return false;
    const style = window.getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden") return false;
    const rect = node.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const setNativeValue = (input, value) => {
    const proto = window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) setter.call(input, value);
    else input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const inputs = Array.from(document.querySelectorAll("input")).filter(isVisible);
  const pwInput = inputs.find((i) => i.type === "password");
  if (!pwInput) return { ok: false, reason: "no-password-field" };

  let userInput = null;
  const pwIndex = inputs.indexOf(pwInput);
  for (let i = pwIndex - 1; i >= 0; i--) {
    const t = (inputs[i].type || "text").toLowerCase();
    if (t === "email" || t === "text" || t === "tel" || t === "username") {
      userInput = inputs[i];
      break;
    }
  }

  if (userInput && username) setNativeValue(userInput, username);
  if (password) setNativeValue(pwInput, password);
  pwInput.focus();
  return { ok: true };
}

async function fillEntry(entryId, silentIfNoField = false) {
  if (!activeTab?.id || !pageOrigin) return false;
  const { status, data } = await bridgeCall("POST", "/v1/credential", {
    id: entryId,
    origin: pageOrigin,
  });
  if (status !== 200) {
    showToast(data.error || "Kimlik bilgisi alınamadı.");
    return false;
  }
  const results = await api.scripting.executeScript({
    target: { tabId: activeTab.id, allFrames: false },
    func: fillLoginFormInPage,
    args: [pageOrigin, data.username || "", data.password || ""],
  });
  const outcome = results?.[0]?.result;
  if (outcome?.ok) {
    window.close();
    return true;
  } else if (outcome?.reason === "no-password-field") {
    if (!silentIfNoField) showToast("Bu sayfada görünür parola alanı bulunamadı.");
    else showToast("Görünür parola alanı yok — tıklayarak tekrar deneyebilirsin.");
  } else {
    showToast("Doldurma güvenlik kontrolünden geçmedi.");
  }
  return false;
}

async function loadMatches() {
  if (!pageOrigin) {
    setDot("warn");
    el("warn-text").textContent = "Güvenlik gereği yalnızca HTTPS sayfalarda otomatik doldurma yapılır.";
    showView("view-warning");
    return;
  }
  const { status, data } = await bridgeCall("POST", "/v1/match", { origin: pageOrigin });
  if (status === 423) {
    showView("view-locked");
    return;
  }
  if (status !== 200) {
    showToast(data.error || "Eşleştirme başarısız.");
    return;
  }
  const list = el("match-list");
  list.replaceChildren();
  const matches = data.matches || [];
  el("empty-msg").classList.toggle("hidden", matches.length > 0);

  // Single matching account: fill immediately without an extra click
  if (matches.length === 1) {
    const single = matches[0];
    showToast(`${single.title} dolduruluyor…`);
    const filled = await fillEntry(single.id, true);
    if (filled) return;
  }

  for (const item of matches) {
    const btn = document.createElement("button");
    btn.className = "match-item";
    const info = document.createElement("div");
    const t = document.createElement("div");
    t.className = "match-title";
    t.textContent = item.title;
    const u = document.createElement("div");
    u.className = "match-user";
    u.textContent = item.username || item.url;
    info.append(t, u);
    const tag = document.createElement("span");
    tag.className = "fill-tag";
    tag.textContent = "Doldur";
    btn.append(info, tag);
    btn.addEventListener("click", () => fillEntry(item.id, false));
    list.append(btn);
  }
  showView("view-matches");
}

async function refresh() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  activeTab = tab || null;
  pageOrigin = activeTab?.url ? parseHttpsOrigin(activeTab.url) : null;
  el("origin-bar").textContent = pageOrigin || (activeTab?.url ? "HTTP / desteklenmeyen sayfa" : "—");

  const stored = await api.storage.local.get(["bridgeToken"]);
  bridgeToken = stored.bridgeToken || "";
  if (!bridgeToken) {
    setDot("warn");
    el("lock-btn").classList.add("hidden");
    showView("view-setup");
    return;
  }

  try {
    const { status, data } = await bridgeCall("GET", "/v1/status");
    if (status === 401) {
      setDot("warn");
      showView("view-setup");
      showToast("Belirteç geçersiz. bridge.token değerini yeniden yapıştır.");
      return;
    }
    if (data.locked) {
      setDot("warn");
      el("lock-btn").classList.add("hidden");
      el("locked-vault-name").textContent = data.vault || "Kasa kilitli";
      el("locked-desc").textContent = data.fingerprint_available
        ? "Parmağını sensöre dokundur…"
        : "Parmak izi sensörü yok. Kasayı Mühür penceresinden aç.";
      el("fp-unlock-btn").classList.toggle("hidden", !data.fingerprint_available);
      showView("view-locked");
      if (data.fingerprint_available && !autoUnlockedThisOpen) {
        autoUnlockedThisOpen = true;
        triggerFingerprintUnlock();
      }
    } else {
      setDot("ok");
      el("lock-btn").classList.remove("hidden");
      await loadMatches();
    }
  } catch {
    setDot("warn");
    el("warn-text").textContent = "Yerel köprü (127.0.0.1:8733) çalışmıyor. Terminalde python3 -B autofill_bridge.py başlat.";
    showView("view-warning");
  }
}

async function saveTokenAndRefresh() {
  const val = el("token-input").value.trim();
  el("token-input").value = "";
  if (!val) return;
  await api.storage.local.set({ bridgeToken: val });
  await refresh();
}

el("save-token-btn").addEventListener("click", saveTokenAndRefresh);
el("token-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    saveTokenAndRefresh();
  }
});

el("token-btn").addEventListener("click", () => {
  showView("view-setup");
});

el("lock-btn").addEventListener("click", async () => {
  try {
    await bridgeCall("POST", "/v1/lock", {});
  } catch {}
  await refresh();
});

async function triggerFingerprintUnlock() {
  const btn = el("fp-unlock-btn");
  if (btn.classList.contains("hidden")) return;
  btn.disabled = true;
  btn.textContent = "Parmağını sensöre dokundur…";
  try {
    const { status, data } = await bridgeCall("POST", "/v1/unlock-fingerprint", {});
    if (status === 200 && data.ok) {
      unlockedByUserJustNow = true;
      await refresh();
    } else {
      el("locked-desc").textContent = data.message || "Parmak izi doğrulanamadı.";
      showToast(data.message || "Parmak izi doğrulanamadı.");
    }
  } catch {
    showToast("Köprüye ulaşılamadı.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Parmak iziyle aç";
  }
}

el("fp-unlock-btn").addEventListener("click", triggerFingerprintUnlock);

async function refreshGeneratedPassword() {
  const len = Number(el("gen-len").value) || 20;
  const res = await api.runtime.sendMessage({ type: "GENERATE_PASSWORD", length: len });
  if (res?.password) {
    el("gen-output").textContent = res.password;
  }
}

el("gen-refresh").addEventListener("click", refreshGeneratedPassword);
el("gen-len").addEventListener("change", refreshGeneratedPassword);
el("gen-copy").addEventListener("click", async () => {
  const val = el("gen-output").textContent;
  if (!val || val === "—") return;
  try {
    await navigator.clipboard.writeText(val);
    showToast("Üretilen parola kopyalandı.");
  } catch {
    showToast("Panoya kopyalanamadı.");
  }
});

async function checkHttpsPermission() {
  if (!api.permissions?.contains) return;
  try {
    const granted = await api.permissions.contains({ origins: ["https://*/*"] });
    el("perm-banner").classList.toggle("hidden", granted);
  } catch {}
}

el("grant-https-btn").addEventListener("click", async () => {
  try {
    const ok = await api.permissions.request({ origins: ["https://*/*"] });
    if (ok) {
      el("perm-banner").classList.add("hidden");
      showToast("İzin verildi — artık her HTTPS girişte otomatik çıkar.");
    }
  } catch {
    showToast("İzin penceresi açılamadı.");
  }
});

refreshGeneratedPassword();
checkHttpsPermission();
refresh();
