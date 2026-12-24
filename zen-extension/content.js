(() => {
  if (window !== window.top || window.location.protocol !== "https:") return;
  const api = globalThis.browser ?? globalThis.chrome;

  let popoverHost = null;
  let saveHost = null;
  let activeInput = null;
  let lastFilledPw = "";
  const badges = new Map(); // input -> indicator host element
  let rafId = 0;

  const isVisible = (node) => {
    if (!node || node.disabled || node.readOnly) return false;
    const style = window.getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden") return false;
    const r = node.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const setNativeValue = (input, value) => {
    const proto = window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) setter.call(input, value);
    else input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const getVisibleInputs = (root = document) =>
    Array.from(root.querySelectorAll("input")).filter(isVisible);

  const findPairAround = (target) => {
    const scope = target.form || document;
    const inputs = getVisibleInputs(scope);
    const pwInputs = inputs.filter((i) => i.type === "password");
    if (!pwInputs.length) return { userInput: null, pwInputs: [] };
    const primaryPw = target.type === "password" ? target : pwInputs[0];
    const pwIdx = inputs.indexOf(primaryPw);
    let userInput = null;
    for (let i = pwIdx - 1; i >= 0; i--) {
      const t = (inputs[i].type || "text").toLowerCase();
      if (t === "email" || t === "text" || t === "tel" || t === "username") {
        userInput = inputs[i];
        break;
      }
    }
    return { userInput, pwInputs };
  };

  const isLoginField = (el) => {
    if (!el || el.tagName !== "INPUT" || !isVisible(el)) return false;
    const t = (el.type || "text").toLowerCase();
    if (t === "password") return true;
    if (t === "email" || t === "text" || t === "tel") {
      const { userInput, pwInputs } = findPairAround(el);
      return pwInputs.length > 0 && userInput === el;
    }
    return false;
  };

  const closePopover = () => {
    if (popoverHost) {
      popoverHost.remove();
      popoverHost = null;
    }
  };

  const closeSaveBanner = () => {
    if (saveHost) {
      saveHost.remove();
      saveHost = null;
    }
  };

  const showMiniToast = (text) => {
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.bottom = "20px";
    host.style.right = "20px";
    host.style.zIndex = "2147483647";
    const sh = host.attachShadow({ mode: "closed" });
    const el = document.createElement("div");
    el.textContent = text;
    el.style.cssText =
      'font: 600 12.5px/1.4 system-ui,-apple-system,"Cantarell",sans-serif;background:#14171a;color:#34d399;border:1px solid rgba(16,185,129,0.45);border-radius:999px;padding:8px 14px;box-shadow:0 10px 28px rgba(0,0,0,0.45);';
    sh.appendChild(el);
    document.documentElement.appendChild(host);
    setTimeout(() => host.remove(), 3500);
  };

  const applyFill = (target, username, password, totp = "", totpRemaining = 0) => {
    const { userInput, pwInputs } = findPairAround(target);
    if (userInput && username) setNativeValue(userInput, username);
    if (pwInputs.length && password) {
      setNativeValue(pwInputs[0], password);
      lastFilledPw = password;
    }
    if (totp) {
      navigator.clipboard?.writeText(totp).then(
        () => showMiniToast(`Mühür · 2FA kodu panoya kopyalandı (${totpRemaining || 30} sn)`),
        () => {}
      );
    }
    closePopover();
  };

  const applyGeneratedPassword = async (target) => {
    const res = await api.runtime.sendMessage({ type: "GENERATE_PASSWORD", length: 20 });
    const pw = res?.password;
    if (!pw) return;
    const { userInput, pwInputs } = findPairAround(target);
    for (const field of pwInputs) {
      setNativeValue(field, pw);
    }
    lastFilledPw = "";
    try {
      await navigator.clipboard.writeText(pw);
    } catch {}
    closePopover();
    const userVal = userInput ? userInput.value.trim() : "";
    const staged = await api.runtime.sendMessage({
      type: "STAGE_SAVE",
      username: userVal,
      password: pw,
    });
    if (staged?.staged) {
      renderSaveBanner({
        host: staged.host,
        title: staged.host,
        username: userVal,
      });
    }
  };

  const POPOVER_CSS = `
    .pk-box {
      font: 13px/1.4 system-ui, -apple-system, "Cantarell", sans-serif;
      background: #181c20;
      color: #f3f6f4;
      border: 1px solid rgba(255,255,255,0.12);
      border-radius: 12px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.45);
      padding: 8px;
      min-width: 260px;
      max-width: 340px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .pk-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 2px 6px 4px;
      font-size: 11px;
      color: rgba(243,246,244,0.6);
      font-weight: 600;
    }
    .pk-btn {
      width: 100%;
      border: 0;
      border-radius: 9px;
      padding: 8px 11px;
      text-align: left;
      cursor: pointer;
      font: inherit;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: #20262d;
      color: #f3f6f4;
    }
    .pk-btn:hover { background: #283039; }
    .pk-btn.primary {
      background: #10b981;
      color: #052016;
      font-weight: 700;
      justify-content: center;
    }
    .pk-btn.primary:hover { background: #34d399; }
    .pk-btn.primary:disabled { opacity: 0.6; cursor: wait; }
    .pk-btn.gen {
      background: rgba(16,185,129,0.12);
      color: #6ee7b7;
      font-size: 12px;
      font-weight: 600;
      justify-content: center;
    }
    .pk-btn.gen:hover { background: rgba(16,185,129,0.2); }
    .pk-title { font-weight: 600; font-size: 12.5px; }
    .pk-sub { font-size: 11px; color: rgba(243,246,244,0.62); }
    .pk-msg { font-size: 11.5px; color: rgba(243,246,244,0.7); padding: 4px 6px; text-align: center; }
  `;

  async function showPopoverFor(input, autoTriggerFp = false) {
    closePopover();
    activeInput = input;
    let ctx;
    try {
      ctx = await api.runtime.sendMessage({ type: "GET_CONTEXT" });
    } catch {
      return;
    }
    if (!ctx || !ctx.configured || ctx.offline) return;
    if (document.activeElement !== input && !autoTriggerFp) return;

    const rect = input.getBoundingClientRect();
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - 348))}px`;
    host.style.top = `${Math.min(rect.bottom + 6, window.innerHeight - 180)}px`;
    host.style.zIndex = "2147483647";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = POPOVER_CSS;
    shadow.appendChild(style);

    const box = document.createElement("div");
    box.className = "pk-box";
    box.addEventListener("mousedown", (e) => e.preventDefault());

    const head = document.createElement("div");
    head.className = "pk-head";
    const hLeft = document.createElement("span");
    hLeft.textContent = "Mühür";
    const hRight = document.createElement("span");
    hRight.textContent = window.location.hostname;
    head.append(hLeft, hRight);
    box.appendChild(head);

    let triggerUnlock = null;

    if (ctx.locked) {
      const unlockBtn = document.createElement("button");
      unlockBtn.type = "button";
      unlockBtn.className = "pk-btn primary";
      unlockBtn.textContent = ctx.fingerprint_available
        ? "Parmak iziyle doldur"
        : "Kasa kilitli";
      unlockBtn.disabled = !ctx.fingerprint_available;
      triggerUnlock = async () => {
        if (!ctx.fingerprint_available) return;
        unlockBtn.disabled = true;
        unlockBtn.textContent = "Parmağını sensöre dokundur…";
        const res = await api.runtime.sendMessage({ type: "UNLOCK_AND_MATCH" });
        if (res?.ok && res.autoFill) {
          applyFill(input, res.autoFill.username, res.autoFill.password, res.autoFill.totp, res.autoFill.totp_remaining);
          return;
        }
        if (res?.ok) {
          showPopoverFor(input, false);
        } else {
          unlockBtn.disabled = false;
          unlockBtn.textContent = res?.error || "Tekrar dene";
        }
      };
      unlockBtn.addEventListener("click", triggerUnlock);
      box.appendChild(unlockBtn);
    } else if (ctx.matches && ctx.matches.length > 0) {
      if (autoTriggerFp && ctx.matches.length === 1) {
        const cred = await api.runtime.sendMessage({ type: "GET_CREDENTIAL", id: ctx.matches[0].id });
        if (cred?.ok) {
          applyFill(input, cred.username, cred.password, cred.totp, cred.totp_remaining);
          return;
        }
      }
      for (const m of ctx.matches) {
        const item = document.createElement("button");
        item.type = "button";
        item.className = "pk-btn";
        const col = document.createElement("div");
        const t = document.createElement("div");
        t.className = "pk-title";
        t.textContent = m.title;
        const u = document.createElement("div");
        u.className = "pk-sub";
        u.textContent = m.username || m.url;
        col.append(t, u);
        const tag = document.createElement("span");
        tag.className = "pk-sub";
        tag.textContent = m.match_type === "subdomain" ? "Alt alan · Doldur" : "Doldur";
        item.append(col, tag);
        item.addEventListener("click", async () => {
          const cred = await api.runtime.sendMessage({ type: "GET_CREDENTIAL", id: m.id });
          if (cred?.ok) {
            applyFill(input, cred.username, cred.password, cred.totp, cred.totp_remaining);
            return;
          }
          let err = box.querySelector(".pk-err");
          if (!err) {
            err = document.createElement("div");
            err.className = "pk-msg pk-err";
            box.insertBefore(err, box.children[1] || null);
          }
          err.textContent = cred?.error || "Alınamadı.";
        });
        box.appendChild(item);
      }
    } else {
      const msg = document.createElement("div");
      msg.className = "pk-msg";
      msg.textContent = "Bu site için kayıtlı hesap yok.";
      box.appendChild(msg);
    }

    if (input.type === "password") {
      const genBtn = document.createElement("button");
      genBtn.type = "button";
      genBtn.className = "pk-btn gen";
      genBtn.textContent = "Güçlü parola üret ve doldur";
      genBtn.addEventListener("click", () => applyGeneratedPassword(input));
      box.appendChild(genBtn);
    }

    shadow.appendChild(box);
    // Another call may have attached its popover while this one awaited the
    // background script; remove it here, with no await in between, so no
    // popover is left that closePopover() cannot reach.
    closePopover();
    document.documentElement.appendChild(host);
    popoverHost = host;

    if (autoTriggerFp && triggerUnlock) {
      triggerUnlock();
    }
  }

  function renderSaveBanner(pending) {
    closeSaveBanner();
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.top = "16px";
    host.style.right = "16px";
    host.style.zIndex = "2147483647";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      .pk-save {
        font: 13px/1.4 system-ui, -apple-system, "Cantarell", sans-serif;
        background: #181c20;
        color: #f3f6f4;
        border: 1px solid rgba(16,185,129,0.35);
        border-radius: 14px;
        box-shadow: 0 14px 38px rgba(0,0,0,0.55);
        padding: 14px 16px;
        width: 310px;
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      .pk-save-title { font-weight: 700; font-size: 13.5px; }
      .pk-save-sub { font-size: 12px; color: rgba(243,246,244,0.68); }
      .pk-save-input {
        width: 100%;
        box-sizing: border-box;
        background: #121518;
        color: #f3f6f4;
        border: 1px solid rgba(255,255,255,0.1);
        border-radius: 8px;
        padding: 7px 10px;
        font: inherit;
        font-size: 12px;
      }
      .pk-row { display: flex; gap: 8px; }
      .pk-ok {
        flex: 1;
        border: 0;
        border-radius: 999px;
        background: #10b981;
        color: #052016;
        font-weight: 700;
        padding: 8px 12px;
        cursor: pointer;
        font: inherit;
      }
      .pk-ok:hover { background: #34d399; }
      .pk-ok:disabled { opacity: 0.6; cursor: wait; }
      .pk-no {
        border: 0;
        border-radius: 999px;
        background: rgba(255,255,255,0.08);
        color: #f3f6f4;
        padding: 8px 12px;
        cursor: pointer;
        font: inherit;
      }
      .pk-no:hover { background: rgba(255,255,255,0.14); }
    `;
    shadow.appendChild(style);

    const card = document.createElement("div");
    card.className = "pk-save";

    const isUpdate = pending.mode === "update";

    const titleEl = document.createElement("div");
    titleEl.className = "pk-save-title";
    titleEl.textContent = isUpdate
      ? `${pending.title || pending.host} parolasını güncelle?`
      : `${pending.host} için kaydet?`;

    const subEl = document.createElement("div");
    subEl.className = "pk-save-sub";
    subEl.textContent = isUpdate
      ? "Mevcut kaydın parolası değişmiş; Mühür güncellensin mi?"
      : "Yeni giriş bilgisi Mühür'e eklensin mi?";

    const userField = document.createElement("input");
    userField.className = "pk-save-input";
    userField.placeholder = "Kullanıcı adı / e-posta";
    userField.value = pending.username || "";

    const row = document.createElement("div");
    row.className = "pk-row";

    const okBtn = document.createElement("button");
    okBtn.type = "button";
    okBtn.className = "pk-ok";
    okBtn.textContent = isUpdate ? "Parmak iziyle güncelle" : "Parmak iziyle kaydet";

    const noBtn = document.createElement("button");
    noBtn.type = "button";
    noBtn.className = "pk-no";
    noBtn.textContent = "Kapat";

    const commitSave = async () => {
      okBtn.disabled = true;
      okBtn.textContent = "Parmağını okut…";
      const res = await api.runtime.sendMessage({
        type: "COMMIT_SAVE",
        title: pending.title || pending.host,
        username: userField.value.trim(),
      });
      if (res?.ok) {
        subEl.textContent = res.updated
          ? "Mevcut kayıt güvenle güncellendi."
          : "Kasaya güvenli biçimde kaydedildi.";
        okBtn.textContent = res.updated ? "Güncellendi" : "Kaydedildi";
        setTimeout(closeSaveBanner, 1400);
      } else {
        okBtn.disabled = false;
        okBtn.textContent = "Tekrar dene";
        subEl.textContent = res?.error || "Kaydedilemedi.";
      }
    };

    okBtn.addEventListener("click", commitSave);
    userField.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        commitSave();
      }
    });

    noBtn.addEventListener("click", async () => {
      await api.runtime.sendMessage({ type: "DISMISS_SAVE" });
      closeSaveBanner();
    });

    row.append(okBtn, noBtn);
    card.append(titleEl, subEl, userField, row);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    saveHost = host;
  }

  const stageFromForm = (scope) => {
    const inputs = getVisibleInputs(scope || document);
    const pwInput = inputs.find((i) => i.type === "password" && i.value.length >= 2);
    if (!pwInput) return;
    if (pwInput.value === lastFilledPw) return; // Already filled by us
    const { userInput } = findPairAround(pwInput);
    const username = userInput ? userInput.value.trim() : "";
    api.runtime
      .sendMessage({ type: "STAGE_SAVE", username, password: pwInput.value })
      .then((res) => {
        if (res?.staged) {
          renderSaveBanner({ host: res.host, title: res.host, username });
        }
      })
      .catch(() => {});
  };

  document.addEventListener("focusin", (e) => {
    const target = e.target;
    if (isLoginField(target)) {
      showPopoverFor(target);
    } else if (popoverHost) {
      closePopover();
    }
  });

  document.addEventListener("submit", (e) => {
    stageFromForm(e.target);
  }, true);

  const isOwnHost = (node) => {
    if (!node) return false;
    if (node === popoverHost || node === saveHost) return true;
    for (const h of badges.values()) {
      if (node === h) return true;
    }
    return false;
  };

  document.addEventListener("click", (e) => {
    if (popoverHost && e.target !== activeInput && !isOwnHost(e.target)) {
      closePopover();
    }
    const btn = e.target?.closest?.('button[type="submit"], input[type="submit"]');
    if (btn) {
      stageFromForm(btn.form || document);
    }
  }, false);

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closePopover();
    }
  });

  const KEY_SVG = `<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="10" r="3.5"/><path d="M11 10h6.5M15 10v2.5M17.5 10v2"/></svg>`;

  function positionBadge(input, host) {
    if (!document.contains(input) || !isVisible(input)) {
      host.remove();
      badges.delete(input);
      return;
    }
    const r = input.getBoundingClientRect();
    if (r.width < 80 || r.height < 22 || r.bottom < 0 || r.top > window.innerHeight) {
      host.style.display = "none";
      return;
    }
    host.style.display = "block";
    // Leave room if the site puts its own eye icon at the far right of password fields
    const rightOffset = input.type === "password" ? 34 : 8;
    host.style.left = `${Math.round(r.right - rightOffset - 22)}px`;
    host.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
  }

  function attachBadge(input) {
    if (badges.has(input)) return;
    const host = document.createElement("div");
    host.style.position = "fixed";
    host.style.zIndex = "2147483646";
    host.style.width = "22px";
    host.style.height = "22px";
    host.style.pointerEvents = "auto";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      .pk-ind {
        width: 22px;
        height: 22px;
        border: 0;
        border-radius: 6px;
        padding: 0;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(16, 185, 129, 0.16);
        color: #34d399;
        cursor: pointer;
        transition: background 120ms ease, transform 120ms ease, color 120ms ease;
      }
      .pk-ind:hover {
        background: #10b981;
        color: #052016;
        transform: scale(1.06);
      }
    `;
    shadow.appendChild(style);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pk-ind";
    btn.title = "Mühür";
    btn.innerHTML = KEY_SVG;
    btn.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (popoverHost && activeInput === input) {
        closePopover();
      } else {
        input.focus();
        showPopoverFor(input, true);
      }
    });
    shadow.appendChild(btn);
    document.documentElement.appendChild(host);
    badges.set(input, host);
    positionBadge(input, host);
  }

  function syncBadges() {
    rafId = 0;
    const visible = getVisibleInputs(document);
    const loginFields = new Set(visible.filter(isLoginField));
    for (const [inp, host] of Array.from(badges.entries())) {
      if (!loginFields.has(inp)) {
        host.remove();
        badges.delete(inp);
      } else {
        positionBadge(inp, host);
      }
    }
    for (const inp of loginFields) {
      attachBadge(inp);
    }
  }

  function scheduleSyncBadges() {
    if (!rafId) rafId = requestAnimationFrame(syncBadges);
  }

  // Check if a previous page navigation staged a new login to save
  api.runtime
    .sendMessage({ type: "GET_PENDING_SAVE" })
    .then((res) => {
      if (res?.pending) renderSaveBanner(res.pending);
    })
    .catch(() => {});

  scheduleSyncBadges();
  window.addEventListener("scroll", scheduleSyncBadges, { passive: true, capture: true });
  window.addEventListener("resize", scheduleSyncBadges, { passive: true });
  const observer = new MutationObserver(scheduleSyncBadges);
  observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "type"] });
})();
