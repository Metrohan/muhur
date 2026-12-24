// Runs zen-extension/content.js in a stub DOM and reports how many fill popovers
// are left attached to the page. Argument: path to content.js. Stdin: JSON
// {"scenario": "double_focus" | "credential_fails"}. Prints one JSON line.
import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";

const contentPath = process.argv[2];
const { scenario } = JSON.parse(readFileSync(0, "utf8"));

class El {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parent = null;
    this.style = {};
    this.listeners = {};
    this.textContent = "";
    this.className = "";
    this.type = "";
    this.disabled = false;
    this.readOnly = false;
    this.form = null;
    this.shadow = null;
  }
  appendChild(child) {
    child.parent = this;
    this.children.push(child);
    return child;
  }
  insertBefore(child, ref) {
    child.parent = this;
    const at = ref ? this.children.indexOf(ref) : -1;
    if (at < 0) this.children.push(child);
    else this.children.splice(at, 0, child);
    return child;
  }
  querySelector(selector) {
    const cls = selector.replace(/^\./, "");
    return [...this.walk()].slice(1).find((n) => n.className.split(" ").includes(cls)) || null;
  }
  append(...kids) {
    kids.forEach((k) => this.appendChild(k));
  }
  attachShadow() {
    this.shadow = new El("shadow-root");
    return this.shadow;
  }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
    this.parent = null;
  }
  addEventListener(type, fn) {
    (this.listeners[type] ||= []).push(fn);
  }
  getBoundingClientRect() {
    return { width: 200, height: 24, left: 10, top: 10, bottom: 34 };
  }
  dispatchEvent() {
    return true;
  }
  closest() {
    return null;
  }
  *walk() {
    yield this;
    for (const c of this.children) yield* c.walk();
    if (this.shadow) yield* this.shadow.walk();
  }
}

const root = new El("html");
const input = new El("input");
input.type = "password";
root.appendChild(input);

const docListeners = {};
const document = {
  documentElement: root,
  activeElement: input,
  createElement: (tag) => new El(tag),
  querySelectorAll: () => [input],
  contains: () => true,
  addEventListener: (type, fn) => (docListeners[type] ||= []).push(fn),
};

const credentialOk = scenario !== "credential_fails";
const sendMessage = async (msg) => {
  if (msg.type === "GET_CONTEXT") {
    return {
      ok: true,
      configured: true,
      locked: false,
      fingerprint_available: true,
      matches: [
        { id: "1", title: "Bir", username: "a", url: "https://x", match_type: "exact" },
        { id: "2", title: "Iki", username: "b", url: "https://x", match_type: "exact" },
      ],
    };
  }
  if (msg.type === "GET_CREDENTIAL") {
    return credentialOk
      ? { ok: true, username: "a", password: "pw", totp: "", totp_remaining: 0 }
      : { ok: false, error: "Kasa kilitli" };
  }
  return {};
};

const win = {
  top: null,
  location: { protocol: "https:", hostname: "x.example" },
  innerWidth: 1280,
  innerHeight: 800,
  HTMLInputElement: { prototype: {} },
  getComputedStyle: () => ({ display: "block", visibility: "visible" }),
  addEventListener() {},
};
win.top = win;

const ctx = createContext({
  window: win,
  document,
  globalThis: null,
  navigator: { clipboard: { writeText: async () => {} } },
  requestAnimationFrame: () => 1,
  MutationObserver: class {
    observe() {}
  },
  Event: class {},
  setTimeout,
  console,
});
ctx.globalThis = ctx;
ctx.browser = { runtime: { sendMessage } };
ctx.window.document = document;
runInContext(readFileSync(contentPath, "utf8"), ctx);

const fire = (type, event) => (docListeners[type] || []).forEach((fn) => fn(event));
const flush = () => new Promise((r) => setTimeout(r, 20));
const popovers = () => root.children.filter((c) => c.style.zIndex === "2147483647");
const allText = () =>
  popovers().flatMap((h) => [...h.walk()].map((n) => n.textContent)).join("|");

if (scenario === "double_focus") {
  // The focus event fires twice before the first context lookup returns, as
  // happens when the window regains focus right after the fingerprint prompt.
  fire("focusin", { target: input });
  fire("focusin", { target: input });
  await flush();
  const attached = popovers().length;
  fire("keydown", { key: "Escape" });
  console.log(JSON.stringify({ attached, afterEscape: popovers().length }));
} else {
  fire("focusin", { target: input });
  await flush();
  const item = [...popovers()[0].walk()].find((n) => n.className === "pk-btn");
  for (const fn of item.listeners.click || []) await fn({});
  await flush();
  console.log(JSON.stringify({ attached: popovers().length, text: allText() }));
}
