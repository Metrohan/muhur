// Runs zen-extension/popup.js in a stub DOM so its locked-screen behaviour can
// be asserted. Reads {fingerprint_available, locked} on stdin, prints the state
// of the fingerprint button as JSON.
import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";

const popupPath = process.argv[2];
const input = JSON.parse(readFileSync(0, "utf8"));

function makeElement(id) {
  const classes = new Set(id === "fp-unlock-btn" ? [] : []);
  return {
    id,
    textContent: "",
    value: "",
    disabled: false,
    innerHTML: "",
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
      toggle: (c, on) => (on === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : on ? classes.add(c) : classes.delete(c)),
      _all: classes,
    },
    addEventListener() {},
    appendChild() {},
    querySelectorAll: () => [],
    focus() {},
  };
}

const elements = new Map();
const document = {
  getElementById: (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  },
  createElement: (tag) => makeElement("created-" + tag),
  querySelectorAll: () => [],
};

const calls = [];
const chrome = {
  storage: { local: { get: async () => ({ bridgeToken: "t".repeat(43) }), set: async () => {} } },
  tabs: { query: async () => [{ id: 1, url: "https://github.com/login" }] },
  runtime: { sendMessage: async () => ({ ok: true }) },
  scripting: { executeScript: async () => [{ result: null }] },
  permissions: { contains: async () => true, request: async () => true },
};

const sandbox = {
  document,
  chrome,
  navigator: { clipboard: { writeText: async () => {} } },
  console,
  setTimeout,
  clearTimeout,
  JSON,
  Math,
  Promise,
  URL,
  Object,
  Array,
  String,
  Number,
  Boolean,
  Error,
  crypto,
  async fetch(url, opts) {
    calls.push({ url: String(url), method: (opts && opts.method) || "GET" });
    const path = String(url).replace("http://127.0.0.1:8733", "");
    if (path === "/v1/status") {
      return {
        status: 200,
        json: async () => ({
          locked: input.locked,
          vault: "Mühür (Windows)",
          entry_count: 2,
          fingerprint_available: input.fingerprint_available,
          sensor: "",
        }),
      };
    }
    if (path === "/v1/generate") {
      return { status: 200, json: async () => ({ password: "x".repeat(20) }) };
    }
    return { status: 200, json: async () => ({ ok: true }) };
  },
};
sandbox.globalThis = sandbox;
sandbox.window = sandbox;

const context = createContext(sandbox);
runInContext(readFileSync(popupPath, "utf8"), context);

// let the top-level async refresh() settle
await new Promise((resolve) => setTimeout(resolve, 60));

const btn = document.getElementById("fp-unlock-btn");
console.log(
  JSON.stringify({
    hidden: btn.classList.contains("hidden"),
    description: document.getElementById("locked-desc").textContent,
    fingerprint_endpoint_called: calls.some((c) => c.url.includes("/v1/unlock-fingerprint")),
    paths: calls.map((c) => c.url.replace("http://127.0.0.1:8733", "")),
  }),
);
