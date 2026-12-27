/**
 * Smoke test for the client half (secret-guard/client.js).
 * Runs without a browser: stubs window.__ModuleLoader__, React hooks,
 * ctx.slots and ctx.configForms, then checks slot registration and rendering.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import assert from "node:assert/strict";

const here = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(here, "..", "client.js"), "utf8");

let loaded;
const windowStub = { __ModuleLoader__: { load(mod) { loaded = mod; } } };
new Function("window", source)(windowStub);
assert.ok(loaded, "client module not registered");
assert.equal(loaded.id, "dsh-secret-guard");

const reactStub = {
  createElement(type, props, ...children) {
    return { type, props: props || {}, children };
  },
  useCallback(fn) {
    return fn;
  },
  useSyncExternalStore(_subscribe, getSnapshot) {
    return getSnapshot();
  },
  useState(init) {
    return [typeof init === "function" ? init() : init, () => {}];
  },
  useEffect() {},
};

const exportsObj = loaded.factory((name) => {
  assert.equal(name, "react");
  return reactStub;
});
assert.ok(exportsObj.inject.includes("slots"));
assert.ok(exportsObj.inject.includes("configForms"));

const snapshot = {
  status: "ready",
  revision: 3,
  writable: true,
  value: {
    enabled: true,
    guardTools: true,
    maskToolResults: true,
    maskMessages: true,
    maskSystemPrompt: true,
    debug: false,
    credentialsFile: "",
    puttySessionsDir: "",
    extraSecretFiles: [],
    extraProtectedPaths: [],
    minSecretLength: 4,
    refreshTtlMs: 1000,
  },
};
const mutations = [];
const form = {
  getSnapshot: () => snapshot,
  subscribe: () => () => {},
  mutate: async (ops, revision) => {
    mutations.push({ ops, revision });
    return true;
  },
};

let registered;
const ctx = {
  effect: (fn) => fn(),
  configForms: {
    whileServed: (namespaces, cb) => cb(new Set(namespaces)),
    get: (ns) => {
      assert.equal(ns, "include:secret-guard");
      return form;
    },
  },
  slots: {
    inject: (_name, cb) => cb(),
    register: (definition, component) => {
      registered = { definition, component };
      return () => {};
    },
  },
};

exportsObj.apply(ctx);
assert.ok(registered, "plugins.row.config not registered");
assert.deepEqual(registered.definition, {
  name: "plugins.row.config",
  key: "dsh-secret-guard#secret-guard",
});

function render(node) {
  if (node === null || node === undefined || typeof node === "boolean") return null;
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(render).join("");
  if (typeof node.type === "function") return render(node.type({ ...node.props, children: node.children }));
  if (node.type === undefined) return render(node.children.join(""));
  const inner = (node.children || []).map(render).join("");
  return inner;
}

const tree = registered.component({ view: "page" });
const text = render(tree);
assert.ok(text.includes("Сохранить"), "settings page has no save button");
assert.ok(text.includes("Файл хранилища секретов DSH"));
assert.ok(text.includes("Пути, которые нельзя смотреть"));

const summary = render(registered.component({ view: "summary" }));
assert.ok(summary.includes("Блокирует чтение хранилищ секретов"));

console.log("secret-guard client smoke: OK");
