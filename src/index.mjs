/**
 * dsh-secret-guard — DeepSeek Harness plugin.
 *
 * Purpose: keep connection secrets (NetShell passwords in the DSH credential
 * store, portable PuTTY session passwords) out of the model context.
 *
 *  - ctx.tools.guard() + a prepended `tools/pre-execute` listener deny tool
 *    calls that reference the protected stores.
 *  - `tools/post-execute`, `agent/pre-step` and `system-prompt/assemble`
 *    replace exact secret values with `***`.
 *
 * Settings are declared as volatile Config fields, so they can be edited on
 * the plugin's own settings page (Plugins panel) and applied live.
 *
 * Secret values are read in-process from the stores at runtime, cached briefly,
 * and never logged.
 */
import { deriveDefaults, createSecretVault } from "./sources.mjs";
import { createArgGuard } from "./guard.mjs";
import { maskAssembly, maskPreStepDecision, maskPostExecuteDecision } from "./mask.mjs";

let z;
try {
  z = (await import("@deepseek-ai/schemastery")).default;
} catch {
  z = undefined;
}

export const name = "dsh-secret-guard";
export const inject = ["tools"];

export const DEFAULTS = {
  enabled: true,
  guardTools: true,
  maskToolResults: true,
  maskMessages: true,
  maskSystemPrompt: true,
  credentialsFile: "",
  puttySessionsDir: "",
  extraSecretFiles: [],
  extraProtectedPaths: [],
  minSecretLength: 4,
  refreshTtlMs: 1000,
  debug: false,
};

/**
 * Schema for the plugin settings page (live-editable fields are volatile).
 * Absent in plain Node (no @deepseek-ai/schemastery there), so the smoke test
 * can still import this module.
 */
export const Config = z
  ? z.object({
      enabled: z.boolean().default(true).volatile(),
      guardTools: z.boolean().default(true).volatile(),
      maskToolResults: z.boolean().default(true).volatile(),
      maskMessages: z.boolean().default(true).volatile(),
      maskSystemPrompt: z.boolean().default(true).volatile(),
      credentialsFile: z.string().default("").volatile(),
      puttySessionsDir: z.string().default("").volatile(),
      extraSecretFiles: z.array(z.string()).default([]).volatile(),
      extraProtectedPaths: z.array(z.string()).default([]).volatile(),
      minSecretLength: z.number().step(1).min(3).default(4).volatile(),
      refreshTtlMs: z.number().step(100).min(0).default(1000).volatile(),
      debug: z.boolean().default(false).volatile(),
    })
  : undefined;

const DENY_REASON =
  "Доступ запрещён плагином secret-guard: этот инструмент ссылается на хранилище секретов " +
  "(пароли/токены подключений). Секреты не должны попадать в контекст модели. " +
  "Для подключений используйте netshell_* или готовые инструменты, которые не выводят пароли. " +
  "Менять содержимое хранилища должен пользователь вручную.";

function fieldValue(value, fallback) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === "object" && typeof value.get === "function") {
    try {
      const got = value.get();
      return got === undefined ? fallback : got;
    } catch {
      return fallback;
    }
  }
  return value;
}

function toStringList(value) {
  if (Array.isArray(value)) {
    return value
      .map((v) => String(v ?? "").trim())
      .filter((v) => v.length > 0);
  }
  if (typeof value === "string") {
    return value
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}

/** Resolve live settings from the (possibly volatile) plugin config. */
export function resolveSettings(config) {
  const raw = config && typeof config === "object" ? config : {};
  const read = (key) => fieldValue(raw[key], DEFAULTS[key]);
  const minRaw = Number(read("minSecretLength"));
  const ttlRaw = Number(read("refreshTtlMs"));
  return {
    enabled: read("enabled") !== false,
    guardTools: read("guardTools") !== false,
    maskToolResults: read("maskToolResults") !== false,
    maskMessages: read("maskMessages") !== false,
    maskSystemPrompt: read("maskSystemPrompt") !== false,
    credentialsFile: String(read("credentialsFile") ?? "").trim(),
    puttySessionsDir: String(read("puttySessionsDir") ?? "").trim(),
    extraSecretFiles: toStringList(read("extraSecretFiles")),
    extraProtectedPaths: toStringList(read("extraProtectedPaths")),
    minSecretLength: Number.isFinite(minRaw)
      ? Math.max(3, Math.trunc(minRaw))
      : DEFAULTS.minSecretLength,
    refreshTtlMs: Number.isFinite(ttlRaw) ? Math.max(0, Math.trunc(ttlRaw)) : DEFAULTS.refreshTtlMs,
    debug: read("debug") === true,
  };
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {Partial<typeof DEFAULTS>} [config]
 */
export function apply(ctx, config) {
  const readSettings = () => resolveSettings(config);
  const log = (...args) => {
    if (readSettings().debug) ctx.logger?.info?.(...args);
  };

  const defaults = deriveDefaults();
  let cachedKey = "";
  let cached = null;

  function getRuntime() {
    const s = readSettings();
    const credentialsFile = s.credentialsFile || defaults.credentialsFile;
    const puttySessionsDir = s.puttySessionsDir || defaults.puttySessionsDir;
    const key = JSON.stringify([
      credentialsFile,
      puttySessionsDir,
      s.extraSecretFiles,
      s.extraProtectedPaths,
      s.minSecretLength,
      s.refreshTtlMs,
    ]);
    if (cached && cachedKey === key) return cached;

    cached = {
      vault: createSecretVault({
        credentialsFile,
        puttySessionsDir,
        extraSecretFiles: s.extraSecretFiles,
        minLength: s.minSecretLength,
        ttlMs: s.refreshTtlMs,
      }),
      argGuard: createArgGuard({
        credentialsFile,
        puttySessionsDir,
        extraProtectedPaths: s.extraProtectedPaths,
      }),
    };
    cachedKey = key;
    log("[secret-guard] runtime rebuilt");
    return cached;
  }

  // Drop the cached runtime when settings change; it is rebuilt lazily.
  ctx.on(
    "loader/volatile-update",
    () => {
      cached = null;
      cachedKey = "";
    },
    { prepend: true },
  );

  // We ship our own settings page, so turn off the auto-generated form.
  if (typeof ctx.inject === "function") {
    ctx.inject(["settings"], (sctx) => {
      const service = sctx.settings;
      if (service && typeof service.configure === "function" && ctx.fiber) {
        if (typeof sctx.effect === "function") {
          sctx.effect(() => service.configure({ auto: false }, ctx.fiber));
        } else {
          service.configure({ auto: false }, ctx.fiber);
        }
      }
    });
  }

  log("[secret-guard] loaded");

  if (typeof ctx.tools?.guard === "function") {
    ctx.tools.guard((exec) => {
      if (!exec) return undefined;
      const s = readSettings();
      if (!s.enabled || !s.guardTools) return undefined;
      if (getRuntime().argGuard.denies(exec.name, exec.arguments)) {
        log("[secret-guard] guard denied tool %s", exec.name);
        return { reason: DENY_REASON };
      }
      return undefined;
    });
  }

  ctx.on(
    "tools/pre-execute",
    async (exec, next) => {
      const s = readSettings();
      if (s.enabled && s.guardTools && getRuntime().argGuard.denies(exec?.name, exec?.arguments)) {
        log("[secret-guard] pre-execute denied tool %s", exec?.name);
        return { kind: "deny", reason: DENY_REASON };
      }
      return next();
    },
    { prepend: true },
  );

  ctx.on(
    "system-prompt/assemble",
    async (_assembly, _context, next) => {
      const assembled = await next();
      const s = readSettings();
      if (!s.enabled || !s.maskSystemPrompt) return assembled;
      const result = maskAssembly(assembled, getRuntime().vault);
      if (result.count > 0) log("[secret-guard] system prompt: %d secret value(s) masked", result.count);
      return result.assembly;
    },
    { prepend: true },
  );

  ctx.on(
    "tools/post-execute",
    async (exec, toolResult, next) => {
      const decision = await next();
      const s = readSettings();
      if (!s.enabled || !s.maskToolResults) return decision;
      const result = maskPostExecuteDecision(decision, toolResult, getRuntime().vault);
      if (result.count > 0) log("[secret-guard] tool %s: %d secret value(s) masked", exec?.name, result.count);
      return result.decision;
    },
    { prepend: true },
  );

  ctx.on(
    "agent/pre-step",
    async (_payload, next) => {
      const decision = await next();
      const s = readSettings();
      if (!s.enabled || !s.maskMessages) return decision;
      const result = maskPreStepDecision(decision, getRuntime().vault);
      if (result.count > 0) log("[secret-guard] messages: %d secret value(s) masked", result.count);
      return result.decision;
    },
    { prepend: true },
  );
}
