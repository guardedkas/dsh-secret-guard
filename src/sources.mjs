/**
 * Secret sources: read the DSH credential store and portable PuTTY sessions
 * and extract only the exact secret values (never exposing them elsewhere).
 *
 * The credential file is a small YAML document:
 *   version: 1
 *   records:
 *     netshell/profiles: { ... }
 *     <some>/<account>:
 *       payload:
 *         token: <scalar>
 *     <SECRET_NAME>: <scalar>          (e.g. NETSHELL_PW_*, *_API_KEY, *_TOKEN)
 *
 * Portable PuTTY sessions use the legacy `Key\Value\` line format, with
 * percent-encoded values:
 *   Password\p%40ss\
 *   ProxyPassword\...
 */
import { readFileSync, statSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function deriveDefaults(env = process.env) {
  const raw = typeof env.DSH_HOME === "string" ? env.DSH_HOME.trim() : "";
  let dshHome;
  if (!raw) dshHome = join(homedir(), ".dsh");
  else if (raw === "~") dshHome = homedir();
  else if (raw.startsWith("~/") || raw.startsWith("~\\")) dshHome = join(homedir(), raw.slice(2));
  else dshHome = raw;
  return {
    dshHome,
    credentialsFile: join(dshHome, ".credentials" + ".yaml"),
    puttySessionsDir: "",
  };
}

export function dedupe(values) {
  const set = new Set();
  for (const v of values) {
    const s = String(v ?? "");
    if (s.length > 0) set.add(s);
  }
  return [...set];
}

/** Parse a YAML single-line scalar (strip quotes, unescape double-quoted). */
export function parseYamlScalar(raw) {
  let s = String(raw).trim();
  if (s.length >= 2 && ((s[0] === '"' && s.at(-1) === '"') || (s[0] === "'" && s.at(-1) === "'"))) {
    const quote = s[0];
    s = s.slice(1, -1);
    if (quote === '"') {
      s = s
        .replace(/\\"/g, '"')
        .replace(/\\n/g, "\n")
        .replace(/\\r/g, "\r")
        .replace(/\\t/g, "\t")
        .replace(/\\\\/g, "\\");
    } else {
      s = s.replace(/''/g, "'");
    }
  }
  return s;
}

const SECRET_RECORD_KEY_RE = /(?:^|[_/-])(?:PW|PASSWORD|PASS|TOKEN|SECRET|API_?KEY|APIKEY)(?:[_/-]|$)/i;
const SECRET_NESTED_FIELD_RE =
  /^(secret|token|password|pass|apiKey|apikey|api_key|accessToken|refreshToken|privateKey|clientSecret|value)$/i;

function stripQuotedKey(key) {
  let s = String(key).trim();
  if (s.length >= 2 && ((s[0] === '"' && s.at(-1) === '"') || (s[0] === "'" && s.at(-1) === "'"))) {
    s = s.slice(1, -1);
  }
  return s;
}

/**
 * Extract secret values from the DSH credential YAML. Only secret-keyed
 * entries are returned; profile metadata (hosts, users, rules) is ignored.
 */
export function extractCredentialsSecrets(text, { minLength = 4 } = {}) {
  const out = [];
  const lines = String(text).split(/\r?\n/);
  let section = "";
  let recordSecretKey = false;
  let pending = null; // { indent, indicator, lines }

  const push = (value) => {
    const s = String(value ?? "").trim();
    if (s.length >= minLength && s !== "***") out.push(s);
  };
  const flush = () => {
    if (!pending) return;
    const { indicator, lines } = pending;
    pending = null;
    if (lines.length === 0) return;
    const joined = indicator.startsWith(">") ? lines.join(" ") : lines.join("\n");
    push(joined);
  };

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trimStart().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const body = rawLine.trim();

    if (pending && indent > pending.indent) {
      pending.lines.push(body);
      continue;
    }
    if (pending) flush();

    if (indent === 0) {
      const m = /^([A-Za-z0-9_-]+)\s*:/.exec(body);
      section = m ? m[1] : "";
      recordSecretKey = false;
      continue;
    }
    if (section !== "records" && section !== "refs") continue;

    const colon = body.indexOf(":");
    if (colon < 0) continue;
    const key = stripQuotedKey(body.slice(0, colon));
    const rest = body.slice(colon + 1).trim();

    if (indent === 2) {
      recordSecretKey = SECRET_RECORD_KEY_RE.test(key);
      if (!rest || rest.startsWith("{") || rest.startsWith("[") || rest.startsWith("&") || rest.startsWith("*")) continue;
      if (rest.startsWith("|") || rest.startsWith(">")) {
        pending = { indent, indicator: rest, lines: [] };
        continue;
      }
      if (recordSecretKey) push(parseYamlScalar(rest));
      continue;
    }

    // nested field of a record
    if (!rest || rest.startsWith("{") || rest.startsWith("[") || rest.startsWith("&") || rest.startsWith("*")) continue;
    const isSecretField =
      SECRET_NESTED_FIELD_RE.test(key) || (recordSecretKey && /^(value|token|secret|password)$/i.test(key));
    if (!isSecretField) continue;
    if (rest.startsWith("|") || rest.startsWith(">")) {
      pending = { indent, indicator: rest, lines: [] };
      continue;
    }
    push(parseYamlScalar(rest));
  }
  flush();
  return dedupe(out);
}

function decodePercent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Extract `Password` / `ProxyPassword` values from legacy PuTTY session text. */
export function extractPuttySecrets(text, { minLength = 4 } = {}) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.trim()) continue;
    const parts = line.split("\\");
    if (parts.length < 2) continue;
    const key = parts[0].trim();
    if (!/^(?:proxy)?password$/i.test(key)) continue;
    const raw = parts[1].trim();
    if (raw.length < minLength) continue;
    out.push(raw);
    const decoded = decodePercent(raw);
    if (decoded !== raw && decoded.length >= minLength) out.push(decoded);
  }
  return dedupe(out);
}

/** Extract `name: value` or `name = value` secrets from a generic text file. */
export function extractGenericSecrets(text, { minLength = 4 } = {}) {
  const out = [];
  const re = /^\s*(?:export\s+)?([A-Za-z0-9_.-]*(?:password|passwd|pass|secret|token|api[_-]?key|apikey)[A-Za-z0-9_.-]*)\s*[:=]\s*(.+?)\s*$/i;
  for (const line of String(text).split(/\r?\n/)) {
    const m = re.exec(line);
    if (!m) continue;
    const value = parseYamlScalar(m[2].replace(/\s+#.*$/, ""));
    if (value.trim().length >= minLength && value.trim() !== "***") out.push(value.trim());
  }
  return dedupe(out);
}

/** Convert raw secret values into the exact strings that must be masked. */
export function buildMaskVariants(values, { minLength = 4 } = {}) {
  const set = new Set();
  for (const value of values) {
    const s = String(value);
    const trimmed = s.trim();
    if (trimmed.length < minLength) continue;
    set.add(trimmed);
    if (s !== trimmed) set.add(s);
    try {
      const json = JSON.stringify(trimmed).slice(1, -1);
      if (json && json !== trimmed) set.add(json);
    } catch {
      /* ignore */
    }
    try {
      const enc = encodeURIComponent(trimmed);
      if (enc !== trimmed && enc.length >= minLength) set.add(enc);
    } catch {
      /* ignore */
    }
  }
  return [...set].filter((s) => s.length >= minLength).sort((a, b) => b.length - a.length);
}

/**
 * Create a lazily refreshed vault of secret values. Files are read in-process
 * only; nothing here logs or returns a secret value.
 */
export function createSecretVault(options = {}) {
  const {
    credentialsFile,
    puttySessionsDir,
    extraSecretFiles = [],
    minLength = 4,
    ttlMs = 1000,
  } = options;

  let needles = [];
  let loadedAt = 0;
  let valueCount = 0;
  let lastError = null;

  function collect() {
    const values = [];

    try {
      const st = statSync(credentialsFile);
      if (st.isFile() && st.size <= 4 * 1024 * 1024) {
        values.push(...extractCredentialsSecrets(readFileSync(credentialsFile, "utf8"), { minLength }));
      }
    } catch (err) {
      if (err?.code !== "ENOENT") lastError = err?.code ?? String(err);
    }

    if (typeof puttySessionsDir === "string" && puttySessionsDir.trim() !== "") {
      try {
        const entries = readdirSync(puttySessionsDir, { withFileTypes: true });
        for (const entry of entries) {
          if (!entry.isFile()) continue;
          const file = join(puttySessionsDir, entry.name);
          try {
            const st = statSync(file);
            if (st.size > 4 * 1024 * 1024) continue;
            values.push(...extractPuttySecrets(readFileSync(file, "utf8"), { minLength }));
          } catch {
            /* skip unreadable session */
          }
        }
      } catch (err) {
        if (err?.code !== "ENOENT") lastError = err?.code ?? String(err);
      }
    }

    for (const file of extraSecretFiles) {
      try {
        const st = statSync(file);
        if (st.isFile() && st.size <= 4 * 1024 * 1024) {
          values.push(...extractGenericSecrets(readFileSync(file, "utf8"), { minLength }));
        }
      } catch (err) {
        if (err?.code !== "ENOENT") lastError = err?.code ?? String(err);
      }
    }

    valueCount = dedupe(values.map((v) => String(v).trim())).length;
    needles = buildMaskVariants(values, { minLength });
    loadedAt = Date.now();
  }

  function refresh(force = false) {
    if (force || loadedAt === 0 || Date.now() - loadedAt >= ttlMs) collect();
  }

  function maskText(text) {
    if (typeof text !== "string" || text.length < minLength) return { text, count: 0 };
    refresh(false);
    if (needles.length === 0) return { text, count: 0 };
    let out = text;
    let count = 0;
    for (const needle of needles) {
      if (!out.includes(needle)) continue;
      const parts = out.split(needle);
      count += parts.length - 1;
      out = parts.join("***");
    }
    return { text: out, count };
  }

  function stats() {
    refresh(false);
    return { values: valueCount, needles: needles.length, lastError };
  }

  return { refresh, maskText, stats };
}
