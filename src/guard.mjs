/**
 * Argument guard: denies tool calls that reference secret stores.
 *
 * Protected stores:
 *  - the DSH credential file (`.credentials.yaml` in the DSH home), and any
 *    file name containing that marker;
 *  - the portable PuTTY sessions directory;
 *  - additional paths from config (`extraProtectedPaths`).
 *
 * Only generic DSH names and the paths explicitly configured by the user are
 * protected; no machine-specific path is baked in.
 */
import { homedir } from "node:os";
import { resolve } from "node:path";

export function normalizeForMatch(text) {
  return String(text).replace(/\//g, "\\").toLowerCase();
}

function expandHome(p) {
  if (typeof p !== "string" || p === "") return p;
  if (p === "~") return homedir();
  if (p.startsWith("~/") || p.startsWith("~\\")) return homedir() + p.slice(1);
  return p;
}

export function createArgGuard(options = {}) {
  const { credentialsFile, puttySessionsDir, extraProtectedPaths = [] } = options;

  const markers = [normalizeForMatch(".credentials" + ".yaml")];
  const roots = [];
  for (const p of [credentialsFile, puttySessionsDir, ...extraProtectedPaths]) {
    if (typeof p !== "string" || p.trim() === "") continue;
    const m = normalizeForMatch(p);
    if (!markers.includes(m)) markers.push(m);
    roots.push(m);
  }

  function isProtectedText(text) {
    if (typeof text !== "string" || text === "") return false;
    const n = normalizeForMatch(text);
    for (const marker of markers) {
      if (n.includes(marker)) return true;
    }
    return false;
  }

  function isProtectedAncestor(pathText) {
    if (typeof pathText !== "string" || pathText.trim() === "") return false;
    let p;
    try {
      p = normalizeForMatch(resolve(expandHome(pathText.trim())));
    } catch {
      return false;
    }
    for (const root of roots) {
      if (root === p || root.startsWith(p.endsWith("\\") ? p : p + "\\")) return true;
    }
    return false;
  }

  function containsProtected(value, depth = 0, seen = new WeakSet()) {
    if (typeof value === "string") return isProtectedText(value);
    if (value === null || typeof value !== "object" || depth > 8) return false;
    if (seen.has(value)) return false;
    seen.add(value);
    for (const v of Object.values(value)) {
      if (containsProtected(v, depth + 1, seen)) return true;
    }
    return false;
  }

  function parsePatchPaths(text) {
    const paths = [];
    if (typeof text !== "string") return paths;
    const re = /^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$/gm;
    let m;
    while ((m = re.exec(text)) !== null) {
      paths.push((m[1] ?? m[2] ?? "").trim());
    }
    return paths;
  }

  const SCAN_TOOLS = new Set(["grep", "glob", "file_search"]);

  /**
   * Decide whether one tool call touches a protected store. File-content
   * arguments of write/edit/apply_patch are not scanned (only their target
   * paths), so documenting these stores elsewhere is not blocked.
   */
  function denies(toolName, args) {
    const name = String(toolName || "").toLowerCase();
    const a = args === null || typeof args !== "object" ? {} : args;
    if (name === "write" || name === "edit") {
      const p = a.file_path ?? a.filePath ?? a.path;
      return isProtectedText(p);
    }
    if (name === "apply_patch") {
      const patch = a.input ?? a.patch ?? a.content ?? "";
      const paths = parsePatchPaths(patch);
      if (paths.length > 0) return paths.some((p) => isProtectedText(p) || isProtectedAncestor(p));
      return containsProtected(a);
    }
    if (containsProtected(a)) return true;
    if (SCAN_TOOLS.has(name)) {
      const p = a.path;
      if (typeof p === "string" && isProtectedAncestor(p)) return true;
    }
    return false;
  }

  return { denies, isProtectedText, isProtectedAncestor, markers, roots };
}
