/**
 * Masking helpers: replace exact secret strings with `***` in DSH data
 * structures (content blocks, messages, prompt assemblies, tool decisions).
 * All functions are pure: they never mutate their input.
 */
export function walkStrings(value, rewrite, state, seen = new WeakSet()) {
  if (typeof value === "string") {
    const r = rewrite(value);
    if (r && r.count > 0) {
      state.changed = true;
      state.count += r.count;
      return r.text;
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return value;
    seen.add(value);
    let changed = false;
    const arr = value.map((item) => {
      const next = walkStrings(item, rewrite, state, seen);
      if (next !== item) changed = true;
      return next;
    });
    return changed ? arr : value;
  }
  if (value !== null && typeof value === "object") {
    if (value instanceof Date || value instanceof Uint8Array || (typeof Buffer !== "undefined" && Buffer.isBuffer(value))) {
      return value;
    }
    if (seen.has(value)) return value;
    seen.add(value);
    let changed = false;
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const next = walkStrings(v, rewrite, state, seen);
      if (next !== v) changed = true;
      out[k] = next;
    }
    return changed ? out : value;
  }
  return value;
}

function rewriteWith(vault) {
  return (s) => vault.maskText(s);
}

export function maskContent(content, vault) {
  const state = { changed: false, count: 0 };
  const next = walkStrings(content, rewriteWith(vault), state);
  return { content: state.changed ? next : content, count: state.count };
}

export function maskMessage(message, vault) {
  if (message === null || typeof message !== "object") return { message, count: 0 };
  const state = { changed: false, count: 0 };
  const content = walkStrings(message.content, rewriteWith(vault), state);
  return { message: state.changed ? { ...message, content } : message, count: state.count };
}

export function maskAssembly(assembly, vault) {
  if (assembly === null || typeof assembly !== "object") return { assembly, count: 0 };
  const state = { changed: false, count: 0 };
  const rewrite = rewriteWith(vault);

  const rewriteEntries = (entries) =>
    Array.isArray(entries)
      ? entries.map((entry) => {
          if (entry === null || typeof entry !== "object") return entry;
          const text = walkStrings(entry.text, rewrite, state);
          return text === entry.text ? entry : { ...entry, text };
        })
      : entries;

  const sections = rewriteEntries(assembly.sections);
  const contexts = rewriteEntries(assembly.contexts);
  let variables = assembly.variables;
  if (variables !== null && typeof variables === "object" && !Array.isArray(variables)) {
    let changed = false;
    const next = {};
    for (const [k, v] of Object.entries(variables)) {
      const nv = walkStrings(v, rewrite, state);
      if (nv !== v) changed = true;
      next[k] = nv;
    }
    if (changed) variables = next;
  }
  if (!state.changed) return { assembly, count: 0 };
  return { assembly: { ...assembly, sections, contexts, variables }, count: state.count };
}

export function maskPreStepDecision(decision, vault) {
  if (decision?.kind === "reject" || !Array.isArray(decision?.messages)) return { decision, count: 0 };
  let count = 0;
  let changed = false;
  const messages = decision.messages.map((message) => {
    const r = maskMessage(message, vault);
    if (r.count > 0) {
      changed = true;
      count += r.count;
    }
    return r.message;
  });
  return { decision: changed ? { ...decision, messages } : decision, count };
}

/**
 * Mask a tools/post-execute decision: content the model will read (decision
 * replacement content or result content), a block decision's feedback, and
 * attached contexts. A decision that already replaced `value` keeps content
 * untouched (registry rejects both) but its string leaves are masked in place.
 */
export function maskPostExecuteDecision(decision, result, vault) {
  if (decision === null || typeof decision !== "object") return { decision, count: 0 };
  const state = { changed: false, count: 0 };
  let out = decision;

  const patchField = (field, content) => {
    if (!Array.isArray(content)) return;
    const s = { changed: false, count: 0 };
    const next = walkStrings(content, rewriteWith(vault), s);
    if (!s.changed) return;
    state.changed = true;
    state.count += s.count;
    out = { ...out, [field]: next };
  };

  if (decision.kind === "block") {
    patchField("feedback", decision.feedback);
  } else if (decision.kind === "accept") {
    if (Object.hasOwn(decision, "value")) {
      const s = { changed: false, count: 0 };
      const next = walkStrings(decision.value, rewriteWith(vault), s);
      if (s.changed) {
        state.changed = true;
        state.count += s.count;
        out = { ...out, value: next };
      }
    } else {
      const content = Object.hasOwn(decision, "content") ? decision.content : result?.content;
      patchField("content", content);
    }
  }

  if (Array.isArray(decision.additionalContexts)) {
    let changed = false;
    let count = 0;
    const contexts = decision.additionalContexts.map((message) => {
      const r = maskMessage(message, vault);
      if (r.count > 0) {
        changed = true;
        count += r.count;
      }
      return r.message;
    });
    if (changed) {
      out = { ...out, additionalContexts: contexts };
      state.changed = true;
      state.count += count;
    }
  }
  return { decision: out, count: state.count };
}
