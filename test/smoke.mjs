import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  extractCredentialsSecrets,
  extractPuttySecrets,
  extractGenericSecrets,
  buildMaskVariants,
  createSecretVault,
  deriveDefaults,
} from "../src/sources.mjs";
import {
  maskAssembly,
  maskMessage,
  maskPreStepDecision,
  maskPostExecuteDecision,
} from "../src/mask.mjs";
import { createArgGuard } from "../src/guard.mjs";
import { apply, inject, name, resolveSettings } from "../src/index.mjs";

const credsYaml = [
  "version: 1",
  "records:",
  "  netshell/profiles:",
  "    payload:",
  "      version: 1",
  "      servers:",
  "        - id: srvtest",
  "          host: 192.0.2.10",
  "          user: demo",
  "          auth: password",
  "  deepseek-account-platform/default:",
  "    payload:",
  "      version: 1",
  "      token: tok-abcdef",
  "  client-connection/browser-session:",
  "    kind: client-connection",
  "    payload:",
  "      version: 1",
  "      secret: abc123secret",
  "refs:",
  "  NETSHELL_PW_SRVTEST: p%ss42",
  "  GOOGLE_API_KEY: AIzaTESTKEY123",
  "  DEEPSEEK_API_KEY: sk-test-token-xyz",
  "",
].join("\n");

const creds = extractCredentialsSecrets(credsYaml).sort();
assert.deepEqual(creds, ["AIzaTESTKEY123", "abc123secret", "p%ss42", "sk-test-token-xyz", "tok-abcdef"].sort());
assert.ok(!creds.includes("192.0.2.10"));
assert.ok(!creds.includes("demo"));

const puttyText = [
  "Present\\1\\",
  "HostName\\192.0.2.20\\",
  "Password\\s3cr%21t\\",
  "ProxyPassword\\pr0xy\\",
  "SSHLogOmitPasswords\\1\\",
  "",
].join("\n");
const putty = extractPuttySecrets(puttyText).sort();
assert.deepEqual(putty, ["pr0xy", "s3cr%21t", "s3cr!t"].sort());

const generic = extractGenericSecrets("API_TOKEN=abc987\nHOST=example.test\npassword: qwerty\n");
assert.deepEqual(generic.sort(), ["abc987", "qwerty"].sort());

const variants = buildMaskVariants(["a b", "**"], { minLength: 4 });
assert.equal(variants.length, 0);

const dir = mkdtempSync(join(tmpdir(), "secret-guard-"));
try {
  const sessions = join(dir, "Sessions");
  mkdirSync(sessions);
  const credentialsFile = join(dir, ".credentials" + ".yaml");
  writeFileSync(credentialsFile, credsYaml, "utf8");
  writeFileSync(join(sessions, "srv-demo"), puttyText, "utf8");
  const extraFile = join(dir, "extra.env");
  writeFileSync(extraFile, "API_TOKEN=extra-secret\n", "utf8");

  const vault = createSecretVault({
    credentialsFile,
    puttySessionsDir: sessions,
    extraSecretFiles: [extraFile],
    minLength: 4,
    ttlMs: 1000,
  });
  const stats = vault.stats();
  assert.ok(stats.values >= 8, `values: ${stats.values}`);

  assert.equal(vault.maskText("token is tok-abcdef here").text, "token is *** here");
  assert.equal(vault.maskText("raw s3cr%21t and s3cr!t").text, "raw *** and ***");
  assert.equal(vault.maskText("extra-secret").text, "***");
  assert.deepEqual(vault.maskText("nothing to hide"), { text: "nothing to hide", count: 0 });

  const content = [{ type: "text", text: "pw=p%ss42 and tok-abcdef" }];
  const mc = maskPostExecuteDecision({ kind: "accept" }, { content }, vault);
  assert.equal(mc.decision.content[0].text, "pw=*** and ***");
  assert.ok(mc.count >= 2);

  const block = maskPostExecuteDecision({ kind: "block", feedback: [{ type: "text", text: "saw tok-abcdef" }] }, { content: [] }, vault);
  assert.equal(block.decision.feedback[0].text, "saw ***");

  const msg = maskMessage({ role: "user", content: [{ type: "text", text: "abc123secret" }] }, vault);
  assert.equal(msg.message.content[0].text, "***");

  const preStep = maskPreStepDecision(
    { kind: "continue", messages: [{ role: "user", content: [{ type: "text", text: "sk-test-token-xyz" }] }] },
    vault,
  );
  assert.equal(preStep.decision.messages[0].content[0].text, "***");

  const asm = maskAssembly(
    { sections: [{ name: "one", text: "secret abc123secret" }], contexts: [], variables: { k: "AIzaTESTKEY123" } },
    vault,
  );
  assert.equal(asm.assembly.sections[0].text, "secret ***");
  assert.equal(asm.assembly.variables.k, "***");

  const guard = createArgGuard({
    credentialsFile,
    puttySessionsDir: sessions,
    extraProtectedPaths: [join(dir, "more", "vault.txt")],
  });

  assert.equal(guard.denies("read", { file_path: credentialsFile }), true);
  assert.equal(guard.denies("read", { file_path: join(sessions, "srv-demo") }), true);
  assert.equal(guard.denies("read", { file_path: join(dir, "notes.txt") }), false);
  assert.equal(guard.denies("write", { file_path: join(dir, "notes.txt"), content: "mentions " + credentialsFile }), false);
  assert.equal(guard.denies("write", { file_path: credentialsFile, content: "x" }), true);
  assert.equal(guard.denies("edit", { file_path: join(sessions, "srv-demo"), old_string: "a", new_string: "b" }), true);
  assert.equal(guard.denies("pwsh", { command: "Get-Content " + credentialsFile }), true);
  assert.equal(guard.denies("pwsh", { command: "Get-ChildItem " + join(sessions, "..") }), false);
  assert.equal(guard.denies("pwsh", { command: "echo hello" }), false);
  assert.equal(
    guard.denies("apply_patch", { input: "*** Begin Patch\n*** Update File: " + join(dir, "notes.txt") + "\n+x\n*** End Patch" }),
    false,
  );
  assert.equal(
    guard.denies("apply_patch", { input: "*** Begin Patch\n*** Add File: " + credentialsFile + "\n+x\n*** End Patch" }),
    true,
  );
  assert.equal(
    guard.denies("apply_patch", { input: "*** Begin Patch\n*** Update File: " + join(dir, "notes.txt") + "\n+mention " + join(sessions, "srv-demo") + "\n*** End Patch" }),
    false,
  );
  assert.equal(guard.denies("grep", { path: dir, pattern: "x" }), true);
  assert.equal(guard.denies("grep", { path: join(dir, "sub"), pattern: "x" }), false);
  assert.equal(guard.denies("glob", { path: join(dir, "sub"), pattern: "**/*" }), false);

  const defaults = deriveDefaults({ DSH_HOME: dir });
  assert.equal(defaults.credentialsFile, credentialsFile);
  assert.equal(defaults.puttySessionsDir, "");

  const vaultNoPutty = createSecretVault({ credentialsFile, puttySessionsDir: "", minLength: 4 });
  assert.ok(vaultNoPutty.stats().values >= 5);
  assert.equal(vaultNoPutty.stats().lastError, null);

  const guardNoPutty = createArgGuard({ credentialsFile });
  assert.equal(guardNoPutty.denies("read", { file_path: join(dir, "some", ".credentials" + ".yaml") }), true);
  assert.equal(guardNoPutty.denies("read", { file_path: join(dir, "notes.txt") }), false);

  assert.deepEqual(inject, ["tools"]);
  assert.equal(name, "dsh-secret-guard");
  assert.equal(resolveSettings(undefined).enabled, true);
  assert.equal(resolveSettings({ enabled: false }).enabled, false);
  assert.deepEqual(resolveSettings({ extraSecretFiles: "a.txt\n\nb.txt" }).extraSecretFiles, ["a.txt", "b.txt"]);
  assert.equal(resolveSettings({ enabled: { get: () => false } }).enabled, false);
  assert.equal(resolveSettings({ minSecretLength: 1 }).minSecretLength, 3);
  assert.equal(resolveSettings({ refreshTtlMs: 0 }).refreshTtlMs, 0);

  const events = [];
  const handlers = new Map();
  let registeredGuard = null;
  const fakeCtx = {
    on(event, fn, opts) {
      events.push({ event, opts });
      handlers.set(event, fn);
    },
    tools: {
      guard(fn) {
        registeredGuard = fn;
      },
    },
    logger: { info() {} },
  };
  apply(fakeCtx, {
    enabled: true,
    credentialsFile,
    puttySessionsDir: sessions,
    extraSecretFiles: [extraFile],
  });
  assert.deepEqual(
    events.map((e) => e.event).sort(),
    [
      "agent/pre-step",
      "loader/volatile-update",
      "system-prompt/assemble",
      "tools/post-execute",
      "tools/pre-execute",
    ],
  );
  assert.ok(events.every((e) => e.opts?.prepend === true));
  assert.equal(typeof registeredGuard, "function");
  assert.ok(registeredGuard({ name: "read", arguments: { file_path: credentialsFile } }).reason);
  assert.equal(registeredGuard({ name: "read", arguments: { file_path: join(dir, "notes.txt") } }), undefined);

  const pre = handlers.get("tools/pre-execute");
  const denied = await pre({ name: "read", arguments: { file_path: credentialsFile } }, async () => ({ kind: "allow" }));
  assert.equal(denied.kind, "deny");
  const allowed = await pre({ name: "read", arguments: { file_path: join(dir, "notes.txt") } }, async () => ({ kind: "allow" }));
  assert.equal(allowed.kind, "allow");

  const post = handlers.get("tools/post-execute");
  const masked = await post({ name: "pwsh" }, { content: [] }, async () => ({
    kind: "accept",
    content: [{ type: "text", text: "tok-abcdef" }],
  }));
  assert.equal(masked.content[0].text, "***");

  // Live settings: volatile fields and toggles take effect without re-apply.
  let guard2 = null;
  const fakeCtx2 = {
    on() {},
    tools: {
      guard(fn) {
        guard2 = fn;
      },
    },
    logger: { info() {} },
  };
  const liveConfig = {
    enabled: { get: () => true },
    guardTools: { get: () => true },
    credentialsFile: { get: () => credentialsFile },
    puttySessionsDir: { get: () => sessions },
    extraSecretFiles: { get: () => [] },
  };
  apply(fakeCtx2, liveConfig);
  assert.ok(guard2({ name: "read", arguments: { file_path: credentialsFile } }).reason);
  const toggles = { on: false };
  liveConfig.enabled = { get: () => toggles.on };
  assert.equal(guard2({ name: "read", arguments: { file_path: credentialsFile } }), undefined);
  toggles.on = true;
  liveConfig.guardTools = { get: () => false };
  assert.equal(guard2({ name: "read", arguments: { file_path: credentialsFile } }), undefined);
  liveConfig.guardTools = { get: () => true };
  liveConfig.extraProtectedPaths = { get: () => [join(dir, "more", "vault.txt")] };
  assert.ok(guard2({ name: "read", arguments: { file_path: join(dir, "more", "vault.txt") } }).reason);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("secret-guard smoke: OK");
