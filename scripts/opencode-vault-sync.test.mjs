import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  UsageError,
  acquireLock,
  buildCredentialId,
  isManagedCredentialIdForPool,
  normalizeStructuredMcpError,
  parseArgs,
  redactSecret,
  releaseLock,
  resolveOpencodeBin,
  runSync,
  sanitizeSegment,
  withLock,
} from "./opencode-vault-sync.mjs";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const SYNC_SCRIPT = join(THIS_DIR, "opencode-vault-sync.mjs");

const KEY_A_ID = "11111111-1111-4111-8111-111111111111";
const KEY_B_ID = "22222222-2222-4222-8222-222222222222";
const KEY_C_ID = "33333333-3333-4333-8333-333333333333";

const SECRET_A = "sk-live-secret-KEY-A-1111";
const SECRET_B = "sk-live-secret-KEY-B-2222";
const SECRET_C = "sk-live-secret-KEY-C-3333";

function execProcess(cmd, args, { env = process.env, stdinText, timeoutMs = 20_000 } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(cmd, args, { env, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 1_000).unref();
      rejectPromise(new Error(`Timed out: ${cmd} ${args.join(" ")}`));
    }, timeoutMs);
    timer.unref();
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      rejectPromise(err);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolvePromise({ code, signal, stdout, stderr });
    });
    if (stdinText !== undefined) {
      child.stdin.end(stdinText, "utf8");
    } else {
      child.stdin.end();
    }
  });
}

async function getFreePort() {
  return await new Promise((resolvePromise, rejectPromise) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      server.close((err) => {
        if (err) rejectPromise(err);
        else resolvePromise(addr.port);
      });
    });
  });
}

async function startOpencodeServe(opencodeBin, port, password, baseEnv) {
  const child = spawn(
    opencodeBin,
    ["serve", "--hostname", "127.0.0.1", "--port", String(port)],
    {
      env: { ...baseEnv, OPENCODE_PASSWORD: password },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  await new Promise((resolvePromise, rejectPromise) => {
    let out = "";
    let err = "";
    const timer = setTimeout(() => {
      rejectPromise(new Error(`Timed out starting opencode serve:${port}: ${err || out}`));
    }, 15_000);
    timer.unref();
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      out += chunk;
      if (out.includes("server listening on")) {
        clearTimeout(timer);
        resolvePromise();
      }
    });
    child.stderr.on("data", (chunk) => {
      err += chunk;
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      rejectPromise(new Error(`opencode serve exited early (${code}): ${err || out}`));
    });
  });
  return child;
}

async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise((resolvePromise) => {
    const force = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      resolvePromise();
    }, 3_000);
    force.unref();
    child.once("close", () => {
      clearTimeout(force);
      resolvePromise();
    });
    try {
      child.kill("SIGTERM");
    } catch {
      clearTimeout(force);
      resolvePromise();
    }
  });
}

async function writeMockBridge(dir, stateFile) {
  const bridgePath = join(dir, "mock-secret-vault-mcp.mjs");
  const source = `#!/usr/bin/env node
import * as fs from "node:fs";
import * as readline from "node:readline";

const STATE_FILE = ${JSON.stringify(stateFile)};

function readState() {
  return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
}
function writeState(state) {
  const tmp = STATE_FILE + ".tmp." + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, STATE_FILE);
}
function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\\n");
}
function toolResult(id, payload, isError = false) {
  send({
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: JSON.stringify(payload) }],
      isError,
    },
  });
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "mock-secret-vault-mcp", version: "0.1.0" },
      },
    });
    return;
  }
  if (req.method === "notifications/initialized" || req.method === "notifications/cancelled") {
    return;
  }
  if (req.method === "tools/call") {
    const state = readState();
    const { name, arguments: args = {} } = req.params || {};
    if (state.forcedError) {
      toolResult(req.id, state.forcedError, true);
      return;
    }
    if (args.pool !== state.pool) {
      toolResult(req.id, { code: "pool_not_found", message: "Pool not found" }, true);
      return;
    }
    if (name === "get_pool_status") {
      const active = state.keys[state.activeIndex];
      toolResult(req.id, {
        pool: state.pool,
        readiness: active ? "ready" : "all_exhausted",
        epoch: state.epoch,
        active_key_id: active?.key_id ?? null,
        active_key_label: active?.label ?? null,
        active_key_fingerprint: active?.fingerprint ?? null,
        healthy_count: state.keys.filter((k) => k.healthy).length,
        cooling_down_count: state.keys.filter((k) => !k.healthy).length,
        keys: state.keys.map(({ secret, ...rest }) => rest),
      });
      return;
    }
    if (name === "get_secret") {
      const active = state.keys[state.activeIndex];
      if (!active || !active.healthy) {
        toolResult(req.id, {
          code: "pool_exhausted",
          message: "All keys in pool are cooling down",
          pool: state.pool,
          cooling_down_count: state.keys.length,
          next_recovery_at: new Date(Date.now() + 300_000).toISOString(),
        }, true);
        return;
      }
      toolResult(req.id, {
        pool: state.pool,
        key_id: active.key_id,
        label: active.label,
        fingerprint: active.fingerprint,
        epoch: state.epoch,
        secret: active.secret,
        env_sync: [],
      });
      return;
    }
    if (name === "report_quota_exhausted") {
      const current = state.keys[state.activeIndex];
      if (!current) {
        toolResult(req.id, {
          code: "pool_exhausted",
          message: "All keys in pool are exhausted or unavailable",
          pool: state.pool,
          cooling_down_count: state.keys.length,
          next_recovery_at: new Date(Date.now() + 300_000).toISOString(),
        }, true);
        return;
      }
      if (current.key_id !== args.key_id) {
        toolResult(req.id, {
          outcome: "already_rotated",
          reported_key_id: args.key_id,
          pool: state.pool,
          key_id: current.key_id,
          label: current.label,
          fingerprint: current.fingerprint,
          epoch: state.epoch,
          secret: current.secret,
          env_sync: [],
        });
        return;
      }
      if (typeof args.observed_epoch === "number" && args.observed_epoch < state.epoch) {
        toolResult(req.id, {
          outcome: "stale_epoch",
          reported_key_id: args.key_id,
          pool: state.pool,
          key_id: current.key_id,
          label: current.label,
          fingerprint: current.fingerprint,
          epoch: state.epoch,
          secret: current.secret,
          env_sync: [],
        });
        return;
      }
      current.healthy = false;
      const nextIndex = state.keys.findIndex((k) => k.healthy);
      state.epoch += 1;
      if (nextIndex === -1) {
        state.activeIndex = -1;
        writeState(state);
        toolResult(req.id, {
          code: "pool_exhausted",
          message: "All keys in pool are exhausted or unavailable",
          pool: state.pool,
          reported_key_id: args.key_id,
          cooling_down_count: state.keys.length,
          next_recovery_at: new Date(Date.now() + 600_000).toISOString(),
        }, true);
        return;
      }
      state.activeIndex = nextIndex;
      const next = state.keys[nextIndex];
      writeState(state);
      toolResult(req.id, {
        outcome: "rotated",
        previous_key_id: args.key_id,
        pool: state.pool,
        key_id: next.key_id,
        label: next.label,
        fingerprint: next.fingerprint,
        epoch: state.epoch,
        secret: next.secret,
        env_sync: [],
      });
      return;
    }
  }
});
`;
  await fs.writeFile(bridgePath, source, { mode: 0o755 });
  return bridgePath;
}

test("deterministic credential IDs and prefix isolation across pools", () => {
  const id1 = buildCredentialId("opencode-pool-key", KEY_A_ID, SECRET_A);
  const id2 = buildCredentialId("opencode-pool-key", KEY_A_ID, SECRET_A);
  const idRotatedSecret = buildCredentialId("opencode-pool-key", KEY_A_ID, SECRET_B);
  const idOtherPool = buildCredentialId("opencode-pool-key-prod", KEY_A_ID, SECRET_A);

  assert.equal(id1, id2);
  assert.notEqual(id1, idRotatedSecret);
  assert.match(id1, /^sv-opencode-pool-key-11111111-[a-f0-9]{8}$/);
  assert.equal(isManagedCredentialIdForPool(id1, "opencode-pool-key"), true);
  assert.equal(isManagedCredentialIdForPool(idRotatedSecret, "opencode-pool-key"), true);
  // Must NOT match a credential belonging to a pool whose slug shares a prefix.
  assert.equal(isManagedCredentialIdForPool(idOtherPool, "opencode-pool-key"), false);
  // Must NOT match manual OpenCode accounts.
  assert.equal(isManagedCredentialIdForPool("cred_01JXYZ123456", "opencode-pool-key"), false);
  assert.equal(sanitizeSegment("  OpenCode/Pool! "), "opencode-pool");
});

test("secret redaction scrubs raw and JSON-escaped secret strings", () => {
  const weirdSecret = 'sk-super-"quoted"\\secret-9999';
  const rawErr = `import failed with ${weirdSecret} and escaped ${JSON.stringify(weirdSecret)}`;
  const scrubbed = redactSecret(rawErr, weirdSecret);
  assert.equal(scrubbed.includes(weirdSecret), false);
  assert.equal(scrubbed.includes('sk-super-\\"quoted\\"'), false);
  assert.equal(scrubbed.includes("[REDACTED]"), true);
});

test("parseArgs validates subcommands and flags", () => {
  assert.deepEqual(parseArgs(["--help"]), { help: true });
  assert.throws(() => parseArgs(["unknown", "--pool", "p"]), UsageError);
  assert.throws(() => parseArgs(["sync"]), UsageError);
  assert.throws(() => parseArgs(["rotate", "--pool", "p"]), UsageError);
  assert.throws(() => parseArgs(["rotate", "--pool", "p", "--key-id", KEY_A_ID, "--reason", "bogus"]), UsageError);
  assert.throws(() => parseArgs(["sync", "--pool", "p", "--timeout-ms", "0"]), UsageError);

  const parsed = parseArgs([
    "rotate",
    "--pool",
    "opencode-pool-key",
    "--key-id",
    KEY_A_ID,
    "--epoch",
    "3",
    "--reason",
    "rate_limit_429",
    "--retry-after",
    "120",
    "--no-prune",
    "--timeout-ms",
    "15000",
  ]);
  assert.equal(parsed.command, "rotate");
  assert.equal(parsed.pool, "opencode-pool-key");
  assert.equal(parsed.keyId, KEY_A_ID);
  assert.equal(parsed.epoch, 3);
  assert.equal(parsed.reason, "rate_limit_429");
  assert.equal(parsed.retryAfter, 120);
  assert.equal(parsed.prune, false);
  assert.equal(parsed.timeoutMs, 15000);
});

test("normalizeStructuredMcpError derives retryAfterSeconds and nextRecoveryAt", () => {
  const now = Date.parse("2027-01-01T00:00:00.000Z");
  const exhausted = normalizeStructuredMcpError(
    "opencode-pool-key",
    {
      code: "pool_exhausted",
      message: "All keys cooling",
      next_recovery_at: "2027-01-01T00:05:00.000Z",
    },
    now,
  );
  assert.equal(exhausted.status, "pool_exhausted");
  assert.equal(exhausted.retryAfterSeconds, 300);
  assert.equal(exhausted.nextRecoveryAt, "2027-01-01T00:05:00.000Z");

  const breaker = normalizeStructuredMcpError(
    "opencode-pool-key",
    {
      code: "circuit_breaker_open",
      retry_after_seconds: 45,
      message: "Breaker open",
    },
    now,
  );
  assert.equal(breaker.status, "circuit_breaker_open");
  assert.equal(breaker.retryAfterSeconds, 45);
  assert.equal(breaker.nextRecoveryAt, "2027-01-01T00:00:45.000Z");
});

test("atomic lock serializes concurrent callers and recovers dead-PID or expired locks", async (t) => {
  const dir = await fs.mkdtemp(join(tmpdir(), "sv-lock-test-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const lockDir = join(dir, "sync.lock");

  // 1. Serialization under concurrency.
  let active = 0;
  let maxActive = 0;
  const order = [];
  await Promise.all(
    [1, 2, 3].map((id) =>
      withLock(lockDir, { waitMs: 5_000 }, async () => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        order.push(`start-${id}`);
        await new Promise((r) => setTimeout(r, 60));
        order.push(`end-${id}`);
        active -= 1;
      }),
    ),
  );
  assert.equal(maxActive, 1);
  assert.equal(order.length, 6);

  // 2. Dead-PID stale lock recovery.
  const deadChild = await execProcess(process.execPath, ["-e", "console.log(process.pid)"]);
  const deadPid = Number(deadChild.stdout.trim());
  assert.ok(deadPid > 0);
  await fs.mkdir(lockDir, { mode: 0o700 });
  await fs.writeFile(
    join(lockDir, "owner.json"),
    JSON.stringify({
      pid: deadPid,
      token: "dead-owner",
      createdAt: new Date().toISOString(),
      createdAtMs: Date.now(),
    }),
  );
  const reclaimed = await acquireLock(lockDir, { waitMs: 3_000, staleMs: 60_000 });
  await releaseLock(reclaimed);

  // 3. Age-expired lock recovery does not allow old owner to release new owner's lock.
  await fs.mkdir(lockDir, { mode: 0o700 });
  const staleHandle = { lockDir, token: "old-token" };
  await fs.writeFile(
    join(lockDir, "owner.json"),
    JSON.stringify({
      pid: process.pid,
      token: staleHandle.token,
      createdAt: new Date(Date.now() - 10_000).toISOString(),
      createdAtMs: Date.now() - 10_000,
    }),
  );
  const freshHandle = await acquireLock(lockDir, { waitMs: 3_000, staleMs: 50 });
  await releaseLock(staleHandle); // Must NOT delete freshHandle's lock!
  const currentOwner = JSON.parse(await fs.readFile(join(lockDir, "owner.json"), "utf8"));
  assert.equal(currentOwner.token, freshHandle.token);
  await releaseLock(freshHandle);
});

test("runSync redacts raw secret if opencode CLI fails and echoes stdin", async (t) => {
  const dir = await fs.mkdtemp(join(tmpdir(), "sv-redact-test-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));

  const stateFile = join(dir, "vault-state.json");
  await fs.writeFile(
    stateFile,
    JSON.stringify({
      pool: "opencode-pool-key",
      epoch: 1,
      activeIndex: 0,
      keys: [
        {
          key_id: KEY_A_ID,
          label: "Key A",
          fingerprint: "sk-l...1111",
          secret: SECRET_A,
          healthy: true,
        },
      ],
    }),
  );
  const bridge = await writeMockBridge(dir, stateFile);
  const fakeOpencode = join(dir, "fake-opencode.sh");
  await fs.writeFile(
    fakeOpencode,
    `#!/bin/sh
payload=$(cat)
echo "boom echoing stdin: $payload" >&2
exit 1
`,
    { mode: 0o755 },
  );

  await assert.rejects(
    () =>
      runSync({
        pool: "opencode-pool-key",
        integration: "opencode-go",
        bridge,
        opencode: fakeOpencode,
        lockDir: join(dir, "lock"),
        prune: true,
        timeoutMs: 10_000,
      }),
    (err) => {
      assert.equal(err.message.includes(SECRET_A), false, "Raw secret leaked in error!");
      assert.equal(err.message.includes("[REDACTED]"), true);
      return true;
    },
  );
});

test("live two-server OpenCode v2.7.0 hot-swap, pruning, concurrency, and structured errors", async (t) => {
  const opencodeBin = await resolveOpencodeBin();
  const dir = await fs.mkdtemp(join(tmpdir(), "sv-opencode-e2e-"));
  const children = [];

  const env = {
    ...process.env,
    HOME: join(dir, "home"),
    XDG_DATA_HOME: join(dir, "data"),
    XDG_CONFIG_HOME: join(dir, "cfg"),
    XDG_CACHE_HOME: join(dir, "cache"),
    XDG_STATE_HOME: join(dir, "state"),
  };

  // Mock LLM endpoint recording every Authorization header received.
  const seenAuth = [];
  const mockLlm = createServer((req, res) => {
    seenAuth.push({
      url: req.url,
      auth: req.headers.authorization || req.headers["x-api-key"] || null,
    });
    res.writeHead(401, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { message: "mock llm auth capture" } }));
  });
  await new Promise((resolvePromise) => mockLlm.listen(0, "127.0.0.1", resolvePromise));
  const mockPort = mockLlm.address().port;

  t.after(async () => {
    for (const child of children) {
      await stopChild(child);
    }
    await new Promise((r) => mockLlm.close(r));
    await fs.rm(dir, { recursive: true, force: true });
  });

  await fs.mkdir(join(env.XDG_CONFIG_HOME, "opencode"), { recursive: true });
  await fs.writeFile(
    join(env.XDG_CONFIG_HOME, "opencode", "opencode.json"),
    JSON.stringify({
      provider: {
        "opencode-go": {
          options: { baseURL: `http://127.0.0.1:${mockPort}/v1` },
          models: {
            "deepseek-v4.1-flash": {
              name: "DeepSeek Test",
            },
          },
        },
      },
    }),
  );

  // Pre-seed a manual user account that MUST survive all sv-* pruning operations.
  const manualSeed = await execProcess(
    opencodeBin,
    ["auth", "import", "--standalone"],
    {
      env,
      stdinText: JSON.stringify([
        {
          id: "cred_manual_keepme",
          integrationID: "opencode-go",
          label: "My Personal Account",
          active: true,
          value: { type: "key", key: "sk-manual-never-delete" },
        },
      ]),
    },
  );
  assert.equal(manualSeed.code, 0, manualSeed.stderr);

  // Start TWO password-protected `opencode serve` processes BEFORE syncing any Secret Vault keys.
  // Note: opencode-vault-sync.mjs is NEVER given OPENCODE_PASSWORD or server ports.
  const port1 = await getFreePort();
  const port2 = await getFreePort();
  const pw1 = "test-server-password-1";
  const pw2 = "test-server-password-2";
  const [server1, server2] = await Promise.all([
    startOpencodeServe(opencodeBin, port1, pw1, env),
    startOpencodeServe(opencodeBin, port2, pw2, env),
  ]);
  children.push(server1, server2);
  const pid1 = server1.pid;
  const pid2 = server2.pid;

  const probeServerKey = async (port, password) => {
    const startIdx = seenAuth.length;
    const res = await execProcess(
      opencodeBin,
      [
        "run",
        "--server",
        `http://127.0.0.1:${port}`,
        "--model",
        "opencode-go/deepseek-v4.1-flash",
        "hi",
      ],
      { env: { ...env, OPENCODE_PASSWORD: password }, timeoutMs: 15_000 },
    );
    const captured = seenAuth.slice(startIdx).map((e) => e.auth).filter(Boolean);
    assert.ok(
      captured.length > 0,
      `Expected mock LLM request from server on port ${port} (exit=${res.code}, err=${res.stderr})`,
    );
    return captured[0];
  };

  const listOpencodeIds = async () => {
    const res = await execProcess(
      opencodeBin,
      ["auth", "list", "--format", "json", "--standalone"],
      { env },
    );
    assert.equal(res.code, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    const entry = parsed.find((item) => item.id === "opencode-go");
    return (entry?.connections ?? []).map((c) => c.id);
  };

  // Write mock secret-vault-mcp state with 3 keys (A, B, C).
  const stateFile = join(dir, "vault-state.json");
  await fs.writeFile(
    stateFile,
    JSON.stringify({
      pool: "opencode-pool-key",
      epoch: 1,
      activeIndex: 0,
      keys: [
        { key_id: KEY_A_ID, label: "Key A", fingerprint: "sk-l...1111", secret: SECRET_A, healthy: true },
        { key_id: KEY_B_ID, label: "Key B", fingerprint: "sk-l...2222", secret: SECRET_B, healthy: true },
        { key_id: KEY_C_ID, label: "Key C", fingerprint: "sk-l...3333", secret: SECRET_C, healthy: true },
      ],
    }),
  );
  const bridge = await writeMockBridge(dir, stateFile);
  const lockDir = join(dir, "opencode-vault-sync.lock");
  const commonArgs = [
    "--pool",
    "opencode-pool-key",
    "--bridge",
    bridge,
    "--opencode",
    opencodeBin,
    "--lock-dir",
    lockDir,
  ];

  // 1. status does not mutate credentials.
  const statusRes = await execProcess(process.execPath, [SYNC_SCRIPT, "status", ...commonArgs], {
    env,
  });
  assert.equal(statusRes.code, 0, statusRes.stderr);
  const statusJson = JSON.parse(statusRes.stdout);
  assert.equal(statusJson.status, "ok");
  assert.equal(statusJson.activeKeyId, KEY_A_ID);
  assert.equal(statusRes.stdout.includes(SECRET_A), false);

  // 2. sync activates Key A on BOTH already-running servers without restart.
  const syncRes = await execProcess(process.execPath, [SYNC_SCRIPT, "sync", ...commonArgs], {
    env,
  });
  assert.equal(syncRes.code, 0, syncRes.stderr);
  assert.equal(syncRes.stdout.includes(SECRET_A), false);
  assert.equal(syncRes.stderr.includes(SECRET_A), false);
  const syncJson = JSON.parse(syncRes.stdout);
  assert.equal(syncJson.status, "synced");
  assert.equal(syncJson.keyId, KEY_A_ID);
  assert.equal(syncJson.epoch, 1);
  assert.equal(syncJson.credentialId, buildCredentialId("opencode-pool-key", KEY_A_ID, SECRET_A));

  assert.equal(await probeServerKey(port1, pw1), `Bearer ${SECRET_A}`);
  assert.equal(await probeServerKey(port2, pw2), `Bearer ${SECRET_A}`);
  assert.equal(server1.pid, pid1);
  assert.equal(server2.pid, pid2);

  // 3. rotate switches Key A -> Key B on live servers, prunes Key A, and preserves manual account.
  const rot1 = await execProcess(
    process.execPath,
    [
      SYNC_SCRIPT,
      "rotate",
      ...commonArgs,
      "--key-id",
      KEY_A_ID,
      "--epoch",
      "1",
      "--reason",
      "rate_limit_429",
    ],
    { env },
  );
  assert.equal(rot1.code, 0, rot1.stderr);
  assert.equal(rot1.stdout.includes(SECRET_B), false);
  const rot1Json = JSON.parse(rot1.stdout);
  assert.equal(rot1Json.status, "rotated");
  assert.equal(rot1Json.keyId, KEY_B_ID);
  assert.equal(rot1Json.epoch, 2);
  assert.deepEqual(rot1Json.prunedIds, [syncJson.credentialId]);

  assert.equal(await probeServerKey(port1, pw1), `Bearer ${SECRET_B}`);
  assert.equal(await probeServerKey(port2, pw2), `Bearer ${SECRET_B}`);
  const idsAfterRot1 = await listOpencodeIds();
  assert.deepEqual(idsAfterRot1.sort(), ["cred_manual_keepme", rot1Json.credentialId].sort());

  // 4. Three concurrent rotate calls for Key B serialize cleanly into 1 rotated + 2 already_rotated (Key C).
  const concurrent = await Promise.all(
    [1, 2, 3].map(() =>
      execProcess(
        process.execPath,
        [
          SYNC_SCRIPT,
          "rotate",
          ...commonArgs,
          "--key-id",
          KEY_B_ID,
          "--epoch",
          "2",
          "--reason",
          "quota_exceeded",
        ],
        { env, timeoutMs: 30_000 },
      ),
    ),
  );
  for (const r of concurrent) {
    assert.equal(r.code, 0, `Concurrent rotate failed: ${r.stderr}`);
    assert.equal(r.stdout.includes(SECRET_C), false);
    assert.equal(r.stderr.includes(SECRET_C), false);
  }
  const outcomes = concurrent.map((r) => JSON.parse(r.stdout));
  const rotatedCount = outcomes.filter((o) => o.status === "rotated").length;
  const alreadyCount = outcomes.filter((o) => o.status === "already_rotated").length;
  assert.equal(rotatedCount, 1);
  assert.equal(alreadyCount, 2);
  for (const o of outcomes) {
    assert.equal(o.keyId, KEY_C_ID);
    assert.equal(o.epoch, 3);
  }

  assert.equal(await probeServerKey(port1, pw1), `Bearer ${SECRET_C}`);
  assert.equal(await probeServerKey(port2, pw2), `Bearer ${SECRET_C}`);
  const idsAfterRot2 = await listOpencodeIds();
  const keyCCredId = buildCredentialId("opencode-pool-key", KEY_C_ID, SECRET_C);
  assert.deepEqual(idsAfterRot2.sort(), ["cred_manual_keepme", keyCCredId].sort());

  // 5. stale_epoch returns active Key C cleanly.
  const staleRes = await execProcess(
    process.execPath,
    [SYNC_SCRIPT, "rotate", ...commonArgs, "--key-id", KEY_C_ID, "--epoch", "1"],
    { env },
  );
  assert.equal(staleRes.code, 0, staleRes.stderr);
  const staleJson = JSON.parse(staleRes.stdout);
  assert.equal(staleJson.status, "stale_epoch");
  assert.equal(staleJson.keyId, KEY_C_ID);
  assert.equal(staleJson.epoch, 3);

  // 6. Rotating the last healthy key returns structured pool_exhausted with exit 0 and no raw secret.
  const exhaustedRes = await execProcess(
    process.execPath,
    [SYNC_SCRIPT, "rotate", ...commonArgs, "--key-id", KEY_C_ID, "--epoch", "3"],
    { env },
  );
  assert.equal(exhaustedRes.code, 0, exhaustedRes.stderr);
  const exhaustedJson = JSON.parse(exhaustedRes.stdout);
  assert.equal(exhaustedJson.status, "pool_exhausted");
  assert.equal(exhaustedJson.code, "pool_exhausted");
  assert.ok(exhaustedJson.nextRecoveryAt);
  assert.ok(exhaustedJson.retryAfterSeconds > 0);
  assert.equal(exhaustedRes.stdout.includes(SECRET_C), false);

  // 7. circuit_breaker_open returns structured JSON with retryAfterSeconds and exit 0.
  const state = JSON.parse(await fs.readFile(stateFile, "utf8"));
  state.forcedError = {
    code: "circuit_breaker_open",
    pool: "opencode-pool-key",
    retry_after_seconds: 55,
    window_limit: 5,
    message: "Rotation circuit breaker is open for pool",
  };
  await fs.writeFile(stateFile, JSON.stringify(state));

  const breakerRes = await execProcess(
    process.execPath,
    [SYNC_SCRIPT, "rotate", ...commonArgs, "--key-id", KEY_C_ID, "--epoch", "4"],
    { env },
  );
  assert.equal(breakerRes.code, 0, breakerRes.stderr);
  const breakerJson = JSON.parse(breakerRes.stdout);
  assert.equal(breakerJson.status, "circuit_breaker_open");
  assert.equal(breakerJson.code, "circuit_breaker_open");
  assert.equal(breakerJson.retryAfterSeconds, 55);
  assert.ok(breakerJson.nextRecoveryAt);

  // Live servers remained on original PIDs throughout the entire test.
  assert.equal(server1.exitCode, null);
  assert.equal(server2.exitCode, null);
});
