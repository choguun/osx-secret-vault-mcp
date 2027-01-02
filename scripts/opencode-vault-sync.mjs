#!/usr/bin/env node

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { constants as fsConstants, realpathSync } from "node:fs";
import * as fs from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const DEFAULT_INTEGRATION = "opencode-go";
export const DEFAULT_BRIDGE_PATH =
  "/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp";
export const DEFAULT_TIMEOUT_MS = 20_000;
export const DEFAULT_LOCK_WAIT_MS = 15_000;
export const DEFAULT_LOCK_STALE_MS = 60_000;

export const VALID_EXHAUSTION_REASONS = new Set([
  "rate_limit_429",
  "quota_exceeded",
  "billing_disabled",
  "invalid_auth_401",
  "manual",
]);

const STRUCTURED_ERROR_STATUS_BY_CODE = new Map([
  ["pool_exhausted", "pool_exhausted"],
  ["circuit_breaker_open", "circuit_breaker_open"],
  ["approval_denied", "approval_denied"],
  ["approval_timed_out", "approval_timed_out"],
  ["pool_not_found", "pool_not_found"],
  ["key_not_found", "key_not_found"],
  ["keychain_missing_secret", "keychain_error"],
  ["keychain_error", "keychain_error"],
]);

const USAGE = `Usage:
  opencode-vault-sync.mjs sync --pool <slug> [options]
  opencode-vault-sync.mjs rotate --pool <slug> --key-id <uuid> [--epoch <n>] [--reason <reason>] [--retry-after <sec>] [--reset-at <iso>] [options]
  opencode-vault-sync.mjs status --pool <slug> [options]

Options:
  --integration <id>    OpenCode integration ID (default: ${DEFAULT_INTEGRATION})
  --bridge <path>       Path to secret-vault-mcp binary (default: ${DEFAULT_BRIDGE_PATH})
  --socket <path>       Optional Unix domain socket path forwarded to secret-vault-mcp
  --no-autolaunch       Forward --no-autolaunch to secret-vault-mcp
  --opencode <path>     Path to opencode CLI binary (auto-resolved if omitted)
  --lock-dir <path>     Atomic lock directory path (default: ~/.t3-swarm/opencode-vault-sync.lock)
  --no-prune            Skip pruning older sv-<pool>-* credentials after switching
  --timeout-ms <ms>     Per-command timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS})
  -h, --help            Show this help message
`;

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
  }
}

export function sanitizeSegment(value, fallback = "pool") {
  const cleaned = String(value ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned === "" ? fallback : cleaned.slice(0, 48);
}

export function credentialPrefixForPool(pool) {
  return `sv-${sanitizeSegment(pool, "pool")}-`;
}

export function buildCredentialId(pool, keyId, secret) {
  const idPrefix = credentialPrefixForPool(pool);
  const keyPart = sanitizeSegment(keyId, "key")
    .replace(/[^a-z0-9]/g, "")
    .slice(0, 8) || "key";
  const secretHash = createHash("sha256")
    .update(String(secret), "utf8")
    .digest("hex")
    .slice(0, 8);
  return `${idPrefix}${keyPart}-${secretHash}`;
}

export function isManagedCredentialIdForPool(credentialId, pool) {
  if (typeof credentialId !== "string") return false;
  const prefix = credentialPrefixForPool(pool);
  if (!credentialId.startsWith(prefix)) return false;
  const suffix = credentialId.slice(prefix.length);
  return /^[a-z0-9]{1,8}-[a-f0-9]{8}$/.test(suffix);
}

export function redactSecret(text, secrets) {
  let output = String(text ?? "");
  const values = Array.isArray(secrets) ? secrets : [secrets];
  for (const raw of values) {
    if (typeof raw !== "string" || raw.length === 0) continue;
    output = output.split(raw).join("[REDACTED]");
    const jsonEscaped = JSON.stringify(raw).slice(1, -1);
    if (jsonEscaped && jsonEscaped !== raw) {
      output = output.split(jsonEscaped).join("[REDACTED]");
    }
  }
  return output;
}

function parseNonNegativeInt(raw, flagName) {
  if (!/^\d+$/.test(String(raw))) {
    throw new UsageError(`Invalid ${flagName}: expected non-negative integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new UsageError(`Invalid ${flagName}: out of safe integer range`);
  }
  return value;
}

function parsePositiveInt(raw, flagName) {
  const value = parseNonNegativeInt(raw, flagName);
  if (value < 1) {
    throw new UsageError(`Invalid ${flagName}: expected positive integer`);
  }
  return value;
}

export function parseArgs(argv) {
  const args = [...argv];
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    return { help: true };
  }

  const command = args.shift();
  if (!["sync", "rotate", "status"].includes(command)) {
    throw new UsageError(`Unknown subcommand "${command}". Expected sync, rotate, or status.`);
  }

  const options = {
    help: false,
    command,
    pool: undefined,
    keyId: undefined,
    epoch: undefined,
    reason: undefined,
    retryAfter: undefined,
    resetAt: undefined,
    integration: DEFAULT_INTEGRATION,
    bridge: process.env.SECRET_VAULT_MCP_BIN || DEFAULT_BRIDGE_PATH,
    socket: undefined,
    noAutolaunch: false,
    opencode: undefined,
    lockDir: join(homedir(), ".t3-swarm", "opencode-vault-sync.lock"),
    prune: true,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };

  const requireValue = (flag) => {
    if (args.length === 0) {
      throw new UsageError(`Missing value for ${flag}`);
    }
    return args.shift();
  };

  while (args.length > 0) {
    const flag = args.shift();
    switch (flag) {
      case "--pool":
        options.pool = requireValue(flag);
        break;
      case "--key-id":
        options.keyId = requireValue(flag);
        break;
      case "--epoch":
        options.epoch = parseNonNegativeInt(requireValue(flag), "--epoch");
        break;
      case "--reason": {
        const reason = requireValue(flag);
        if (!VALID_EXHAUSTION_REASONS.has(reason)) {
          throw new UsageError(
            `Invalid --reason "${reason}". Valid values: ${[...VALID_EXHAUSTION_REASONS].join(", ")}`,
          );
        }
        options.reason = reason;
        break;
      }
      case "--retry-after":
        options.retryAfter = parsePositiveInt(requireValue(flag), "--retry-after");
        break;
      case "--reset-at": {
        const raw = requireValue(flag);
        if (Number.isNaN(Date.parse(raw))) {
          throw new UsageError(`Invalid --reset-at "${raw}": expected ISO-8601 timestamp`);
        }
        options.resetAt = raw;
        break;
      }
      case "--integration":
        options.integration = requireValue(flag);
        break;
      case "--bridge":
        options.bridge = requireValue(flag);
        break;
      case "--socket":
        options.socket = requireValue(flag);
        break;
      case "--no-autolaunch":
        options.noAutolaunch = true;
        break;
      case "--opencode":
        options.opencode = requireValue(flag);
        break;
      case "--lock-dir":
        options.lockDir = requireValue(flag);
        break;
      case "--no-prune":
        options.prune = false;
        break;
      case "--timeout-ms":
        options.timeoutMs = parsePositiveInt(requireValue(flag), "--timeout-ms");
        break;
      default:
        throw new UsageError(`Unknown option "${flag}"`);
    }
  }

  if (!options.pool || options.pool.trim() === "") {
    throw new UsageError("Missing required flag --pool <slug>");
  }
  if (!options.integration || options.integration.trim() === "") {
    throw new UsageError("Invalid --integration: must be non-empty");
  }
  if (command === "rotate" && (!options.keyId || options.keyId.trim() === "")) {
    throw new UsageError("Missing required flag --key-id <uuid> for rotate");
  }

  return options;
}

const sleepMs = (ms) => new Promise((resolvePromise) => setTimeout(resolvePromise, ms));

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err && err.code === "ESRCH") return false;
    return true; // EPERM means process exists under another user.
  }
}

async function trySweepStaleLock(lockDir, staleMs) {
  const ownerPath = join(lockDir, "owner.json");
  let isStale = false;
  try {
    const raw = await fs.readFile(ownerPath, "utf8");
    const parsed = JSON.parse(raw);
    const createdAtMs =
      typeof parsed.createdAtMs === "number"
        ? parsed.createdAtMs
        : Date.parse(parsed.createdAt ?? "");
    const ageMs = Number.isFinite(createdAtMs) ? Date.now() - createdAtMs : Infinity;
    if (!isPidAlive(parsed.pid) || ageMs > staleMs) {
      isStale = true;
    }
  } catch (err) {
    // Either owner.json was not written yet (race with lock creator) or is corrupt.
    // Only consider it stale if the lock directory itself has aged past staleMs.
    try {
      const stats = await fs.stat(lockDir);
      if (Date.now() - stats.mtimeMs > staleMs) {
        isStale = true;
      }
    } catch {
      return false;
    }
  }

  if (!isStale) return false;

  const trashPath = `${lockDir}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
  try {
    await fs.rename(lockDir, trashPath);
  } catch {
    return false;
  }
  await fs.rm(trashPath, { recursive: true, force: true }).catch(() => {});
  return true;
}

export async function acquireLock(
  lockDir,
  { waitMs = DEFAULT_LOCK_WAIT_MS, staleMs = DEFAULT_LOCK_STALE_MS } = {},
) {
  await fs.mkdir(dirname(lockDir), { recursive: true, mode: 0o700 });
  const deadline = Date.now() + waitMs;
  const token = `${process.pid}-${Date.now()}-${randomBytes(6).toString("hex")}`;

  while (true) {
    try {
      await fs.mkdir(lockDir, { mode: 0o700 });
      const ownerPayload = JSON.stringify({
        pid: process.pid,
        token,
        createdAt: new Date().toISOString(),
        createdAtMs: Date.now(),
      });
      await fs.writeFile(join(lockDir, "owner.json"), ownerPayload, { mode: 0o600 });
      return { lockDir, token };
    } catch (err) {
      if (!err || err.code !== "EEXIST") {
        throw err;
      }
      const swept = await trySweepStaleLock(lockDir, staleMs);
      if (swept) continue;
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting ${waitMs}ms for lock at ${lockDir}`);
      }
      const jitter = 40 + Math.floor(Math.random() * 80);
      await sleepMs(Math.min(jitter, Math.max(10, deadline - Date.now())));
    }
  }
}

export async function releaseLock(handle) {
  if (!handle) return;
  const { lockDir, token } = handle;
  const ownerPath = join(lockDir, "owner.json");
  try {
    const raw = await fs.readFile(ownerPath, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed.token !== token) {
      return; // Lock was reclaimed by someone else; do not delete theirs.
    }
  } catch {
    return;
  }
  await fs.rm(lockDir, { recursive: true, force: true }).catch(() => {});
}

export async function withLock(lockDir, options, fn) {
  const handle = await acquireLock(lockDir, options);
  try {
    return await fn();
  } finally {
    await releaseLock(handle);
  }
}

async function isExecutable(candidate) {
  try {
    await fs.access(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export async function resolveOpencodeBin(explicit, env = process.env) {
  if (explicit && explicit.trim() !== "") return explicit;
  if (env.OPENCODE_BIN && env.OPENCODE_BIN.trim() !== "") return env.OPENCODE_BIN;
  const home = env.HOME || homedir();
  const candidates = [
    "/opt/homebrew/bin/opencode",
    "/usr/local/bin/opencode",
    join(home, ".opencode", "bin", "opencode"),
  ];
  for (const candidate of candidates) {
    if (await isExecutable(candidate)) {
      return candidate;
    }
  }
  return "opencode";
}

function runCommand(command, args, { stdinText, timeoutMs = DEFAULT_TIMEOUT_MS, env = process.env, secrets = [] } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env,
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 1_000).unref();
      rejectPromise(
        new Error(
          redactSecret(
            `Command timed out after ${timeoutMs}ms: ${command} ${args.join(" ")}`,
            secrets,
          ),
        ),
      );
    }, timeoutMs);
    timer.unref();

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectPromise(
        new Error(redactSecret(`Failed to spawn ${command}: ${err.message}`, secrets)),
      );
    });
    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code === 0) {
        resolvePromise({ stdout, stderr, code });
      } else {
        const detail = redactSecret(
          (stderr || stdout || `exit code ${code ?? signal}`).trim(),
          secrets,
        );
        rejectPromise(
          new Error(
            `${command} ${args.join(" ")} failed (code=${code}, signal=${signal}): ${detail}`,
          ),
        );
      }
    });

    child.stdin.on("error", () => {});
    if (stdinText !== undefined) {
      child.stdin.end(stdinText, "utf8");
    } else {
      child.stdin.end();
    }
  });
}

export function parseMcpToolResponse(rpcResponse) {
  if (!rpcResponse || typeof rpcResponse !== "object") {
    throw new Error("Invalid JSON-RPC response from secret-vault-mcp");
  }
  if (rpcResponse.error) {
    const code = rpcResponse.error.code ?? "rpc_error";
    const msg = rpcResponse.error.message ?? "JSON-RPC error";
    throw new Error(`MCP JSON-RPC error (${code}): ${msg}`);
  }
  const result = rpcResponse.result;
  if (!result || typeof result !== "object") {
    throw new Error("Missing result in MCP tools/call response");
  }
  const isError = Boolean(result.isError);
  const firstText = Array.isArray(result.content)
    ? result.content.find((entry) => entry && entry.type === "text" && typeof entry.text === "string")?.text
    : undefined;
  if (typeof firstText !== "string") {
    throw new Error("MCP tool response did not contain a text content block");
  }
  let payload;
  try {
    payload = JSON.parse(firstText);
  } catch {
    throw new Error(`MCP tool response text is not valid JSON: ${firstText.slice(0, 200)}`);
  }
  return { isError, payload };
}

export async function callSecretVaultMcp({
  bridge,
  socket,
  noAutolaunch = false,
  toolName,
  toolArgs,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  env = process.env,
}) {
  const bridgeArgs = [];
  if (socket) {
    bridgeArgs.push("--socket", socket);
  }
  if (noAutolaunch) {
    bridgeArgs.push("--no-autolaunch");
  }

  return await new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(bridge, bridgeArgs, {
      stdio: ["pipe", "pipe", "pipe"],
      env,
    });

    let settled = false;
    let buffer = "";
    let stderr = "";
    let toolSent = false;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        rejectPromise(err);
      } else {
        resolvePromise(value);
      }
    };

    const shutdownChild = () => {
      try {
        child.stdin.end();
      } catch {
        // ignore
      }
      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore
        }
      }, 1_000);
      killTimer.unref();
      child.once("close", () => clearTimeout(killTimer));
    };

    const timer = setTimeout(() => {
      if (settled) return;
      if (toolSent) {
        try {
          child.stdin.write(
            `${JSON.stringify({
              jsonrpc: "2.0",
              method: "notifications/cancelled",
              params: { requestId: 2, reason: "timeout" },
            })}\n`,
          );
        } catch {
          // ignore
        }
      }
      try {
        child.stdin.end();
      } catch {
        // ignore
      }
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }, 1_000).unref();
      finish(new Error(`Timed out after ${timeoutMs}ms waiting for secret-vault-mcp (${toolName})`));
    }, timeoutMs);
    timer.unref();

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.stdin.on("error", () => {});

    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      while (true) {
        const newlineIndex = buffer.indexOf("\n");
        if (newlineIndex === -1) break;
        const line = buffer.slice(0, newlineIndex).trim();
        buffer = buffer.slice(newlineIndex + 1);
        if (line === "") continue;

        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }

        if (msg.id === 1) {
          if (msg.error) {
            shutdownChild();
            finish(
              new Error(
                `MCP initialize failed (${msg.error.code}): ${msg.error.message}`,
              ),
            );
            return;
          }
          if (!toolSent) {
            toolSent = true;
            const initialized = JSON.stringify({
              jsonrpc: "2.0",
              method: "notifications/initialized",
            });
            const callReq = JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              method: "tools/call",
              params: {
                name: toolName,
                arguments: toolArgs,
              },
            });
            child.stdin.write(`${initialized}\n${callReq}\n`);
          }
        } else if (msg.id === 2) {
          shutdownChild();
          try {
            const parsed = parseMcpToolResponse(msg);
            finish(null, parsed);
          } catch (err) {
            finish(err);
          }
          return;
        }
      }
    });

    child.on("error", (err) => {
      finish(new Error(`Failed to spawn secret-vault-mcp (${bridge}): ${err.message}`));
    });

    child.on("close", (code, signal) => {
      if (!settled) {
        const detail = stderr.trim() || `exit code ${code ?? signal}`;
        finish(new Error(`secret-vault-mcp exited before responding: ${detail}`));
      }
    });

    const initReq = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: {
          name: "opencode-vault-sync",
          version: "0.1.0",
        },
      },
    });
    child.stdin.write(`${initReq}\n`);
  });
}

export function normalizeStructuredMcpError(pool, payload, nowMs = Date.now()) {
  const code = typeof payload?.code === "string" ? payload.code : "mcp_error";
  const status = STRUCTURED_ERROR_STATUS_BY_CODE.get(code) ?? "error";
  let retryAfterSeconds =
    typeof payload?.retry_after_seconds === "number" && Number.isFinite(payload.retry_after_seconds)
      ? Math.max(1, Math.ceil(payload.retry_after_seconds))
      : null;
  let nextRecoveryAt =
    typeof payload?.next_recovery_at === "string" && payload.next_recovery_at.length > 0
      ? payload.next_recovery_at
      : null;

  if (retryAfterSeconds === null && nextRecoveryAt !== null) {
    const recoveryMs = Date.parse(nextRecoveryAt);
    if (Number.isFinite(recoveryMs)) {
      const diffSec = Math.ceil((recoveryMs - nowMs) / 1000);
      if (diffSec > 0) {
        retryAfterSeconds = diffSec;
      }
    }
  } else if (nextRecoveryAt === null && retryAfterSeconds !== null) {
    nextRecoveryAt = new Date(nowMs + retryAfterSeconds * 1000).toISOString();
  }

  return {
    status,
    pool: typeof payload?.pool === "string" ? payload.pool : pool,
    keyId: null,
    label: null,
    fingerprint: null,
    epoch: null,
    credentialId: null,
    retryAfterSeconds,
    nextRecoveryAt,
    code,
    message: typeof payload?.message === "string" ? payload.message : `Secret Vault error: ${code}`,
  };
}

async function applySecretToOpenCode({
  opencodeBin,
  integration,
  pool,
  keyId,
  label,
  secret,
  prune,
  timeoutMs,
  env,
}) {
  const credentialId = buildCredentialId(pool, keyId, secret);
  const secrets = [secret];
  const importPayload = JSON.stringify([
    {
      id: credentialId,
      integrationID: integration,
      label: `SecretVault: ${label || keyId}`,
      active: true,
      value: {
        type: "key",
        key: secret,
      },
    },
  ]);

  await runCommand(opencodeBin, ["auth", "import", "--standalone"], {
    stdinText: importPayload,
    timeoutMs,
    env,
    secrets,
  });

  await runCommand(
    opencodeBin,
    ["auth", "switch", integration, credentialId, "--standalone"],
    { timeoutMs, env, secrets },
  );

  const prunedIds = [];
  if (prune) {
    const listResult = await runCommand(
      opencodeBin,
      ["auth", "list", "--format", "json", "--standalone"],
      { timeoutMs, env, secrets },
    );

    let integrations;
    try {
      integrations = JSON.parse(listResult.stdout);
    } catch {
      throw new Error(
        redactSecret(
          `Failed to parse JSON from opencode auth list: ${listResult.stdout.slice(0, 200)}`,
          secrets,
        ),
      );
    }

    const matching = Array.isArray(integrations)
      ? integrations.find((entry) => entry && entry.id === integration)
      : undefined;
    const connections = Array.isArray(matching?.connections) ? matching.connections : [];

    for (const conn of connections) {
      const id = conn?.id;
      if (id && id !== credentialId && isManagedCredentialIdForPool(id, pool)) {
        await runCommand(
          opencodeBin,
          ["auth", "logout", integration, id, "--standalone"],
          { timeoutMs, env, secrets },
        );
        prunedIds.push(id);
      }
    }
  }

  return { credentialId, prunedIds };
}

function buildSanitizedLeaseResult({
  status,
  pool,
  payload,
  credentialId,
  prunedIds,
}) {
  return {
    status,
    pool: typeof payload.pool === "string" ? payload.pool : pool,
    keyId: typeof payload.key_id === "string" ? payload.key_id : null,
    label: typeof payload.label === "string" ? payload.label : null,
    fingerprint: typeof payload.fingerprint === "string" ? payload.fingerprint : null,
    epoch: typeof payload.epoch === "number" ? payload.epoch : null,
    credentialId,
    prunedIds,
    retryAfterSeconds: null,
    nextRecoveryAt: null,
    code: null,
    message: null,
  };
}

export async function runSync(options, { env = process.env, lockOptions = {} } = {}) {
  const opencodeBin = await resolveOpencodeBin(options.opencode, env);
  return await withLock(options.lockDir, lockOptions, async () => {
    const mcp = await callSecretVaultMcp({
      bridge: options.bridge,
      socket: options.socket,
      noAutolaunch: options.noAutolaunch,
      toolName: "get_secret",
      toolArgs: { pool: options.pool },
      timeoutMs: options.timeoutMs,
      env,
    });

    if (mcp.isError) {
      return normalizeStructuredMcpError(options.pool, mcp.payload);
    }

    const secret = mcp.payload?.secret;
    const keyId = mcp.payload?.key_id;
    if (typeof secret !== "string" || secret.length === 0 || typeof keyId !== "string") {
      throw new Error("Secret Vault get_secret response missing secret or key_id");
    }

    try {
      const { credentialId, prunedIds } = await applySecretToOpenCode({
        opencodeBin,
        integration: options.integration,
        pool: options.pool,
        keyId,
        label: mcp.payload.label,
        secret,
        prune: options.prune,
        timeoutMs: options.timeoutMs,
        env,
      });

      return buildSanitizedLeaseResult({
        status: "synced",
        pool: options.pool,
        payload: mcp.payload,
        credentialId,
        prunedIds,
      });
    } catch (err) {
      throw new Error(redactSecret(err instanceof Error ? err.message : String(err), secret));
    }
  });
}

export async function runRotate(options, { env = process.env, lockOptions = {} } = {}) {
  const opencodeBin = await resolveOpencodeBin(options.opencode, env);
  return await withLock(options.lockDir, lockOptions, async () => {
    const toolArgs = {
      pool: options.pool,
      key_id: options.keyId,
    };
    if (options.epoch !== undefined) toolArgs.observed_epoch = options.epoch;
    if (options.reason !== undefined) toolArgs.reason = options.reason;
    if (options.retryAfter !== undefined) toolArgs.retry_after_seconds = options.retryAfter;
    if (options.resetAt !== undefined) toolArgs.reset_at = options.resetAt;

    const mcp = await callSecretVaultMcp({
      bridge: options.bridge,
      socket: options.socket,
      noAutolaunch: options.noAutolaunch,
      toolName: "report_quota_exhausted",
      toolArgs,
      timeoutMs: options.timeoutMs,
      env,
    });

    if (mcp.isError) {
      return normalizeStructuredMcpError(options.pool, mcp.payload);
    }

    const outcome = mcp.payload?.outcome;
    if (!["rotated", "already_rotated", "stale_epoch"].includes(outcome)) {
      throw new Error(`Unexpected report_quota_exhausted outcome: ${String(outcome)}`);
    }

    const secret = mcp.payload?.secret;
    const activeKeyId = mcp.payload?.key_id;
    if (typeof secret !== "string" || secret.length === 0 || typeof activeKeyId !== "string") {
      throw new Error("Secret Vault report_quota_exhausted response missing secret or key_id");
    }

    try {
      const { credentialId, prunedIds } = await applySecretToOpenCode({
        opencodeBin,
        integration: options.integration,
        pool: options.pool,
        keyId: activeKeyId,
        label: mcp.payload.label,
        secret,
        prune: options.prune,
        timeoutMs: options.timeoutMs,
        env,
      });

      return buildSanitizedLeaseResult({
        status: outcome,
        pool: options.pool,
        payload: mcp.payload,
        credentialId,
        prunedIds,
      });
    } catch (err) {
      throw new Error(redactSecret(err instanceof Error ? err.message : String(err), secret));
    }
  });
}

export async function runStatus(options, { env = process.env } = {}) {
  const mcp = await callSecretVaultMcp({
    bridge: options.bridge,
    socket: options.socket,
    noAutolaunch: options.noAutolaunch,
    toolName: "get_pool_status",
    toolArgs: { pool: options.pool },
    timeoutMs: options.timeoutMs,
    env,
  });

  if (mcp.isError) {
    return normalizeStructuredMcpError(options.pool, mcp.payload);
  }

  return {
    status: "ok",
    pool: typeof mcp.payload?.pool === "string" ? mcp.payload.pool : options.pool,
    readiness: mcp.payload?.readiness ?? null,
    epoch: typeof mcp.payload?.epoch === "number" ? mcp.payload.epoch : null,
    activeKeyId: mcp.payload?.active_key_id ?? null,
    activeKeyLabel: mcp.payload?.active_key_label ?? null,
    activeKeyFingerprint: mcp.payload?.active_key_fingerprint ?? null,
    healthyCount: mcp.payload?.healthy_count ?? 0,
    coolingDownCount: mcp.payload?.cooling_down_count ?? 0,
    nextRecoveryAt: mcp.payload?.next_recovery_at ?? null,
    keys: Array.isArray(mcp.payload?.keys) ? mcp.payload.keys : [],
  };
}

export async function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`Error: ${err.message}\n\n${USAGE}`);
      return 2;
    }
    throw err;
  }

  if (options.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  try {
    let result;
    if (options.command === "sync") {
      result = await runSync(options);
    } else if (options.command === "rotate") {
      result = await runRotate(options);
    } else {
      result = await runStatus(options);
    }
    process.stdout.write(`${JSON.stringify(result)}\n`);
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`opencode-vault-sync error: ${message}\n`);
    return 1;
  }
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  try {
    const entryUrl = pathToFileURL(realpathSync(resolve(process.argv[1]))).href;
    const selfUrl = pathToFileURL(realpathSync(new URL(import.meta.url))).href;
    return entryUrl === selfUrl;
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  main().then((exitCode) => {
    process.exit(exitCode);
  });
}
