# Secret Vault

Secret Vault is a native SwiftUI macOS app that stores API key pools in the macOS Login Keychain and serves them to local AI coding agents over a zero-dependency MCP server. When an API key hits a rate limit or quota cap, the agent reports the failure and receives the next healthy key in the pool while Secret Vault puts the failed key into cooldown and syncs configured `.env` files atomically.

## Requirements

- macOS 15 or later
- Swift 6 toolchain (Xcode 16 or Command Line Tools for Xcode 16)
- No third-party Swift packages or external runtime dependencies

## Build and install

Build and sign a debug bundle inside `.build/SecretVault.app`.

```bash
scripts/bundle-app.sh
```

Build a release bundle and install it atomically into `/Applications/SecretVault.app`.

```bash
scripts/install-app.sh
```

To install into a custom directory, pass `--dest`.

```bash
scripts/install-app.sh --dest "$HOME/Applications"
```

### Keep Keychain permissions stable across rebuilds

By default, `scripts/bundle-app.sh` and `scripts/install-app.sh` sign the bundle with ad-hoc identity `-`. Each ad-hoc rebuild changes the binary CDHash, so the macOS Login Keychain can prompt again when reading items created by an earlier build. To keep Keychain ACLs stable across rebuilds, list your local code-signing identities and pass a stable Apple Development or self-signed certificate.

```bash
security find-identity -v -p codesigning
scripts/install-app.sh --sign-identity "Apple Development: Your Name (TEAMID)"
```

You can also set `CODESIGN_IDENTITY` in your environment before running `scripts/install-app.sh`.

## Configure MCP clients

Secret Vault bundles `secret-vault-mcp` inside `SecretVault.app/Contents/MacOS/secret-vault-mcp`. When a coding agent launches the bridge over `stdio`, the bridge connects to the local `0600` Unix domain socket hosted by `SecretVault` and auto-launches `SecretVault.app` in background mode if it is not running.

Open the **MCP Setup** view inside Secret Vault to copy the exact configuration for your installed bundle path, or add one of the snippets below manually.

### Claude Code

Add the server block to `~/.claude.json`.

```json
{
	"mcpServers": {
		"secret-vault": {
			"command": "/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp"
		}
	}
}
```

### Codex

Add the server table to `~/.codex/config.toml`.

```toml
[mcp_servers.secret_vault]
command = "/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp"
```

### Cursor

Add the server block to `~/.cursor/mcp.json`.

```json
{
	"mcpServers": {
		"secret-vault": {
			"command": "/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp"
		}
	}
}
```

### Antigravity

Add the server block to `~/.gemini/antigravity/mcp_config.json`.

```json
{
	"mcpServers": {
		"secret-vault": {
			"command": "/Applications/SecretVault.app/Contents/MacOS/secret-vault-mcp"
		}
	}
}
```

## MCP tool reference

`MCPServerHost` speaks JSON-RPC 2.0 over newline-delimited frames (maximum 1 MiB per line) and negotiates MCP protocol versions `2025-03-26` and `2024-11-05`. Every tool omits raw secret values from list and status payloads and omits full host `.env` file paths from every response.

| Tool | Required arguments | Optional arguments | Purpose |
| --- | --- | --- | --- |
| `list_pools` | None | None | List pools visible to MCP agents with readiness counts and policy tags. |
| `get_pool_status` | `pool` | None | Return slot health, cooldown deadlines, active key metadata, and sanitized `.env` sync status for one pool. |
| `get_secret` | `pool` | None | Return the active secret, `key_id`, `label`, masked `fingerprint`, `epoch`, and sanitized `.env` sync status. |
| `report_quota_exhausted` | `pool`, `key_id` | `observed_epoch`, `retry_after_seconds`, `reset_at`, `reason` | Put the failed key into cooldown or permanent exhaustion, rotate idempotently to the next healthy key, sync `.env` targets, and return the active secret. |

Valid values for `reason` in `report_quota_exhausted` are `rate_limit_429`, `quota_exceeded`, `billing_disabled`, `invalid_auth_401`, and `manual`. Both `billing_disabled` and `invalid_auth_401` mark the key permanently exhausted until you reset or replace it in the app.

Tool errors set `isError` to `true` and return structured JSON error codes that include `pool_not_found`, `key_not_found`, `pool_exhausted`, `approval_denied`, `approval_timed_out`, `keychain_missing_secret`, `keychain_error`, and `invalid_argument`. Hidden pools return the same `pool_not_found` error as nonexistent slugs to prevent pool enumeration.

## Security architecture

- **Single-process Keychain ownership.** Only `SecretVault` links `Security.framework` and `LocalAuthentication.framework` through `VaultCore`. `SecretVaultApp` and `SecretVaultBridge` do not import either framework.
- **Local Login Keychain storage.** `LoginKeychainStore` writes secrets as `kSecClassGenericPassword` items with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. `vault-state.json` and `audit.jsonl` have mode `0600` and store only masked `KeyFingerprint` hints.
- **Peer-authenticated Unix socket.** `MCPServerHost` listens on a `0600` Unix domain socket inside a `0700` directory (`v.sock`, falling back to `/tmp/sv-<uid>/v.sock` when the Application Support path exceeds the 103-byte `sun_path` limit). `PeerAuthenticator` checks `LOCAL_PEERCRED` UID equality, resolves the caller binary via `LOCAL_PEERPID` and `proc_pidpath`, and attributes the parent process when connected through the bundled `secret-vault-mcp` relay.
- **Touch ID approval and session isolation.** Pools configured with `Approve Each Time` or `Session` policy open a FIFO `ApprovalPromptSheet` showing the verified executable path, PID, pool, operation, and failure details. Approving triggers out-of-process macOS Touch ID or login password authentication via `LAContext`. Session grants stay strictly in memory, are keyed by `(PoolID, pid, executablePath)`, and clear immediately on manual revoke, TTL expiry, app quit, screen lock (`com.apple.screenIsLocked`), display sleep, or system sleep.
- **Safe `.env` synchronization.** `AtomicEnvFileSyncer` refuses symlinks with `O_NOFOLLOW`, preserves existing file modes, skips unchanged writes, rejects multiline secrets, and writes through a sibling temp file with `fsync` and atomic `rename`.
- **Non-destructive startup reconciliation.** On boot, `Vault` compares `vault-state.json` against attribute-only Keychain listings. Missing Keychain items are flagged for one-click secret replacement in `ReconciliationBannerView`, and orphaned Keychain accounts are listed for explicit user-confirmed cleanup without silent deletion.

## Run local checks

Build all debug and release targets with warnings treated as errors.

```bash
swift build -Xswiftc -warnings-as-errors
swift build -c release -Xswiftc -warnings-as-errors
```

Run all four test targets (`VaultDomainTests`, `VaultCoreTests`, `VaultMCPTests`, and `SecretVaultAppTests`).

```bash
swift test -Xswiftc -warnings-as-errors
```

Verify that neither the SwiftUI app target nor the stdio bridge imports `Security` or `LocalAuthentication`.

```bash
! rg "import (Security|LocalAuthentication)" Sources/SecretVaultApp Sources/SecretVaultBridge
```
