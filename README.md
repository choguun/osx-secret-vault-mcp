# Secret Vault

Secret Vault is a native SwiftUI macOS app that stores API key pools in the macOS Login Keychain. It serves active keys to local AI coding agents over a zero-dependency MCP server. When a key hits a rate limit or quota cap, the agent reports the failure and receives the next healthy key. Secret Vault then puts the failed key into cooldown and syncs configured `.env` files atomically.

## Requirements

Secret Vault requires the following environment on your Mac.

- macOS 15 or later
- Swift 6 toolchain from Xcode 16 or Command Line Tools for Xcode 16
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

By default, `scripts/bundle-app.sh` and `scripts/install-app.sh` sign the bundle with ad-hoc identity `-`. Each ad-hoc rebuild changes the binary CDHash, so the macOS Login Keychain can prompt again on items from an earlier build. To keep Keychain ACLs stable across rebuilds, list your signing identities and pass an Apple Development or self-signed certificate.

```bash
security find-identity -v -p codesigning
scripts/install-app.sh --sign-identity "Apple Development: Your Name (TEAMID)"
```

You can also set `CODESIGN_IDENTITY` in your environment before you run `scripts/install-app.sh`.

## Configure MCP clients

Secret Vault bundles `secret-vault-mcp` at `SecretVault.app/Contents/MacOS/secret-vault-mcp`. When a coding agent starts `secret-vault-mcp` over `stdio`, the bridge connects to the `0600` Unix domain socket that `SecretVault` hosts. If `SecretVault.app` is not running, `secret-vault-mcp` runs `/usr/bin/open -g -a` to launch `SecretVault.app` without bringing it to the foreground.

Open **MCP Setup** inside Secret Vault to copy the configuration for your installed bundle path. You can also add one of the snippets below manually.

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

`MCPServerHost` speaks JSON-RPC 2.0 over newline-delimited frames of up to 1 MiB per line. It negotiates MCP protocol versions `2025-03-26` and `2024-11-05`. Every tool omits raw secret values from list and status payloads. Every response also omits full host `.env` file paths.

| Tool | Required arguments | Optional arguments | Purpose |
| --- | --- | --- | --- |
| `list_pools` | None | None | List pools visible to MCP agents with readiness counts and policy tags. |
| `get_pool_status` | `pool` | None | Return slot health, cooldown deadlines, active key metadata, and sanitized `.env` sync status for one pool. |
| `get_secret` | `pool` | None | Return the active secret, `key_id`, `label`, masked `fingerprint`, `epoch`, and sanitized `.env` sync status. |
| `report_quota_exhausted` | `pool`, `key_id` | `observed_epoch`, `retry_after_seconds`, `reset_at`, `reason` | Put the failed key into cooldown or permanent exhaustion, rotate idempotently to the next healthy key, sync `.env` targets, and return the active secret. |

Valid values for `reason` in `report_quota_exhausted` are `rate_limit_429`, `quota_exceeded`, `billing_disabled`, `invalid_auth_401`, and `manual`. Both `billing_disabled` and `invalid_auth_401` mark the key permanently exhausted until you reset or replace it in the app.

Tool errors set `isError` to `true` and return structured JSON error codes that include `pool_not_found`, `key_not_found`, `pool_exhausted`, `approval_denied`, `approval_timed_out`, `keychain_missing_secret`, `keychain_error`, and `invalid_argument`. Hidden pools return the same `pool_not_found` error as nonexistent slugs to prevent pool enumeration.

## Security architecture

Secret Vault enforces six security controls across the app bundle, Keychain storage, Unix socket, and `.env` sync.

- **Single-process Keychain ownership.** Inside `SecretVault.app`, only `SecretVault` links `Security.framework` and `LocalAuthentication.framework` through `VaultCore`. The `secret-vault-mcp` executable links neither framework. Neither `SecretVaultApp` nor `SecretVaultBridge` imports either framework directly.
- **Local Login Keychain storage.** `LoginKeychainStore` writes secrets as `kSecClassGenericPassword` items with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. `vault-state.json` and `audit.jsonl` have mode `0600` and store only masked `KeyFingerprint` hints.
- **Peer-authenticated Unix socket.** `MCPServerHost` listens on a `0600` Unix domain socket named `v.sock` inside a `0700` directory. If the Application Support path exceeds the 103-byte `sun_path` limit, `VaultPaths` falls back to `/tmp/sv-<uid>/v.sock`. `PeerAuthenticator` verifies UID equality with `LOCAL_PEERCRED` and resolves the caller executable with `LOCAL_PEERTOKEN` and `proc_pidpath_audittoken`. If `LOCAL_PEERTOKEN` is unavailable, `PeerAuthenticator` falls back to `LOCAL_PEERPID` and `proc_pidpath`. When a connection arrives through the bundled `secret-vault-mcp` bridge, `PeerAuthenticator` attributes the call to the parent process.
- **Touch ID approval and session isolation.** Pools that use **Approve Each Time** or **Approve Per Session** open a FIFO `ApprovalPromptSheet`. Each sheet displays the verified executable path, PID, pool, operation, and any failure details. Confirmation triggers out-of-process macOS Touch ID or login password authentication through `LAContext`. `Vault` keeps session grants in memory only and keys them by `(PoolID, PID, executablePath)`. `Vault` clears all session grants on manual revoke, TTL expiry, app quit, the `com.apple.screenIsLocked` notification, display sleep, or system sleep.
- **Safe `.env` synchronization.** `AtomicEnvFileSyncer` refuses symlinks with `O_NOFOLLOW`, preserves existing file modes, skips unchanged writes, and rejects multiline secrets. It writes updates through a sibling temp file with `fsync` and atomic `rename`.
- **Non-destructive startup reconciliation.** On boot, `Vault` compares `vault-state.json` against attribute-only Keychain listings. `ReconciliationBannerView` flags missing Keychain items for one-click secret replacement and lists orphaned Keychain accounts for user-confirmed cleanup without silent deletion.

## Run local checks

Build all debug and release targets with `-warnings-as-errors`.

```bash
swift build -Xswiftc -warnings-as-errors
swift build -c release -Xswiftc -warnings-as-errors
```

Run `VaultDomainTests`, `VaultCoreTests`, `VaultMCPTests`, and `SecretVaultAppTests` with `swift test`.

```bash
swift test -Xswiftc -warnings-as-errors
```

Verify that neither `SecretVaultApp` nor `SecretVaultBridge` imports `Security` or `LocalAuthentication`.

```bash
! rg "import (Security|LocalAuthentication)" Sources/SecretVaultApp Sources/SecretVaultBridge
```
