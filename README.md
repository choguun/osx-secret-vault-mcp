# Secret Vault

Secret Vault is a native SwiftUI macOS app that stores API key pools in the macOS Login Keychain. It gives local AI coding agents active keys over a zero-dependency MCP server. When a key hits a rate limit or quota cap, the agent reports the failure and receives the next healthy key. Secret Vault puts the failed key into cooldown and syncs configured `.env` files atomically.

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

When `SecretVault` is already running from the install destination, `scripts/install-app.sh` sends `SIGTERM`, waits up to 5 seconds, swaps the bundle with backup rollback on failure, verifies the signature before removing the backup, refreshes Launch Services registration, and relaunches the app in background mode. If the running process does not exit within 5 seconds, the script aborts without modifying the installed bundle. If post-install verification fails, the script restores the previous bundle. Pass `--no-restart` to skip stopping and relaunching the running app.

To install into a custom directory, pass `--dest`.

```bash
scripts/install-app.sh --dest "$HOME/Applications"
```

Pass `--universal` to build fat `arm64` and `x86_64` binaries for both `SecretVault` and `secret-vault-mcp`.

```bash
scripts/install-app.sh --universal --auto-sign --require-signed
```

### Keep Keychain permissions stable across rebuilds

By default, `scripts/bundle-app.sh` and `scripts/install-app.sh` sign the bundle with ad-hoc identity `-`. Each ad-hoc rebuild changes the binary CDHash, so the macOS Login Keychain can prompt again on items created by an earlier build.

Pass `--auto-sign` to select the first valid `Developer ID Application` certificate from `security find-identity -v -p codesigning`. If none exists, it selects the first valid `Apple Development` certificate. If neither certificate is present, `--auto-sign` prints a warning to `stderr` and falls back to `-`. Pass `--require-signed` to `scripts/bundle-app.sh`, `scripts/install-app.sh`, or `scripts/release-dmg.sh` to exit with status 1 whenever the resolved identity is `-`. For any non-ad-hoc identity, `scripts/bundle-app.sh` signs both `secret-vault-mcp` and `SecretVault.app` with `--options runtime --timestamp`. It then verifies the Hardened Runtime `runtime` flag with `codesign -dvv`.

To pick a specific certificate manually, list your valid identities and pass `--sign-identity` or export `CODESIGN_IDENTITY`.

```bash
security find-identity -v -p codesigning
scripts/install-app.sh --sign-identity "<identity-hash-or-name>"
```

## Package and notarize a DMG

Run `scripts/release-dmg.sh` to build a release bundle, stage `SecretVault.app` alongside an `Applications` symlink, and create a compressed UDZO disk image. The script publishes the DMG atomically through a sibling temp file, swaps `--app-output` with backup rollback on failure, and prints the final `SHA-256` checksum.

```bash
scripts/release-dmg.sh --universal --auto-sign --require-signed --output .build/SecretVault.dmg
```

When the app uses a non-ad-hoc identity, `scripts/release-dmg.sh` signs the DMG with `codesign --force --timestamp`. To notarize and staple the DMG, store credentials in an `xcrun notarytool` keychain profile and pass `--notarize-profile`. Notarization requires a `Developer ID Application` certificate. After stapling the ticket, the script checks Gatekeeper acceptance with `spctl`.

```bash
scripts/release-dmg.sh \
	--universal \
	--sign-identity "<developer-id-application-identity>" \
	--notarize-profile "<notarytool-keychain-profile>" \
	--output .build/SecretVault.dmg
```

## Configure MCP clients

Secret Vault bundles `secret-vault-mcp` at `SecretVault.app/Contents/MacOS/secret-vault-mcp`. When a coding agent starts `secret-vault-mcp` over `stdio`, the bridge connects to the `0600` Unix domain socket that `SecretVault` hosts. Run `secret-vault-mcp --help` or `secret-vault-mcp --version` to inspect supported bridge flags and version `0.1.0`.

If `SecretVault.app` is not running, `secret-vault-mcp` runs `/usr/bin/open -g -a <bundle> --args --background` and waits up to 10 seconds by default (`--connect-timeout`). The bridge passes only minimal POSIX session variables `PATH`, `HOME`, `USER`, `LOGNAME`, and `TMPDIR`. Custom agent environment variables do not reach the vault process. `SecretVault` starts in `.accessory` menu bar mode with no window and no focus change. Login Item launches also open quietly in `.accessory` mode. Approval prompts still promote the app to `.regular` mode and show the main window. In `.accessory` background mode, open `SecretVault.app` from Applications, Spotlight, or the menu bar popover to show the window. Once a window is open, click the Dock icon to bring it forward.

Open **MCP Setup** inside Secret Vault to verify the live bridge with **Test MCP Bridge** and copy the configuration for your installed bundle path. If the app runs from a mounted DMG under `/Volumes`, a quarantined `/AppTranslocation` path, or a local `/.build` directory, **MCP Setup** displays a warning banner advising you to move `SecretVault.app` into `/Applications` first. You can also add one of the snippets below manually.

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

### OpenCode v2 and T3 Code workflows

OpenCode v2.7.0 stores provider credentials in its shared SQLite database (`~/.local/share/opencode/opencode.db`) rather than reloading `auth.json` or `.env` files. Running `scripts/opencode-vault-sync.mjs` fetches the active key from `secret-vault-mcp`, pipes it over `stdin` to `opencode auth import --standalone`, activates it with `opencode auth switch --standalone`, and prunes prior `sv-<pool>-*` entries via `opencode auth logout --standalone` while leaving manually added `cred_*` accounts intact. Already-running `opencode serve` instances read the switched credential on their next request without a restart or server password.

```bash
# Sync the active key from Secret Vault into OpenCode v2 SQLite
scripts/opencode-vault-sync.mjs sync --pool opencode-pool-key

# Report quota exhaustion and hot-swap to the next healthy key
scripts/opencode-vault-sync.mjs rotate --pool opencode-pool-key --key-id "<key-uuid>" --epoch 1 --reason rate_limit_429

# Inspect pool readiness without modifying OpenCode credentials
scripts/opencode-vault-sync.mjs status --pool opencode-pool-key
```

The script serializes concurrent callers under `~/.t3-swarm/opencode-vault-sync.lock`, emits only sanitized lease metadata (`keyId`, `label`, `fingerprint`, `epoch`, `credentialId`) to `stdout` so T3 Code workflow journals never store raw secrets, and returns structured JSON for `pool_exhausted` and `circuit_breaker_open` responses. Note that OpenCode requires the active key to reside inside `~/.local/share/opencode/opencode.db` so `opencode serve` can authenticate outbound requests; pruning limits SQLite exposure to the single active key per pool.

## Manage runtime behavior

Secret Vault includes five operational controls in the desktop UI.

- **Launch at Login.** In **MCP Setup**, toggle **Launch at Login** to register or unregister `SecretVault.app` through `SMAppService.mainApp`. If macOS requires confirmation, click **Open System Settings** to approve the login item. Launch at Login requires an installed `.app` bundle.
- **Live bridge verification.** In **MCP Setup**, click **Test MCP Bridge** to execute the bundled `secret-vault-mcp` bridge against the listening socket, run `initialize` and `tools/list`, and inspect the tool count and round-trip latency.
- **Per-session revocation.** In **MCP Setup**, revoke one active agent approval session with its row **Revoke** button, or clear every active session with **Revoke All Sessions**. In the menu bar popover, use **Revoke Sessions** to clear all active sessions.
- **Per-pool rotation circuit breaker.** Configure a maximum rotation count and sliding window on any pool to stop runaway retry loops. When a pool hits its limit, `report_quota_exhausted` returns `circuit_breaker_open` with a retry delay. Click **Reset Breaker** in the pool header to clear the window early.
- **Encrypted backups.** In **MCP Setup**, click **Export Backup...** to save all pools and Login Keychain secrets to a `0600` `.svbackup` file. Exports encrypt with AES-256-GCM and a 600,000-iteration PBKDF2-HMAC-SHA256 key. Click **Import Backup...** to restore an archive in **Merge** or **Replace All** mode. **Merge** keeps existing pools and skips colliding slugs or `.env` targets. **Replace All** prompts for destructive confirmation showing your current pool and key counts, replaces every pool and Keychain key, and revokes active approval sessions.

### Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Cmd+N` | Create a new secret pool. |
| `Cmd+0` | Show the main Secret Vault window. |
| `Cmd+R` | Refresh vault state, sessions, and audit events. |
| `Cmd+Shift+A` | Open **Audit Log**. |
| `Cmd+Shift+M` | Open **MCP Setup**. |
| `Cmd+Shift+E` | Open **Export Encrypted Backup**. |

## MCP tool reference

`MCPServerHost` speaks JSON-RPC 2.0 over newline-delimited frames of up to 1 MiB per line. It negotiates MCP protocol versions `2025-03-26` and `2024-11-05`. Every tool omits raw secret values from list and status payloads. Every response also omits full host `.env` file paths. If a client disconnects or sends `notifications/cancelled` while a tool call waits for approval, `MCPSession` cancels the in-flight approval prompt immediately and keeps the connection ready for subsequent requests after `notifications/cancelled`.

| Tool | Required arguments | Optional arguments | Purpose |
| --- | --- | --- | --- |
| `list_pools` | None | None | List pools visible to MCP agents with readiness counts and policy tags. |
| `get_pool_status` | `pool` | None | Return slot health, cooldown deadlines, active key metadata, circuit breaker state, and sanitized `.env` sync status for one pool. |
| `get_secret` | `pool` | None | Return the active secret, `key_id`, `label`, masked `fingerprint`, `epoch`, and sanitized `.env` sync status. |
| `report_quota_exhausted` | `pool`, `key_id` | `observed_epoch`, `retry_after_seconds`, `reset_at`, `reason` | Put the failed key into cooldown or permanent exhaustion, rotate idempotently to the next healthy key, sync `.env` targets, and return the active secret. |

Valid values for `reason` in `report_quota_exhausted` are `rate_limit_429`, `quota_exceeded`, `billing_disabled`, `invalid_auth_401`, and `manual`. Both `billing_disabled` and `invalid_auth_401` mark the key permanently exhausted until you reset or replace it in the app.

Tool errors set `isError` to `true` and return structured JSON error codes. Supported codes include `pool_not_found`, `key_not_found`, `pool_exhausted`, `circuit_breaker_open`, `approval_denied`, `approval_timed_out`, `keychain_missing_secret`, `keychain_error`, and `invalid_argument`. Hidden pools return the same `pool_not_found` error as nonexistent slugs to prevent pool enumeration.

## Security architecture

Secret Vault enforces eight security controls across the app bundle, Keychain storage, clipboard, Unix socket, and `.env` sync.

- **Single-process Keychain ownership.** Inside `SecretVault.app`, only `SecretVault` links `Security.framework` and `LocalAuthentication.framework` through `VaultCore`. The `secret-vault-mcp` executable links neither framework. Neither `SecretVaultApp` nor `SecretVaultBridge` imports `Security`, `LocalAuthentication`, `CryptoKit`, or `CommonCrypto`.
- **Release-only test driver stripping.** `TestDriverServer` and the test flags `--test-driver-socket`, `--simulate-touch-id`, and `--approval-timeout-seconds` compile only under `#if DEBUG`. Release builds always enforce biometric approval and the 60-second approval timeout.
- **Local Login Keychain storage and state backups.** `LoginKeychainStore` writes secrets as `kSecClassGenericPassword` items with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Before overwriting `vault-state.json`, `AtomicJSONStateStore` copies the previous regular file atomically to `vault-state.json.bak` with mode `0600`. Both `vault-state.json` and `audit.jsonl` also use mode `0600` and store only masked `KeyFingerprint` hints. If saving state fails during secret replacement, `Vault` restores the prior Keychain secret when readable, deletes the item only when it was previously absent, and leaves it intact if the prior read failed.
- **Universal Clipboard isolation and lock wipe.** Copied secrets use `NSPasteboard.prepareForNewContents(with: .currentHostOnly)` along with `org.nspasteboard.TransientType` and `org.nspasteboard.ConcealedType` so secrets stay off Universal Clipboard sync and clipboard history managers. Screen lock, display sleep, system sleep, and Fast User Switching wipe owned clipboard secrets, hide revealed values, and revoke active approval sessions.
- **Peer-authenticated Unix socket.** `MCPServerHost` listens on a `0600` Unix domain socket named `v.sock` inside a `0700` directory. If the Application Support path exceeds the 103-byte `sun_path` limit, `VaultPaths` uses a `/tmp` fallback socket. The default path falls back to `/tmp/sv-<uid>/v.sock`, and custom `--app-support` directories fall back to `/tmp/sv-<uid>-<hash>/v.sock`. `PeerAuthenticator` verifies UID equality with `LOCAL_PEERCRED` and resolves the caller executable with `LOCAL_PEERTOKEN` and `proc_pidpath_audittoken`. If `LOCAL_PEERTOKEN` is unavailable, `PeerAuthenticator` falls back to `LOCAL_PEERPID` and `proc_pidpath`. When a connection arrives through the bundled `secret-vault-mcp` bridge, `PeerAuthenticator` attributes the call to the parent process.
- **Touch ID approval, reveal protection, and session isolation.** Pools that use **Approve Each Time** or **Approve Per Session** open a FIFO `ApprovalPromptSheet`. Each sheet displays the verified executable path, PID, pool, operation, and any failure details. Confirmation triggers out-of-process macOS Touch ID, Apple Watch, or login password authentication through `LAContext` (`deviceOwnerAuthentication` with zero reuse duration). Revealing or copying any key secret inside the desktop app also requires fresh `LAContext` authentication before reading the Login Keychain and logs denied attempts to `audit.jsonl`. `Vault` keeps session grants in memory only and keys them by `(PoolID, PID, executablePath)`. `Vault` clears session grants on revocation, TTL expiry, app quit, `com.apple.screenIsLocked`, display sleep, system sleep, or Fast User Switching.
- **Safe file synchronization and backups.** `AtomicEnvFileSyncer` refuses symlinks with `O_NOFOLLOW`, preserves existing file modes, skips unchanged writes, and rejects multiline secrets. `EnvFilePatcher` escapes `$` and backticks inside double-quoted `.env` values and matches indented assignments. Backup reads open files with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verify a regular file, and clear `O_NONBLOCK`. Both `.env` writes and `.svbackup` exports use sibling temp files with `fsync` and atomic `rename`.
- **Non-destructive startup reconciliation and recovery.** On boot, `Vault` compares `vault-state.json` against attribute-only Keychain listings. `ReconciliationBannerView` flags missing Keychain items for one-click secret replacement and lists orphaned Keychain accounts for user-confirmed cleanup without silent deletion. If startup fails, Secret Vault releases its single-instance lock, switches the menu bar icon to a warning symbol, logs the error, and exposes **Retry Startup** and **Open Data Folder** controls.

## Verify physical Touch ID

Automated tests cannot press a physical Touch ID sensor. Run this 15-second check once after you install a signed release build.

1. Open `/Applications/SecretVault.app`, create a pool with the **Approve Each Time** policy, and add one test key.
2. Request the active secret through `secret-vault-mcp` from a terminal.
3. Click **Approve Once** in the approval sheet. Verify that the macOS Touch ID or password prompt appears and releases the secret only after authentication.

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

Verify that neither `SecretVaultApp` nor `SecretVaultBridge` imports restricted crypto or Keychain frameworks and that `VaultDomain` imports only `Foundation`.

```bash
! rg "import (Security|LocalAuthentication|CryptoKit|CommonCrypto)" Sources/SecretVaultApp Sources/SecretVaultBridge
rg "^import " Sources/VaultDomain
```
