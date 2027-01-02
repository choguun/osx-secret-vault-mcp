#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST_DIR="/Applications"
SIGN_IDENTITY="${CODESIGN_IDENTITY:--}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dest)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --dest requires a directory path" >&2
                exit 2
            fi
            DEST_DIR="$2"
            shift 2
            ;;
        --sign-identity)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --sign-identity requires a code-signing identity" >&2
                exit 2
            fi
            SIGN_IDENTITY="$2"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/install-app.sh [--dest <dir>] [--sign-identity <identity>]

Builds a release SecretVault.app bundle, signs it, and installs it atomically
into <dest>/SecretVault.app (default: /Applications/SecretVault.app).

Environment:
  CODESIGN_IDENTITY  Default signing identity when --sign-identity is omitted.
                     Defaults to "-" (ad-hoc signing).
EOF
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$DEST_DIR"
DEST_DIR="$(cd "$DEST_DIR" && pwd -P)"
if [[ -z "${DEST_DIR//\//}" ]]; then
    echo "error: refusing root install destination" >&2
    exit 2
fi
TARGET_APP="$DEST_DIR/SecretVault.app"

BUILD_STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/secretvault-install-build.XXXXXX")"
STAGED_APP="$BUILD_STAGE_DIR/SecretVault.app"
DEST_STAGING="$DEST_DIR/.SecretVault.app.staging.$$"
DEST_BACKUP="$DEST_DIR/.SecretVault.app.backup.$$"

cleanup() {
    rm -rf "$BUILD_STAGE_DIR" "$DEST_STAGING"
}
trap cleanup EXIT

"$SCRIPT_DIR/bundle-app.sh" --release --output "$STAGED_APP" --sign-identity "$SIGN_IDENTITY"

rm -rf "$DEST_STAGING" "$DEST_BACKUP"
ditto "$STAGED_APP" "$DEST_STAGING"
codesign --verify --deep --strict "$DEST_STAGING"

if [[ -e "$TARGET_APP" || -L "$TARGET_APP" ]]; then
    mv "$TARGET_APP" "$DEST_BACKUP"
fi

if ! mv "$DEST_STAGING" "$TARGET_APP"; then
    if [[ -e "$DEST_BACKUP" || -L "$DEST_BACKUP" ]]; then
        mv "$DEST_BACKUP" "$TARGET_APP" || true
    fi
    echo "error: failed to install $TARGET_APP" >&2
    exit 1
fi

rm -rf "$DEST_BACKUP"
codesign --verify --deep --strict "$TARGET_APP"

echo "Installed: $TARGET_APP"
echo "MCP bridge: $TARGET_APP/Contents/MacOS/secret-vault-mcp"
echo "Signing identity: $SIGN_IDENTITY"

if [[ "$SIGN_IDENTITY" == "-" ]]; then
    cat <<'EOF'

Note: Ad-hoc signing ("-") produces a new Mach-O CDHash on every rebuild.
macOS Login Keychain can prompt again when reading items created by an older
build. To keep Keychain ACLs stable across rebuilds, list local signing
identities and reinstall with a stable Apple Development or self-signed
certificate:

  security find-identity -v -p codesigning
  scripts/install-app.sh --sign-identity "Apple Development: Your Name (TEAMID)"
EOF
fi
