#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CONFIGURATION="debug"
OUTPUT_APP="$REPO_ROOT/.build/SecretVault.app"
SIGN_IDENTITY="-"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            CONFIGURATION="release"
            shift
            ;;
        --output)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --output requires a path" >&2
                exit 2
            fi
            OUTPUT_APP="$2"
            shift 2
            ;;
        --sign-identity)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --sign-identity requires an identity" >&2
                exit 2
            fi
            SIGN_IDENTITY="$2"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/bundle-app.sh [--release] [--output <path/SecretVault.app>] [--sign-identity <identity>]
EOF
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$OUTPUT_APP" != *.app ]]; then
    echo "error: --output must end with .app (got: $OUTPUT_APP)" >&2
    exit 2
fi

if [[ "$OUTPUT_APP" == "/" ]]; then
    echo "error: refusing root output path" >&2
    exit 2
fi

cd "$REPO_ROOT"

swift build -c "$CONFIGURATION" --product SecretVault
swift build -c "$CONFIGURATION" --product secret-vault-mcp

BIN_DIR="$(swift build -c "$CONFIGURATION" --show-bin-path)"
APP_BIN="$BIN_DIR/SecretVault"
BRIDGE_BIN="$BIN_DIR/secret-vault-mcp"
PLIST_SRC="$REPO_ROOT/Packaging/Info.plist"

if [[ ! -x "$APP_BIN" ]]; then
    echo "error: built SecretVault binary not found at $APP_BIN" >&2
    exit 1
fi

if [[ ! -x "$BRIDGE_BIN" ]]; then
    echo "error: built secret-vault-mcp binary not found at $BRIDGE_BIN" >&2
    exit 1
fi

if [[ ! -f "$PLIST_SRC" ]]; then
    echo "error: Info.plist not found at $PLIST_SRC" >&2
    exit 1
fi

PARENT_DIR="$(dirname "$OUTPUT_APP")"
mkdir -p "$PARENT_DIR"
rm -rf "$OUTPUT_APP"

mkdir -p "$OUTPUT_APP/Contents/MacOS" "$OUTPUT_APP/Contents/Resources"
cp "$APP_BIN" "$OUTPUT_APP/Contents/MacOS/SecretVault"
cp "$BRIDGE_BIN" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
chmod 0755 "$OUTPUT_APP/Contents/MacOS/SecretVault" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
cp "$PLIST_SRC" "$OUTPUT_APP/Contents/Info.plist"
printf 'APPL????' > "$OUTPUT_APP/Contents/PkgInfo"

codesign --force --sign "$SIGN_IDENTITY" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
codesign --force --sign "$SIGN_IDENTITY" "$OUTPUT_APP"
codesign --verify --deep --strict "$OUTPUT_APP"

echo "Bundled and verified: $OUTPUT_APP (configuration=$CONFIGURATION, identity=$SIGN_IDENTITY)"
