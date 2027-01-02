#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CONFIGURATION="debug"
UNIVERSAL=0
OUTPUT_APP="$REPO_ROOT/.build/SecretVault.app"
SIGN_IDENTITY="-"
EXPLICIT_SIGN_IDENTITY=0
AUTO_SIGN=0
REQUIRE_SIGNED=0

detect_signing_identity() {
    local identities line hash name dev_id_hash="" apple_dev_hash=""
    local pattern='^[[:space:]]*[0-9]+\)[[:space:]]+([0-9A-Fa-f]{40})[[:space:]]+"([^"]+)"[[:space:]]*$'
    identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
    while IFS= read -r line; do
        if [[ "$line" =~ $pattern ]]; then
            hash="${BASH_REMATCH[1]}"
            name="${BASH_REMATCH[2]}"
            if [[ -z "$dev_id_hash" && "$name" == "Developer ID Application:"* ]]; then
                dev_id_hash="$hash"
            elif [[ -z "$apple_dev_hash" && "$name" == "Apple Development:"* ]]; then
                apple_dev_hash="$hash"
            fi
        fi
    done <<<"$identities"

    if [[ -n "$dev_id_hash" ]]; then
        printf '%s\n' "$dev_id_hash"
        return 0
    fi
    if [[ -n "$apple_dev_hash" ]]; then
        printf '%s\n' "$apple_dev_hash"
        return 0
    fi
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            CONFIGURATION="release"
            shift
            ;;
        --universal)
            UNIVERSAL=1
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
            EXPLICIT_SIGN_IDENTITY=1
            shift 2
            ;;
        --auto-sign)
            AUTO_SIGN=1
            shift
            ;;
        --require-signed)
            REQUIRE_SIGNED=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/bundle-app.sh [--release] [--universal] [--output <path/SecretVault.app>] [--sign-identity <identity> | --auto-sign] [--require-signed]
EOF
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$AUTO_SIGN" -eq 1 && "$EXPLICIT_SIGN_IDENTITY" -eq 1 ]]; then
    echo "error: --auto-sign and --sign-identity cannot be used together" >&2
    exit 2
fi

if [[ "$OUTPUT_APP" != *.app ]]; then
    echo "error: --output must end with .app (got: $OUTPUT_APP)" >&2
    exit 2
fi

if [[ "$OUTPUT_APP" == "/" ]]; then
    echo "error: refusing root output path" >&2
    exit 2
fi

if [[ "$OUTPUT_APP" != /* ]]; then
    OUTPUT_APP="$PWD/$OUTPUT_APP"
fi

if [[ "$AUTO_SIGN" -eq 1 ]]; then
    if DETECTED_IDENTITY="$(detect_signing_identity)"; then
        SIGN_IDENTITY="$DETECTED_IDENTITY"
    else
        echo 'warning: no valid Developer ID Application or Apple Development signing identity found; falling back to ad-hoc signing ("-")' >&2
        SIGN_IDENTITY="-"
    fi
fi

if [[ "$REQUIRE_SIGNED" -eq 1 && "$SIGN_IDENTITY" == "-" ]]; then
    echo 'error: --require-signed requires a non-ad-hoc signing identity (resolved to "-")' >&2
    exit 1
fi

cd "$REPO_ROOT"

BUILD_ARGS=(-c "$CONFIGURATION")
if [[ "$UNIVERSAL" -eq 1 ]]; then
    BUILD_ARGS+=(--arch arm64 --arch x86_64)
fi

swift build "${BUILD_ARGS[@]}" --product SecretVault
swift build "${BUILD_ARGS[@]}" --product secret-vault-mcp

BIN_DIR="$(swift build "${BUILD_ARGS[@]}" --show-bin-path)"
APP_BIN="$BIN_DIR/SecretVault"
BRIDGE_BIN="$BIN_DIR/secret-vault-mcp"
PLIST_SRC="$REPO_ROOT/Packaging/Info.plist"
ICON_SRC="$REPO_ROOT/Packaging/AppIcon.icns"

if [[ ! -x "$APP_BIN" ]]; then
    echo "error: built SecretVault binary not found at $APP_BIN" >&2
    exit 1
fi

if [[ ! -x "$BRIDGE_BIN" ]]; then
    echo "error: built secret-vault-mcp binary not found at $BRIDGE_BIN" >&2
    exit 1
fi

if [[ "$UNIVERSAL" -eq 1 ]]; then
    for bin in "$APP_BIN" "$BRIDGE_BIN"; do
        ARCHS="$(lipo -archs "$bin")"
        if [[ " $ARCHS " != *" arm64 "* || " $ARCHS " != *" x86_64 "* ]]; then
            echo "error: expected universal (arm64 + x86_64) binary at $bin, got: $ARCHS" >&2
            exit 1
        fi
    done
fi

if [[ ! -f "$PLIST_SRC" ]]; then
    echo "error: Info.plist not found at $PLIST_SRC" >&2
    exit 1
fi

if [[ ! -f "$ICON_SRC" ]]; then
    echo "error: AppIcon.icns not found at $ICON_SRC" >&2
    exit 1
fi

PARENT_DIR="$(dirname "$OUTPUT_APP")"
mkdir -p "$PARENT_DIR"
PARENT_DIR="$(cd "$PARENT_DIR" && pwd)"
if [[ "$PARENT_DIR" == "/" ]]; then
    OUTPUT_APP="/$(basename "$OUTPUT_APP")"
else
    OUTPUT_APP="$PARENT_DIR/$(basename "$OUTPUT_APP")"
fi
rm -rf "$OUTPUT_APP"

mkdir -p "$OUTPUT_APP/Contents/MacOS" "$OUTPUT_APP/Contents/Resources"
cp "$APP_BIN" "$OUTPUT_APP/Contents/MacOS/SecretVault"
cp "$BRIDGE_BIN" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
chmod 0755 "$OUTPUT_APP/Contents/MacOS/SecretVault" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
cp "$PLIST_SRC" "$OUTPUT_APP/Contents/Info.plist"
cp "$ICON_SRC" "$OUTPUT_APP/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$OUTPUT_APP/Contents/PkgInfo"

CODESIGN_ARGS=(--force --sign "$SIGN_IDENTITY")
if [[ "$SIGN_IDENTITY" != "-" ]]; then
    CODESIGN_ARGS+=(--options runtime --timestamp)
fi

codesign "${CODESIGN_ARGS[@]}" "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp"
codesign "${CODESIGN_ARGS[@]}" "$OUTPUT_APP"
codesign --verify --deep --strict "$OUTPUT_APP"

if [[ "$SIGN_IDENTITY" != "-" ]]; then
    for target in "$OUTPUT_APP/Contents/MacOS/secret-vault-mcp" "$OUTPUT_APP"; do
        CODESIGN_INFO="$(codesign -dvv "$target" 2>&1)"
        if ! grep -Eq 'flags=.*runtime' <<<"$CODESIGN_INFO"; then
            echo "error: hardened runtime flag missing on signed target: $target" >&2
            exit 1
        fi
    done
fi

echo "Bundled and verified: $OUTPUT_APP (configuration=$CONFIGURATION, universal=$UNIVERSAL, identity=$SIGN_IDENTITY)"
