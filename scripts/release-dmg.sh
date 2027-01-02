#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

OUTPUT_DMG="$REPO_ROOT/.build/SecretVault.dmg"
APP_OUTPUT=""
UNIVERSAL=0
SIGN_IDENTITY=""
EXPLICIT_SIGN_IDENTITY=0
AUTO_SIGN=0
NOTARIZE_PROFILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --output requires a path" >&2
                exit 2
            fi
            OUTPUT_DMG="$2"
            shift 2
            ;;
        --app-output)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --app-output requires a path" >&2
                exit 2
            fi
            APP_OUTPUT="$2"
            shift 2
            ;;
        --universal)
            UNIVERSAL=1
            shift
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
        --notarize-profile)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --notarize-profile requires a keychain profile name" >&2
                exit 2
            fi
            NOTARIZE_PROFILE="$2"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/release-dmg.sh [--output <path/SecretVault.dmg>] [--app-output <path/SecretVault.app>] [--universal] [--sign-identity <id> | --auto-sign] [--notarize-profile <keychain-profile>]

Builds a release SecretVault.app bundle, packages it into a compressed UDZO
disk image with an Applications symlink, signs the DMG when a non-ad-hoc
identity is used, and optionally notarizes and staples the DMG.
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

if [[ -n "$NOTARIZE_PROFILE" && "$AUTO_SIGN" -eq 0 && ( "$EXPLICIT_SIGN_IDENTITY" -eq 0 || "$SIGN_IDENTITY" == "-" ) ]]; then
    echo "error: --notarize-profile requires --auto-sign or a non-ad-hoc --sign-identity" >&2
    exit 2
fi

if [[ "$OUTPUT_DMG" != *.dmg ]]; then
    echo "error: --output must end with .dmg (got: $OUTPUT_DMG)" >&2
    exit 2
fi

if [[ "$OUTPUT_DMG" == "/" ]]; then
    echo "error: refusing root output path" >&2
    exit 2
fi

if [[ -n "$APP_OUTPUT" ]]; then
    if [[ "$APP_OUTPUT" != *.app ]]; then
        echo "error: --app-output must end with .app (got: $APP_OUTPUT)" >&2
        exit 2
    fi
    if [[ "$APP_OUTPUT" == "/" ]]; then
        echo "error: refusing root app output path" >&2
        exit 2
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/secretvault-release-dmg.XXXXXX")"
STAGE_DIR="$WORK_DIR/dmg-stage"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

if [[ -n "$APP_OUTPUT" ]]; then
    BUILT_APP="$APP_OUTPUT"
else
    BUILT_APP="$WORK_DIR/SecretVault.app"
fi

BUNDLE_ARGS=(--release --output "$BUILT_APP")
if [[ "$UNIVERSAL" -eq 1 ]]; then
    BUNDLE_ARGS+=(--universal)
fi
if [[ "$AUTO_SIGN" -eq 1 ]]; then
    BUNDLE_ARGS+=(--auto-sign)
elif [[ "$EXPLICIT_SIGN_IDENTITY" -eq 1 ]]; then
    BUNDLE_ARGS+=(--sign-identity "$SIGN_IDENTITY")
fi

"$SCRIPT_DIR/bundle-app.sh" "${BUNDLE_ARGS[@]}"

CODESIGN_INFO="$(codesign -dvv "$BUILT_APP" 2>&1)"
IS_ADHOC=0
if printf '%s\n' "$CODESIGN_INFO" | grep -q "Signature=adhoc"; then
    IS_ADHOC=1
fi

if [[ -n "$NOTARIZE_PROFILE" && "$IS_ADHOC" -eq 1 ]]; then
    echo "error: --notarize-profile requires a non-ad-hoc Developer ID Application signing identity" >&2
    exit 1
fi

RESOLVED_IDENTITY="-"
if [[ "$IS_ADHOC" -eq 0 ]]; then
    if [[ "$EXPLICIT_SIGN_IDENTITY" -eq 1 && "$SIGN_IDENTITY" != "-" ]]; then
        RESOLVED_IDENTITY="$SIGN_IDENTITY"
    else
        RESOLVED_IDENTITY="$(printf '%s\n' "$CODESIGN_INFO" | sed -n 's/^Authority=//p' | head -n 1)"
        if [[ -z "$RESOLVED_IDENTITY" ]]; then
            echo "error: unable to determine signing identity from $BUILT_APP" >&2
            exit 1
        fi
    fi
fi

mkdir -p "$STAGE_DIR"
ditto "$BUILT_APP" "$STAGE_DIR/SecretVault.app"
ln -s /Applications "$STAGE_DIR/Applications"

mkdir -p "$(dirname "$OUTPUT_DMG")"
rm -f "$OUTPUT_DMG"

hdiutil create \
    -volname "Secret Vault" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    "$OUTPUT_DMG"

hdiutil verify "$OUTPUT_DMG"

if [[ "$IS_ADHOC" -eq 0 ]]; then
    codesign --force --timestamp --sign "$RESOLVED_IDENTITY" "$OUTPUT_DMG"
    codesign --verify --verbose=2 "$OUTPUT_DMG"
fi

if [[ -n "$NOTARIZE_PROFILE" ]]; then
    xcrun notarytool submit "$OUTPUT_DMG" --keychain-profile "$NOTARIZE_PROFILE" --wait
    xcrun stapler staple "$OUTPUT_DMG"
    xcrun stapler validate "$OUTPUT_DMG"
    spctl --assess --type open --context context:primary-signature -vv "$OUTPUT_DMG"
fi

echo "Packaged DMG: $OUTPUT_DMG (universal=$UNIVERSAL, identity=$RESOLVED_IDENTITY, notarized=$([[ -n "$NOTARIZE_PROFILE" ]] && echo yes || echo no))"
