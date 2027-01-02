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
REQUIRE_SIGNED=0
NOTARIZE_PROFILE=""

resolve_identity_hash_for_authority() {
    local target_authority="$1"
    local identities line hash name
    local pattern='^[[:space:]]*[0-9]+\)[[:space:]]+([0-9A-Fa-f]{40})[[:space:]]+"([^"]+)"[[:space:]]*$'
    identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
    while IFS= read -r line; do
        if [[ "$line" =~ $pattern ]]; then
            hash="${BASH_REMATCH[1]}"
            name="${BASH_REMATCH[2]}"
            if [[ "$name" == "$target_authority" ]]; then
                printf '%s\n' "$hash"
                return 0
            fi
        fi
    done <<<"$identities"
    return 1
}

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
        --require-signed)
            REQUIRE_SIGNED=1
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
Usage: scripts/release-dmg.sh [--output <path/SecretVault.dmg>] [--app-output <path/SecretVault.app>] [--universal] [--sign-identity <id> | --auto-sign] [--require-signed] [--notarize-profile <keychain-profile>]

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

if [[ "$OUTPUT_DMG" != /* ]]; then
    OUTPUT_DMG="$PWD/$OUTPUT_DMG"
fi

if [[ -d "$OUTPUT_DMG" ]]; then
    echo "error: --output points to an existing directory: $OUTPUT_DMG" >&2
    exit 2
fi

if [[ -n "$APP_OUTPUT" && "$APP_OUTPUT" != /* ]]; then
    APP_OUTPUT="$PWD/$APP_OUTPUT"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/secretvault-release-dmg.XXXXXX")"
STAGE_DIR="$WORK_DIR/dmg-stage"
BUILT_APP="$WORK_DIR/SecretVault.app"
STAGED_DMG="$WORK_DIR/SecretVault.dmg"
APP_STAGE=""
DMG_STAGE=""
cleanup() {
    rm -rf "$WORK_DIR"
    if [[ -n "$APP_STAGE" ]]; then
        rm -rf "$APP_STAGE"
    fi
    if [[ -n "$DMG_STAGE" ]]; then
        rm -f "$DMG_STAGE"
    fi
}
trap cleanup EXIT

BUNDLE_ARGS=(--release --output "$BUILT_APP")
if [[ "$UNIVERSAL" -eq 1 ]]; then
    BUNDLE_ARGS+=(--universal)
fi
if [[ "$AUTO_SIGN" -eq 1 ]]; then
    BUNDLE_ARGS+=(--auto-sign)
elif [[ "$EXPLICIT_SIGN_IDENTITY" -eq 1 ]]; then
    BUNDLE_ARGS+=(--sign-identity "$SIGN_IDENTITY")
fi
if [[ "$REQUIRE_SIGNED" -eq 1 ]]; then
    BUNDLE_ARGS+=(--require-signed)
fi

"$SCRIPT_DIR/bundle-app.sh" "${BUNDLE_ARGS[@]}"

CODESIGN_INFO="$(codesign -dvv "$BUILT_APP" 2>&1)"
IS_ADHOC=0
if grep -Fq "Signature=adhoc" <<<"$CODESIGN_INFO"; then
    IS_ADHOC=1
fi

LEAF_AUTHORITY="$(sed -nE '/^Authority=/{s/^Authority=//p;q;}' <<<"$CODESIGN_INFO")"

if [[ -n "$NOTARIZE_PROFILE" ]]; then
    if [[ "$IS_ADHOC" -eq 1 ]]; then
        echo "error: --notarize-profile requires a Developer ID Application signing identity (detected: ad-hoc)" >&2
        exit 1
    fi
    if [[ -z "$LEAF_AUTHORITY" ]]; then
        echo "error: --notarize-profile requires a Developer ID Application signing identity (detected: none)" >&2
        exit 1
    fi
    if [[ "$LEAF_AUTHORITY" != "Developer ID Application:"* ]]; then
        echo "error: --notarize-profile requires a Developer ID Application signing identity (detected: $LEAF_AUTHORITY)" >&2
        exit 1
    fi
fi

RESOLVED_IDENTITY="-"
if [[ "$IS_ADHOC" -eq 0 ]]; then
    if [[ "$EXPLICIT_SIGN_IDENTITY" -eq 1 && "$SIGN_IDENTITY" != "-" ]]; then
        RESOLVED_IDENTITY="$SIGN_IDENTITY"
    else
        if [[ -z "$LEAF_AUTHORITY" ]]; then
            echo "error: unable to determine signing identity from $BUILT_APP" >&2
            exit 1
        fi
        if RESOLVED_HASH="$(resolve_identity_hash_for_authority "$LEAF_AUTHORITY")"; then
            RESOLVED_IDENTITY="$RESOLVED_HASH"
        else
            RESOLVED_IDENTITY="$LEAF_AUTHORITY"
        fi
    fi
fi

mkdir -p "$STAGE_DIR"
ditto "$BUILT_APP" "$STAGE_DIR/SecretVault.app"
ln -s /Applications "$STAGE_DIR/Applications"

hdiutil create \
    -volname "Secret Vault" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    "$STAGED_DMG"

hdiutil verify "$STAGED_DMG"

if [[ "$IS_ADHOC" -eq 0 ]]; then
    codesign --force --timestamp --sign "$RESOLVED_IDENTITY" "$STAGED_DMG"
    codesign --verify --verbose=2 "$STAGED_DMG"
fi

if [[ -n "$NOTARIZE_PROFILE" ]]; then
    xcrun notarytool submit "$STAGED_DMG" --keychain-profile "$NOTARIZE_PROFILE" --wait
    xcrun stapler staple "$STAGED_DMG"
    xcrun stapler validate "$STAGED_DMG"
    spctl --assess --type open --context context:primary-signature -vv "$STAGED_DMG"
fi

if [[ -n "$APP_OUTPUT" ]]; then
    APP_PARENT="$(dirname "$APP_OUTPUT")"
    mkdir -p "$APP_PARENT"
    APP_PARENT="$(cd "$APP_PARENT" && pwd -P)"
    APP_BASENAME="$(basename "$APP_OUTPUT")"
    if [[ "$APP_PARENT" == "/" ]]; then
        APP_OUTPUT="/$APP_BASENAME"
    else
        APP_OUTPUT="$APP_PARENT/$APP_BASENAME"
    fi
    APP_STAGE="$APP_PARENT/.$APP_BASENAME.staging.$$"
    APP_BACKUP="$APP_PARENT/.$APP_BASENAME.backup.$$"
    rm -rf "$APP_STAGE" "$APP_BACKUP"
    ditto "$BUILT_APP" "$APP_STAGE"
    codesign --verify --deep --strict "$APP_STAGE"
    if [[ -e "$APP_OUTPUT" || -L "$APP_OUTPUT" ]]; then
        mv "$APP_OUTPUT" "$APP_BACKUP"
    fi
    if ! mv "$APP_STAGE" "$APP_OUTPUT"; then
        if [[ -e "$APP_BACKUP" || -L "$APP_BACKUP" ]]; then
            mv "$APP_BACKUP" "$APP_OUTPUT" || true
        fi
        echo "error: failed to publish app bundle to $APP_OUTPUT" >&2
        exit 1
    fi
    if ! codesign --verify --deep --strict "$APP_OUTPUT"; then
        rm -rf "$APP_OUTPUT"
        if [[ -e "$APP_BACKUP" || -L "$APP_BACKUP" ]]; then
            mv "$APP_BACKUP" "$APP_OUTPUT" || true
        fi
        echo "error: signature verification failed for published app bundle $APP_OUTPUT" >&2
        exit 1
    fi
    rm -rf "$APP_BACKUP"
fi

DMG_PARENT="$(dirname "$OUTPUT_DMG")"
mkdir -p "$DMG_PARENT"
DMG_PARENT="$(cd "$DMG_PARENT" && pwd -P)"
DMG_BASENAME="$(basename "$OUTPUT_DMG")"
if [[ "$DMG_PARENT" == "/" ]]; then
    OUTPUT_DMG="/$DMG_BASENAME"
else
    OUTPUT_DMG="$DMG_PARENT/$DMG_BASENAME"
fi
if [[ -d "$OUTPUT_DMG" ]]; then
    echo "error: --output points to an existing directory: $OUTPUT_DMG" >&2
    exit 2
fi
DMG_STAGE="$DMG_PARENT/.$DMG_BASENAME.staging.$$"
rm -f "$DMG_STAGE"
cp -p "$STAGED_DMG" "$DMG_STAGE"
mv -f "$DMG_STAGE" "$OUTPUT_DMG"

SHA_LINE="$(shasum -a 256 "$OUTPUT_DMG")"
DMG_SHA256="${SHA_LINE%% *}"

echo "Packaged DMG: $OUTPUT_DMG (universal=$UNIVERSAL, identity=$RESOLVED_IDENTITY, notarized=$([[ -n "$NOTARIZE_PROFILE" ]] && echo yes || echo no))"
echo "SHA-256: $DMG_SHA256"
