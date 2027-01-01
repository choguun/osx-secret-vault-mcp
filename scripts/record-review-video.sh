#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    cat <<'EOF' >&2
Usage: scripts/record-review-video.sh <frames-dir> <output.mp4> [seconds-per-frame=4]
EOF
    exit 2
fi

FRAMES_DIR="$1"
OUTPUT_MP4="$2"
SECONDS_PER_FRAME="${3:-4}"
FADE_DURATION="0.35"

if [[ ! -d "$FRAMES_DIR" ]]; then
    echo "error: frames directory does not exist: $FRAMES_DIR" >&2
    exit 1
fi

if ! awk -v d="$SECONDS_PER_FRAME" -v f="$FADE_DURATION" 'BEGIN { exit !(d ~ /^[0-9]+([.][0-9]+)?$/ && d > f + 0.15) }'; then
    echo "error: seconds-per-frame must be a number greater than 0.5 (got: $SECONDS_PER_FRAME)" >&2
    exit 2
fi

FFMPEG=""
if command -v ffmpeg >/dev/null 2>&1; then
    FFMPEG="$(command -v ffmpeg)"
elif [[ -x /Users/choguun/.local/bin/ffmpeg ]]; then
    FFMPEG="/Users/choguun/.local/bin/ffmpeg"
elif [[ -x /opt/homebrew/bin/ffmpeg ]]; then
    FFMPEG="/opt/homebrew/bin/ffmpeg"
elif [[ -x /usr/local/bin/ffmpeg ]]; then
    FFMPEG="/usr/local/bin/ffmpeg"
else
    echo "error: ffmpeg not found on PATH or in /Users/choguun/.local/bin/ffmpeg" >&2
    exit 1
fi

FRAMES=()
while IFS= read -r -d '' file; do
    FRAMES+=("$file")
done < <(LC_ALL=C find "$FRAMES_DIR" -maxdepth 1 -type f -name '*.png' -print0 | LC_ALL=C sort -z)

FRAME_COUNT="${#FRAMES[@]}"
if [[ "$FRAME_COUNT" -eq 0 ]]; then
    echo "error: no PNG frames found in $FRAMES_DIR" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUTPUT_MP4")"

FFMPEG_INPUTS=()
FILTER_PARTS=()
SCALE_CHAIN="scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#16181D,setsar=1,fps=30,format=yuv420p,settb=1/30"

for ((i = 0; i < FRAME_COUNT; i++)); do
    FFMPEG_INPUTS+=(-loop 1 -t "$SECONDS_PER_FRAME" -i "${FRAMES[$i]}")
    FILTER_PARTS+=("[${i}:v]${SCALE_CHAIN}[v${i}]")
done

if [[ "$FRAME_COUNT" -eq 1 ]]; then
    FILTER_COMPLEX="${FILTER_PARTS[0]}"
    FINAL_LABEL="[v0]"
else
    PREV_LABEL="[v0]"
    for ((i = 1; i < FRAME_COUNT; i++)); do
        OFFSET="$(awk -v idx="$i" -v dur="$SECONDS_PER_FRAME" -v fade="$FADE_DURATION" 'BEGIN { printf "%.3f", idx * (dur - fade) }')"
        OUT_LABEL="[x${i}]"
        FILTER_PARTS+=("${PREV_LABEL}[v${i}]xfade=transition=fade:duration=${FADE_DURATION}:offset=${OFFSET}${OUT_LABEL}")
        PREV_LABEL="$OUT_LABEL"
    done
    FILTER_COMPLEX="$(IFS=';'; echo "${FILTER_PARTS[*]}")"
    FINAL_LABEL="$PREV_LABEL"
fi

"$FFMPEG" -y -hide_banner -loglevel error \
    "${FFMPEG_INPUTS[@]}" \
    -filter_complex "$FILTER_COMPLEX" \
    -map "$FINAL_LABEL" \
    -c:v libx264 \
    -pix_fmt yuv420p \
    -r 30 \
    -movflags +faststart \
    "$OUTPUT_MP4"

echo "Recorded review video: $OUTPUT_MP4 ($FRAME_COUNT frames, ${SECONDS_PER_FRAME}s/frame, 1920x1080 h264 30fps)"
