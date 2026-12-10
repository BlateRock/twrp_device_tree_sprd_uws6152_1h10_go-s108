#!/usr/bin/env bash
# Attach the factory SPRD AVB blob/footer to a built recovery.img and pad it
# to the partition size. Input may already be padded by the build system; the
# padding after the appended dtbo is stripped first.
# Usage: bash post_build.sh <recovery.img>
set -euo pipefail

IN="${1:-}"
[ -n "$IN" ] || { echo "usage: $0 <recovery.img>"; exit 2; }
[ -f "$IN" ] || { echo "FATAL: missing $IN"; exit 2; }

TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${IN%.img}_avb.img"

for f in recovery_vbmeta_blob.bin recovery_avb_footer.bin recovery_chain_pubkey.bin dtb.img; do
  [ -f "$TOOLS/$f" ] || { echo "FATAL: missing $TOOLS/$f"; exit 2; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

python3 - "$IN" "$WORK/payload.img" <<'EOF'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sz = struct.unpack_from('<I', d, 1632)[0]
off = struct.unpack_from('<Q', d, 1636)[0]
if sz and off:
    end = (off + sz + 2047) // 2048 * 2048
    if end < len(d):
        d = d[:end]
open(sys.argv[2], 'wb').write(d)
EOF

python3 "$TOOLS/avb_attach.py" \
  --input  "$WORK/payload.img" \
  --output "$OUT" \
  --dtb    "$TOOLS/dtb.img" \
  --blob   "$TOOLS/recovery_vbmeta_blob.bin" \
  --footer "$TOOLS/recovery_avb_footer.bin" \
  --pubkey "$TOOLS/recovery_chain_pubkey.bin" \
  --partition-size 41943040 \
  --force-os-version

[ "$(stat -c%s "$OUT")" = 41943040 ] || { echo "FATAL: bad size"; exit 2; }
echo "output: $OUT ($(stat -c%s "$OUT") B), md5 $(md5sum "$OUT" | cut -d' ' -f1)"
