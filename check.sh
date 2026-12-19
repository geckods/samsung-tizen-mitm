#!/bin/sh
# Build-check the probe and syntax-check the device/proxy helpers without touching a device.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

for f in "$HERE"/device/*.sh; do
    sh -n "$f"
done
echo "syntax ok: device scripts"

python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$HERE/proxy/mitm_proxy.py"
echo "syntax ok: proxy/mitm_proxy.py"

CC=${CC:-arm-linux-gnueabihf-gcc}
if command -v "$CC" >/dev/null 2>&1; then
    "$CC" -O2 -static -o "$TMP/cert-write-oracle" "$HERE/probe/cert-write-oracle.c"
    echo "compiled cert-write-oracle"
else
    echo "skipped probe compile: missing cross compiler: $CC" >&2
fi
