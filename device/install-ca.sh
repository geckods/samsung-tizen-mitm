#!/bin/sh
# Append a local CA certificate to the TV telemetry trust bundle.
# Run on the TV with a root shell.
set -eu

V="${VDCA_BUNDLE:-/opt/data/cert/vdca.pem}"
CA="${1:?usage: $0 /path/to/ca.crt.pem}"
B="${VDCA_BACKUP:-/opt/etc/vdca.pem.orig}"

[ -r "$CA" ] || { echo "cannot read CA: $CA" >&2; exit 2; }
[ -w "$V" ] || { echo "bundle is not writable: $V" >&2; exit 2; }
[ -f "$V" ] || { echo "bundle missing: $V" >&2; exit 2; }

if [ -f "$B" ]; then
    echo "BACKUP=already_present $B"
else
    cp -p "$V" "$B"
    echo "BACKUP=created $B"
fi

echo "ORIG_SIZE=$(wc -c < "$B")"
echo "ORIG_SHA=$(sha256sum "$B" | cut -c1-16)"

LINE=$(sed -n '2p' "$CA")
if [ -n "$LINE" ] && grep -qF "$LINE" "$V"; then
    echo "CA=already_present"
else
    cat "$CA" >> "$V"
    echo "APPENDED_BYTES=$(wc -c < "$CA")"
fi

echo "NEW_SIZE=$(wc -c < "$V")"
echo "CERTS=$(grep -c 'BEGIN CERTIFICATE' "$V")"
