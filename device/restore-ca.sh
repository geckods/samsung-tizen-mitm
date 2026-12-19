#!/bin/sh
# Restore the telemetry trust bundle from the backup made by install-ca.sh.
set -eu

V="${VDCA_BUNDLE:-/opt/data/cert/vdca.pem}"
B="${VDCA_BACKUP:-/opt/etc/vdca.pem.orig}"

[ -f "$B" ] || { echo "no backup at $B" >&2; exit 1; }

cp -p "$B" "$V"
rm -f "$B"
echo "RESTORED=yes"
echo "SIZE_NOW=$(wc -c < "$V")"
echo "CERTS_NOW=$(grep -c 'BEGIN CERTIFICATE' "$V")"
echo "SHA_NOW=$(sha256sum "$V" | cut -c1-16)"
