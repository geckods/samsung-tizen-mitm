#!/bin/sh
# Remove the hosts bind-mount installed by steer-hosts.sh.
set -eu

OUT="${HOSTS_OUT:-/opt/etc/tv_hosts}"

if grep -q ' /etc/hosts ' /proc/mounts 2>/dev/null; then
    umount /etc/hosts
    echo "UMOUNT=ok"
else
    echo "UMOUNT=not_mounted"
fi

rm -f "$OUT" "${OUT}.new"
echo "HOSTS_NOW:"
head -3 /etc/hosts 2>/dev/null || true
