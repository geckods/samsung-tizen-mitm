#!/bin/sh
# Point selected hostnames at the proxy by bind-mounting a writable hosts file over /etc/hosts.
# Run on the TV with a root shell.
set -eu

IP="${1:?usage: $0 <proxy-ip> [hosts.txt]}"
LIST="${2:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/hosts.txt}"
OUT="${HOSTS_OUT:-/opt/etc/tv_hosts}"
TMP="${OUT}.new"

[ -r "$LIST" ] || { echo "cannot read host list: $LIST" >&2; exit 2; }
if grep -q ' /etc/hosts ' /proc/mounts 2>/dev/null; then
    echo "a hosts bind-mount is already active; run unsteer-hosts.sh first" >&2
    exit 2
fi

{
    echo "127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4"
    echo "::1         localhost localhost.localdomain localhost6 localhost6.localdomain6"
    while IFS= read -r H || [ -n "$H" ]; do
        case "$H" in
            ''|'#'*) continue ;;
        esac
        printf '%s   %s\n' "$IP" "$H"
    done < "$LIST"
} > "$TMP"

mv "$TMP" "$OUT"
mount --bind "$OUT" /etc/hosts

echo "HOSTS_FILE=$OUT"
echo "HOSTS_ENTRIES=$(grep -c "^$IP " /etc/hosts 2>/dev/null || true)"
while IFS= read -r H || [ -n "$H" ]; do
    case "$H" in
        ''|'#'*) continue ;;
    esac
    echo "RESOLVE $H -> $(getent hosts "$H" 2>/dev/null | head -1 || echo none)"
done < "$LIST"
