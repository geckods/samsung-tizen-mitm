# Device-side scripts

These are the TV-side steps from the recorded run, written as small sh scripts. They need a root shell on the TV and a writable `/opt`.

## 1. Add the local CA

Copy the proxy's `ca.crt.pem` to the TV (for example with `sdb push`), then run:

```sh
sh install-ca.sh /tmp/ca.crt.pem
```

The script backs up `/opt/data/cert/vdca.pem` to `/opt/etc/vdca.pem.orig`, appends the CA if it is not already present, and prints the resulting size and certificate count.

Restore the original bundle:

```sh
sh restore-ca.sh
```

## 2. Steer hostnames at the proxy

Edit `hosts.txt` so it contains the hostnames you want to intercept. Run with the proxy's LAN address:

```sh
sh steer-hosts.sh 192.0.2.10 /tmp/hosts.txt
```

`/etc/hosts` is on read-only storage, so the script writes `/opt/etc/tv_hosts` and bind-mounts it over `/etc/hosts`. Resolution uses `files dns`, so those entries win locally. The script checks each name with `getent hosts`.

Remove the bind-mount:

```sh
sh unsteer-hosts.sh
```

The bind-mount is transient and disappears on reboot. The CA append persists until `restore-ca.sh` runs or the boot-time certificate check restores the bundle.

## Tested paths

- Bundle: `/opt/data/cert/vdca.pem`
- Backup: `/opt/etc/vdca.pem.orig`
- Bind-mounted hosts file: `/opt/etc/tv_hosts`
