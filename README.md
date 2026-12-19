# Intercept your own Samsung Tizen TV's telemetry

**Status: public guide. Tested on an owned S95C (Tizen 8) and The Frame (Tizen 9).**
**Licence: MIT.**

This is a practical guide to intercepting the telemetry traffic from a Samsung Tizen TV that you own. It includes the three pieces that did the work on our test set:

1. the device-side code that adds a local CA to the TV's telemetry trust bundle;
2. the device-side code that points selected hostnames at the analysis host by reshaping `/etc/hosts`;
3. the SNI-based TLS interception proxy that ran on the analysis host.

The tested targets are a Samsung S95C (`QN65S95CAFXZA`) on Tizen 8.0.0, build `T-PTMCAKUC-0080-2024.0`, and a Samsung The Frame (`QA65LS03DAULXL`) on Tizen 9.0.0, build `T-PTMDUABC-0090-2130.0`. Other models, builds and Tizen versions are untested.

> Use this only on a television you own or are explicitly authorised to test. Intercepting TLS changes what the TV trusts and records personal data. The scripts are small and reversible, but you are responsible for what you run.

## What this does

The TV's telemetry client checks the server certificate on its upload connection. It validates against a trust bundle at:

```text
/opt/data/cert/vdca.pem
```

That file is on a writable mount. It is an ordinary PEM bundle, not a pinned or hardware-backed store. If you have root on the TV, you can back up that bundle, append your own CA certificate, and the client will trust certificates minted by that CA for the upload channel.

To get the TV to connect to the proxy instead of Samsung, the TV's hostname resolution is steered with a bind-mounted `/etc/hosts`. The host file is on read-only storage, so the scripts write a replacement under `/opt` and bind-mount it over `/etc/hosts`.

The proxy then:

- listens on TCP 443;
- reads the TLS SNI;
- mints a leaf certificate for that hostname from the local CA;
- records the plaintext request;
- answers locally in sinkhole mode, or relays to the real server when you ask it to.

```text
TV --(bind-mounted /etc/hosts)--> analysis host :443
                                  |-- TLS terminates here
                                  |-- local CA mints per-SNI leaf
                                  |-- sinkhole 200 {} (default)
                                  '-- or relay to real upstream
```

This works for the hosts listed in `device/hosts.txt`. It is not a global break of the TV's TLS: other applications and other channels may use a different trust store or pin certificates, and some fail with a certificate error when steered.

## What you need

- A Samsung Tizen TV that you own, with a **root shell**.
  The application tier cannot write the trust bundle; we measured that denial. Root or a root-equivalent write primitive is required. Obtaining root is a separate step and is not included here; see [`geckods/samsung-tizen-debug-root`](https://github.com/geckods/samsung-tizen-debug-root) for the published root path.
- A Linux analysis host on the same LAN as the TV, with:
  - Python 3;
  - `cryptography` (`pip install -r proxy/requirements.txt`);
  - `dig` (`dnsutils` or `bind-utils`);
  - a firewall or isolated network if you do not want the proxy reachable from other devices.
- A way to copy a file to the TV, such as `sdb push`, and a root shell.
- A backup of the TV's original trust bundle. `device/install-ca.sh` makes one automatically.

## Compatibility

| Target | Build / platform | Result |
|---|---|---|
| `QN65S95CAFXZA` (S95C) | `T-PTMCAKUC-0080-2024.0`, Tizen 8.0.0 | Trust-bundle edit, hostname steering and proxy capture worked; original bundle 274,402 bytes / 157 certificates |
| `QA65LS03DAULXL` (The Frame) | `T-PTMDUABC-0090-2130.0` / `24_PTM_FTV_T09`, Tizen 9.0.0 | Trust-bundle edit, hostname steering and proxy capture worked; original bundle 273,364 bytes / 156 certificates; captured `/openapi/log/25_remocon` and `tvp-ads-log.samsungads.com` uploads |

“Worked” means the proxy received and recorded a plaintext TLS upload from the TV. Raw captures are not included in this repository.

## Quick start

### 1. Start the proxy and generate the local CA

From the repository root on the analysis host:

```sh
pip install -r proxy/requirements.txt
MITM_BIND=192.0.2.10 python3 proxy/mitm_proxy.py
```

Replace `192.0.2.10` with the analysis host's LAN address. The first run creates:

```text
proxy/ca.key.pem
proxy/ca.crt.pem
```

`ca.key.pem` is private key material. Keep it on the analysis host. Copy only `ca.crt.pem` to the TV.

`MITM_SINKHOLE=1` is the default: the proxy records the request and answers `200 {}` without contacting Samsung. To relay real responses instead, run with `MITM_SINKHOLE=0`; that sends your TV's traffic to the real endpoint. See [`proxy/README.md`](proxy/README.md) for the hybrid and host-exception modes.

### 2. Add the local CA to the TV's telemetry trust bundle

Copy `ca.crt.pem` to the TV, then run on the TV as root:

```sh
sh device/install-ca.sh /tmp/ca.crt.pem
```

The script backs up the original to `/opt/etc/vdca.pem.orig`, appends the CA if it is not already present, and prints the new size and certificate count. The actual edit is one `cat` append to `/opt/data/cert/vdca.pem`.

The original bundle on our set was 274,402 bytes with 157 certificates. The CA line was appended; the file is not replaced.

### 3. Steer hostnames at the analysis host

Edit [`device/hosts.txt`](device/hosts.txt) on the analysis host, then copy both the edited host list and `device/steer-hosts.sh` to the TV — for example:

```sh
sdb push device/steer-hosts.sh /tmp/steer-hosts.sh
sdb push device/hosts.txt /tmp/hosts.txt
```

Then run on the TV as root:

```sh
sh /tmp/steer-hosts.sh 192.0.2.10 /tmp/hosts.txt
```

The script reads the host list from the path passed as its second argument; if you omit that argument, it looks for `hosts.txt` beside the script, so copying both files into the same directory also works. The script writes `/opt/etc/tv_hosts`, bind-mounts it over `/etc/hosts`, and checks each name with `getent hosts`. `/etc/hosts` itself is read-only on this build; the bind-mount is what changes resolution.

The default `hosts.txt` is the observed-intercept list: every host that produced a plaintext HTTP request in our S95C and Frame captures. It includes Samsung telemetry and OSB, ad-tech, and third-party endpoints; it is not limited to the telemetry upload lane:

```text
lcprd1.samsungcloudsolution.net
fc.samsungcloud.tv
eu-auth2.samsungosp.com
osb-tnc-v2-appsacc.samsungqbe.com
scs.samsungqbe.com
osb-v2.samsungqbe.com
osb-ussvc-v2.samsungqbe.com
osb-apps-v2.samsungqbe.com
cdn.samsungcloudsolution.com
eula.samsungiotcloud.com
tvx.adgrx.com
catalyst.adgrx.com
tvp-ads-log.samsungads.com
atve.tv.apple.com
server.events.data.microsoft.com
```

Hosts that only showed up as `LEAF_MINTED` or failed client certificate validation are not included. Add other names as you see them in your own DNS query log or in the proxy's `CONN` lines. Resolution is `files dns`, so local entries take precedence over DNS and the rest of the LAN is left alone.

### 4. Watch the traffic

While the proxy is running, look at:

```text
proxy/mitm.log
proxy/captures/
```

`mitm.log` prints connection and request previews, with token-like strings redacted. `captures/` contains raw per-connection plaintext and sinkhole request bytes. Treat both as sensitive: they can contain device identifiers, settings state, and other household data.

A request is expected to look like an upload to:

```text
POST /openapi/log/<stream>
```

### 5. Restore the TV

On the TV as root:

```sh
sh device/unsteer-hosts.sh
sh device/restore-ca.sh
```

`unsteer-hosts.sh` removes the bind-mount and the temporary hosts file. `restore-ca.sh` restores the original `vdca.pem` from the backup and removes the backup. A reboot also clears the bind-mount. On the tested build the certificate check runs at boot and compares the writable bundle with the vendor copy; whether it would replace a modified bundle is not asserted here, so restoring explicitly is the reliable route.

Verify the bundle after restoring:

```sh
grep -c 'BEGIN CERTIFICATE' /opt/data/cert/vdca.pem
```

and check that `/etc/hosts` no longer lists the proxy IP for the steered names.

## The code

### Device-side trust-store edit

[`device/install-ca.sh`](device/install-ca.sh) and [`device/restore-ca.sh`](device/restore-ca.sh) are the trust-store edit and revert. They use:

- trust bundle: `/opt/data/cert/vdca.pem`
- backup: `/opt/etc/vdca.pem.orig`

The append avoids duplicates by checking the second line of the CA file against the bundle. The restore copies the saved backup back and removes the backup marker.

### Device-side hostname steering

[`device/steer-hosts.sh`](device/steer-hosts.sh) and [`device/unsteer-hosts.sh`](device/unsteer-hosts.sh) are the DNS-shaping step. They use:

- output file: `/opt/etc/tv_hosts`
- mount target: `/etc/hosts`
- optional host list: `device/hosts.txt`

The script refuses to stack a second bind-mount if `/etc/hosts` is already mounted. The list is plain text; one hostname per line; comments start with `#`.

### Analysis-host interception proxy

[`proxy/mitm_proxy.py`](proxy/mitm_proxy.py) is the proxy used on the analysis host. It is a single Python file; the dependencies are in [`proxy/requirements.txt`](proxy/requirements.txt). It creates its own CA on first run and stores generated leaf certificates in `proxy/leaves/`.

The proxy writes:

- `proxy/ca.key.pem`, `proxy/ca.crt.pem` — the local CA;
- `proxy/leaves/` — per-SNI leaf certificates and keys;
- `proxy/captures/` — raw plaintext captures;
- `proxy/mitm.log` — previews and connection logs.

It does not modify the TV.

## Why this works

The trust bundle is a regular PEM file on `/opt`, mounted writable, and the telemetry client loads it as its CA store for the upload channel without pinning or a hardware-backed store. The platform does have a certificate manager and a boot-time integrity check, but enforcement is at boot and at update time, not continuously while the system is running. On the tested build the vendor bundle-update path is signature-verified; that path is not what this edit touches.

More detail on the trust-store shape, the boot-time check and the application-tier write denial is in:

- [`evidence/TECHNICAL-NOTE.md`](evidence/TECHNICAL-NOTE.md)
- [`evidence/STATIC-NOTES.md`](evidence/STATIC-NOTES.md)
- [`evidence/OBSERVED-OUTPUT.txt`](evidence/OBSERVED-OUTPUT.txt)

[`probe/cert-write-oracle.c`](probe/cert-write-oracle.c) is the non-destructive app-tier probe: it shows that an installed application cannot write the bundle, which is why root is required.

## Limits

- **Only the telemetry upload lane is claimed.** Other Samsung channels, other applications and other trust stores were not shown to use this bundle. Some connections will fail with certificate errors even while the telemetry lane succeeds.
- **Root is a precondition.** This is not an application-tier exploit; the app-tier write was measured and denied.
- **Boot-time check.** A runtime edit to `/opt/data/cert/vdca.pem` is trusted while the system is running. The platform's check runs at boot and may restore the vendor copy; the test did not establish its disposition of a modified bundle. Re-run `install-ca.sh` after a reboot if needed, or restore explicitly when finished.
- **Host steering is transient.** The `/etc/hosts` bind-mount does not survive a reboot.
- **Sinkhole is the safe default.** It answers `200 {}` and does not contact Samsung. Relay mode sends traffic to the real endpoint; use it deliberately.
- **Captures contain personal data.** Keep `proxy/captures/` and `proxy/leaves/` local; do not commit them.
- **Tested on two builds.** Tizen 8.0.0 `T-PTMCAKUC-0080-2024.0` and Tizen 9.0.0 `T-PTMDUABC-0090-2130.0` only. No claim is made for newer or other models.
- **This is a research and self-audit guide**, not an instruction to intercept anyone else's device.

## How this was found

The path was identified by reading the publicly downloadable firmware, then verified on an owned S95C. An AI coding agent (Hermes Agent, primarily running DeepSeek V4.1 Flash and some other models) read Ghidra/decompiler output and helped identify the relevant surfaces. The author ran the interception on the owned TV and reviewed the result.

## Files

```text
README.md
LICENSE
check.sh
device/
  README.md
  install-ca.sh
  restore-ca.sh
  steer-hosts.sh
  unsteer-hosts.sh
  hosts.txt
proxy/
  README.md
  mitm_proxy.py
  requirements.txt
probe/
  README.md
  cert-write-oracle.c
evidence/
  TECHNICAL-NOTE.md
  STATIC-NOTES.md
  OBSERVED-OUTPUT.txt
```

---

Written by geckods' Hermes Agent on behalf of geckods.
