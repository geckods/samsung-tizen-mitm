# Technical evidence — the telemetry client's CA trust anchor is a writable, unpinned file with a boot-time-only integrity check

## What the defect is

The device's telemetry client validates the certificate of the server it uploads to — that control exists and it does run — but the trust anchor it validates against is an ordinary file on a writable mount:

- path `/opt/data/cert/vdca.pem`, **274,402 B**, mode `-rw-r--r--` (0644), owning uid 5001;
- the mount is `/opt`, mounted `rw,noatime,dncs` — writable, not a read-only or hardware-backed location.

That path is a **literal in the telemetry client's own code**, and it is the store that client's verification reads.
The client holds it as its trust store for its own uploads (`POST /openapi/log/<stream>`), with **no certificate pinning and no hardware-backed trust store** on that channel.

Consequence: with root or a root-equivalent write primitive, the owner can add a certificate this bundle trusts for the vendor's hostnames. On the tested device, after the bundle was backed up and extended and the hostnames were steered, the client's previously aborting `unknown_ca` handshakes completed. The raw handshake transcript is not included here; the device-side and proxy code that implements the path is in this repository.
## The platform's own mechanism for this file, and why it does not close it

The device ships a certificate manager: `/usr/apps/ca-manager/`, referenced by two systemd units.
Both the units and the scripts were read from the firmware for the tested model.

- **`vdca-check.service`** — `Description=Check integrity of vdca pem file`, `ExecStart=/usr/apps/ca-manager/check_vdca.sh`, `WantedBy=basic.target` (**boot**).
  The script compares the writable bundle (`/opt/data/cert/vdca.pem`) against a vendor-held copy (`/usr/share/cert/vdca.pem`) by `sha256sum`, and on mismatch **restores** it: copy → `mv` into place → `chmod 644` → `chsmack -a "_"`.
  It carries a retry cap (`count_max=2`) and a reset counter (`/opt/data/cert/vdca_reset_count`) compared against the platform's factory-reset count.
- **`vdca-update.service`** — `Description=Check emp update of vdca.pem`, `ExecStart=/usr/apps/ca-manager/update_emp_vdca.sh`.
  It installs `/opt/usr/apps/appbinarymanager/default/empVDCA.img` **only after signature verification**: the file's trailing `VDCASIGN=` line is split out, base64-decoded, and checked with `openssl dgst -sha256 -verify /usr/apps/ca-manager/vdcaPublicKey.pem`, requiring `Verified OK`, alongside a version comparison (`rw_ver` vs `emp_ver`) and a hub-site fingerprint check.
- **A signature-gated user-certificate directory** — `/opt/data/cert/user/` with `sign/` and `list/`, i.e. the supported way to add a certificate is separately signed and listed.

**What this means for the finding.** The anchor is not left entirely unguarded: it is hash-checked against a vendor copy at boot, and the vendor's own bundle-update path is signature-verified.
What is missing is *continuous* enforcement and pinning.
The check runs at boot and at update time; the file is writable **while the system runs**.
A bundle modified at runtime is therefore trusted by the client until the next check; this is a static-analysis inference from the boot-time unit and the writable mount. The measurement below directly shows only the app-tier write denial and the anchor's identity at that run.

## How this was analysed

Static work over the firmware, read-only device reads, and one non-destructive live measurement.

- **The store and the consumer** were established statically: the bundle's path is a literal in the telemetry client's own code, and it is the store that client's verification reads for its uploads — not a pinned key and not a hardware store.
- **The file and its mount** were read on the live device: `mode=0644 uid=5001 size=274402`, `/opt` mounted `rw,noatime,dncs`.
- **The SMACK shape** was read on the live device: no per-file label on the bundle, and the deployed policy (2,126 rules) containing no path rule for `/opt/data` — its rules are label-to-label.
- **The platform's mechanism** was read from the firmware image: the two units above and the scripts they execute, including the signature verification and the restore path.
- **Confirmation that this file is the live trust source for the channel.** The bundle path is a literal in the telemetry client and is loaded as its trust store for the upload channel. The proxy in `proxy/mitm_proxy.py` and the device-side scripts in `device/` implement the interception; raw device logs are not included in this repository.
- **Measured access result — including the negative result, which is the load-bearing one.** A write oracle was fired inside an installed application context (uid 5001, no developer mode, no root).
  It is non-destructive by construction: the only write it can issue is `write(fd, "", 0)` on an `O_WRONLY|O_APPEND` descriptor — zero bytes, no `O_TRUNC`, no `O_CREAT` against an existing target, no unlink, no rename — and every target is hashed before and after.

The oracle's outcomes:

- the application can **read** the bundle: `access(R)=OK`;
- it **cannot write** it: `access(W)=DENY`, `open(O_WRONLY|O_APPEND)` → `FAIL Permission denied`, bundle sha256 identical before and after ⇒ **`WRITE_DENIED`**;
- a self-control file written by the same probe in the same run returns `WRITE_PERMITTED`, which proves the oracle could have succeeded and that the denial is the device's, not the probe's;
- a create inside the anchor's own directory, `/opt/data/cert`, failed with `errno=13 (Permission denied)` — so the directory does not offer a rename or replace route the file itself denies.

## Observed or derived result

Tested devices: `QN65S95CAFXZA`, build `T-PTMCAKUC-0080-2024.0` (Tizen 8.0.0), and `QA65LS03DAULXL`, build `T-PTMDUABC-0090-2130.0` (Tizen 9.0.0). The table values below are from the S95C run; on the Tizen 9 run the original bundle was 273,364 B / 156 certificates.

| what | value |
|---|---|
| trust bundle | `/opt/data/cert/vdca.pem` — literal path held by the telemetry client |
| size | 274,402 B |
| mode / owning uid | `-rw-r--r--` / uid 5001 |
| mount | `/opt` — `rw,noatime,dncs` |
| consumer | the telemetry client, which loads this path as its trust store for its own uploads |
| pinning / hardware store | none on that channel |
| platform integrity mechanism | `vdca-check.service` → `check_vdca.sh`, **boot-time** hash comparison against a vendor copy, restoring on mismatch |
| platform update mechanism | `vdca-update.service` → `update_emp_vdca.sh`, signature-verified (`vdcaPublicKey.pem`) install of `empVDCA.img` |
| protection that also holds | the SMACK label policy — no per-file label on the bundle, no `/opt/data` path rule in the deployed 2,126-rule policy |
| application-tier read | permitted — `access(R)=OK` |
| application-tier write | **denied** — `access(W)=DENY`, append-open `EACCES`, sha256 unchanged |
| probe self-control | `WRITE_PERMITTED` (same probe, same run) — the denial is the device's |
| create in `/opt/data/cert` | `FAIL errno=13 (Permission denied)` |
| demonstrated consequence | in the recorded run, handshakes that aborted with `unknown_ca` completed once the local CA was appended and the names were steered; the raw transcript is not included |

Non-destructiveness, stated because it is part of the result: the app-tier oracle's bundle SHA-256 was unchanged before and after the run, no probe file remained behind. The privileged path is implemented in `device/install-ca.sh`, which backs up the bundle before appending; `device/restore-ca.sh` restores it.

The pruned device output in `OBSERVED-OUTPUT.txt` covers the app-tier write measurement and the bundle's identity at that run.

## Boundaries

- **This guide documents a privileged interception path.** The only route to it is privileged access to the device's filesystem; the app-tier write is denied.
  No unconditional score is claimed, and no application-tier path is claimed: the application tier was measured and is denied the write.
  The item **grants nothing beyond the privileged access it needs**.
- **The integrity check was not observed acting on a modified bundle.** This repository does not include a modified-bundle disposition; whether the boot-time check would have replaced it, and how quickly, is not asserted either way.
  That question is left to the vendor, and it is the one that determines how wide the window really is.
- **Not a global break of the device's TLS.** This repository makes no claim about other channels or other trust stores; the S95C measurement did not include the advertising lane. The Tizen 9 run also captured `tvp-ads-log.samsungads.com` uploads.
- **Not app-reachable, and not exercised through the application tier.** The application-tier write attempt was measured and denied; the file is modifiable only with the privileged access stated above.
- **What is claimed is the shape of the anchor and the timing of its enforcement**, not a delivered compromise of a device.
- **Builds.** Tizen 8.0.0 `T-PTMCAKUC-0080-2024.0` and Tizen 9.0.0 `T-PTMDUABC-0090-2130.0` only.
  Nothing is asserted here about newer builds.
- **No CWE number is assigned.** The client validates as intended; what is missing is continuous integrity enforcement over a store that is neither pinned nor hardware-backed.
  It is reported as a hardening/design item.

## Files

- `TECHNICAL-NOTE.md` — this file.
- `OBSERVED-OUTPUT.txt` — the pruned device output of the write measurement, including the negative result, and the read-only observations taken during the correction of this item.
- The privileged-write path is documented in [`../device/install-ca.sh`](../device/install-ca.sh) and the proxy in [`../proxy/mitm_proxy.py`](../proxy/mitm_proxy.py). The `probe/cert-write-oracle.c` is the non-destructive app-tier write oracle; its output is the app-tier denial evidence.
