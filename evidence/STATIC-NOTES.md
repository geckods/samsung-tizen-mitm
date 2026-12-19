# Static-analysis notes

Source package: the publicly downloadable Samsung firmware package for the tested model,
`T-PTMCAKUC-0080.zip` (Samsung download center, December 2024 path:
`https://downloadcenter.samsung.com/content/FM/202412/20241219103332807/T-PTMCAKUC-0080.zip`).
The package is 1,673,013,091 bytes. These readings were made from its extracted root filesystem; the
package itself is not included.

## Trust-store path and consumer

- A `vdca.pem` search over the extracted firmware returns five files: `vdca-check.service`,
  `vdca-update.service`, the two scripts those units run (`/usr/apps/ca-manager/check_vdca.sh` and
  `/usr/apps/ca-manager/update_emp_vdca.sh`), and one app configuration that only reads the path.
- `libVDCurl` names `/opt/data/cert/vdca.pem` as its bundle literal; the telemetry/upload family
  links it and uses it for the upload channel. The client sets hostname verification and peer
  verification and uses that file as `CURLOPT_CAINFO`; no pinning or hardware-backed store is
  present on that channel.

## Platform mechanism

- `vdca-check.service`: `Type=oneshot`, `WantedBy=basic.target`, runs `check_vdca.sh`. That script
  compares `/opt/data/cert/vdca.pem` against `/usr/share/cert/vdca.pem` by SHA-256, with
  `count_max=2`, and restores the copy on mismatch.
- `vdca-update.service`: `Type=oneshot`, `WantedBy=multi-user.target`, runs `update_emp_vdca.sh`.
  That script splits the `VDCASIGN=` trailer, verifies it with
  `openssl dgst -sha256 -verify` against `vdcaPublicKey.pem`, and checks the first certificate
  fingerprint before copying the bundle into place.

## Live read (read-only, at measurement time)

- `/opt/data/cert/vdca.pem`: 274,402 bytes, mode `0644`, uid 5001.
- `/opt` mounted `rw,noatime,dncs`.
- `chsmack` on the bundle reports no per-file label; the deployed policy contains no path rule for
  `/opt/data` (its rules are label-to-label).
