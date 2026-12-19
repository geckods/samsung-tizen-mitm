# Probe — app-tier write oracle for the CA trust anchor

`cert-write-oracle.c` is a non-destructive check of the application-tier write denial for `/opt/data/cert/vdca.pem`. It never modifies the anchor.

## Build

```sh
arm-linux-gnueabihf-gcc -static -O2 -o cert-write-oracle probe/cert-write-oracle.c
```

## Run

The binary must execute in the application context: as the native component of a developer-signed application, or as a child of an installed application (uid 5001, `User::Pkg::<package>` on the tested build). This repository does not ship a carrier application; building and installing one is outside its scope.

```sh
cert-write-oracle /opt/data/cert/vdca.pem
```

The path is an argument, not a compiled-in target. The probe prints its own `uid=` and `smack=` lines, then:

- the anchor’s mode, uid, gid and size;
- `access(R)`;
- `access(W)`;
- an `O_WRONLY|O_APPEND` open and a zero-byte `write`;
- a same-run self-control created with `mkstemp(3)` under `/tmp`, written zero bytes and unlinked.

Expected result on the tested build: `VERDICT WRITE_DENIED`, with `SELF-CONTROL=ZERO_BYTE_WRITE_OK`. That shows the denial is the device’s, not a broken probe. It does not demonstrate the privileged-write consequence.

## Provenance of the written evidence

`../evidence/OBSERVED-OUTPUT.txt` is the original device output from the earlier, fuller oracle. Its control path was the fixed `/tmp/certw_ctl.txt`, and its output format is longer than this minimized probe’s. The shipped probe preserves the same zero-byte write check and target path argument, but uses a randomized control path and the shorter output above. The recorded measurements are historical device output, not regenerated output.
