# Interception proxy

`mitm_proxy.py` is the proxy that ran on the analysis host. It listens on TCP 443, reads the TLS SNI, mints a leaf certificate from the local CA, and either answers locally or relays to the real server.

## Requirements

- Python 3
- `pip install -r requirements.txt` (`cryptography`)
- `dig` from `dnsutils`/`bind-utils` for upstream resolution

The first run creates `ca.key.pem` and `ca.crt.pem` beside the script. `ca.key.pem` is private key material: keep it on the analysis host and out of version control. Copy only `ca.crt.pem` to the TV.

## Run

```sh
MITM_BIND=192.0.2.10 python3 proxy/mitm_proxy.py
```

Set `MITM_BIND` to the analysis host's LAN address (the default `0.0.0.0` listens on every interface). A typical session:

```sh
MITM_BIND=192.0.2.10 MITM_SINKHOLE=1 python3 proxy/mitm_proxy.py
```

`MITM_SINKHOLE=1` (default) terminates TLS, records the plaintext request, and answers `200 {}` without contacting the real server. To relay real responses instead:

```sh
MITM_BIND=192.0.2.10 MITM_SINKHOLE=0 python3 proxy/mitm_proxy.py
```

`MITM_HYBRID=1` keeps POSTs sinkholed but relays GET/HEAD requests. `MITM_RELAY_POST_HOSTS=host1,host2` exempts named hosts from the GET/HEAD rule when hybrid mode is on. `MITM_DNS` selects the upstream resolver (default `8.8.8.8`).

## Output

- `mitm.log` — connection and request previews, with token-like strings redacted.
- `captures/` — raw per-connection plaintext captures and per-connection sinkhole request bytes.
- `leaves/` — generated leaf certificates and keys, one pair per SNI.

Raw captures and leaf keys contain sensitive data. Keep them on the analysis host; do not commit them. Delete captures after review.

## Notes

- HTTPS interception changes the integrity of the telemetry traffic. Run it only on a TV you own or are authorised to test.
- The proxy does not modify the TV. Device-side changes are in [`../device/`](../device/).
- Some connections will fail if the TV pins a certificate or uses a different trust store. Those failures are useful: they show the lane boundary.
