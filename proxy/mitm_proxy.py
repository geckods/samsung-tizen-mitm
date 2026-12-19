#!/usr/bin/env python3
"""Local SNI-based TLS interception proxy for a TV you own.

The TV connects to this host on port 443 because its /etc/hosts points selected
hostnames here. This proxy mints a leaf certificate per SNI from a local CA and
optionally relays the connection to the real upstream, or answers locally in
sinkhole mode. Plaintext previews and raw captures are written under this
directory. It changes nothing on the TV.
"""
import asyncio, datetime, os, re, ssl, subprocess, sys, time

BASE = os.path.dirname(os.path.abspath(__file__))
CA_KEY, CA_CRT = f"{BASE}/ca.key.pem", f"{BASE}/ca.crt.pem"
LEAF_DIR, CAP_DIR = f"{BASE}/leaves", f"{BASE}/captures"
LOG = f"{BASE}/mitm.log"
DNS = os.environ.get("MITM_DNS", "8.8.8.8")
PORT = int(os.environ.get("MITM_PORT", "443"))
# Bind to the address the TV can reach. Set MITM_BIND to your LAN address; the
# default listens on all interfaces, so use a firewall or an isolated network.
BIND = os.environ.get("MITM_BIND", "0.0.0.0")
MAXRAW = 4 * 1024 * 1024
# MITM_SINKHOLE=1 (default): terminate TLS, capture the client's plaintext and answer a
# canned 200 without contacting the real server.
SINKHOLE = os.environ.get("MITM_SINKHOLE", "1") == "1"
# MITM_HYBRID=1: keep POSTs sinkholed but relay GET/HEAD requests.
HYBRID = os.environ.get("MITM_HYBRID", "0") == "1"
# MITM_RELAY_POST_HOSTS: comma-separated hostnames exempt from the GET/HEAD rule.
RELAY_POST_HOSTS = {h.strip().lower() for h in os.environ.get("MITM_RELAY_POST_HOSTS", "").split(",") if h.strip()}
ALPN = ["http/1.1"] if (SINKHOLE or HYBRID) else ["h2", "http/1.1"]

for d in (LEAF_DIR, CAP_DIR):
    os.makedirs(d, exist_ok=True)


def log(msg):
    line = f"{datetime.datetime.now().isoformat(timespec='seconds')} {msg}"
    print(line, flush=True)
    with open(LOG, "a") as fh:
        fh.write(line + "\n")


def redact(text):
    text = re.sub(r"(?i)(authorization|bearer|token|cookie|set-cookie)(\s*[:=]\s*)\S+",
                  r"\1\2[REDACTED]", text)
    text = re.sub(r"[A-Za-z0-9+/=_\-]{32,}", "[REDACTED]", text)
    return text


def ensure_ca():
    if os.path.exists(CA_KEY) and os.path.exists(CA_CRT):
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local TV MitM CA")])
    now = datetime.datetime.utcnow()
    crt = (x509.CertificateBuilder()
           .subject_name(name).issuer_name(name)
           .public_key(key.public_key())
           .serial_number(x509.random_serial_number())
           .not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=3650))
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
           .sign(key, hashes.SHA256()))
    with open(CA_KEY, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    os.chmod(CA_KEY, 0o600)
    with open(CA_CRT, "wb") as fh:
        fh.write(crt.public_bytes(serialization.Encoding.PEM))
    log(f"CA_CREATED {CA_CRT}")


_ca_key = _ca_crt = None
_leaf_cache = {}
_sni_of = {}  # id(sslobj) -> SNI, because server-side ssl_object.server_hostname is None


def _load_ca():
    global _ca_key, _ca_crt
    if _ca_key is None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        with open(CA_KEY, "rb") as fh:
            _ca_key = serialization.load_pem_private_key(fh.read(), password=None)
        with open(CA_CRT, "rb") as fh:
            _ca_crt = x509.load_pem_x509_certificate(fh.read())


def leaf_context(host):
    """Return an SSLContext presenting a leaf cert for `host`, signed by the local CA."""
    if host in _leaf_cache:
        return _leaf_cache[host]
    _load_ca()
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.utcnow()
    crt = (x509.CertificateBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
           .issuer_name(_ca_crt.subject)
           .public_key(key.public_key())
           .serial_number(x509.random_serial_number())
           .not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=825))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
           .sign(_ca_key, hashes.SHA256()))
    kf, cf = f"{LEAF_DIR}/{host}.key.pem", f"{LEAF_DIR}/{host}.crt.pem"
    with open(kf, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    with open(cf, "wb") as fh:
        fh.write(crt.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_alpn_protocols(ALPN)
    ctx.msg_callback = msg_cb
    ctx.load_cert_chain(cf, kf)
    _leaf_cache[host] = ctx
    log(f"LEAF_MINTED {host}")
    return ctx


def sni_callback(sslobj, server_name, _ctx):
    if not server_name:
        return None
    _sni_of[id(sslobj)] = server_name
    try:
        sslobj.context = leaf_context(server_name)
    except Exception as exc:  # keep the listener alive, record the failure
        log(f"SNI_CB_FAIL host={server_name} err={exc!r}")
    return None


def msg_cb(conn, direction, version, content_type, msg_type, data):
    """Capture the ClientHello even when the client aborts later (handle() never runs then)."""
    try:
        if direction == "read" and content_type == 22 and msg_type == 1:  # handshake / ClientHello
            offered = [p for p in ("h2", "http/1.1", "h2c", "http/1.0") if p.encode() in data]
            ver = getattr(version, "name", version)
            log(f"CLIENTHELLO len={len(data)} tls={ver} alpn_offered={offered}")
            try:
                with open(f"{BASE}/captures/clienthellos.bin", "ab") as fh:
                    fh.write(b"\n=== " + datetime.datetime.now().isoformat().encode() + b" ===\n" + data)
            except Exception:
                pass
    except Exception:
        pass


def loop_exc_handler(loop, context):
    """asyncio reports handshake failures here; without this they are silently dropped."""
    exc = context.get("exception")
    peer = None
    tr = context.get("transport")
    if tr is not None:
        try:
            peer = tr.get_extra_info("peername")
        except Exception:
            pass
    log(f"HANDSHAKE_FAIL msg={context.get('message')!r} peer={peer} err={exc!r}")


def resolve(host):
    out = subprocess.run(["dig", "+short", "+time=3", "+tries=1", "A", host, f"@{DNS}"],
                         capture_output=True, text=True, timeout=8).stdout
    for line in out.splitlines():
        line = line.strip()
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", line):
            return line
    return None


def preview(direction, data):
    txt = redact(data[:1200].decode("utf-8", "replace"))
    txt = re.sub(r"\s+", " ", txt)
    return f"  {direction} {len(data)}B: {txt[:600]}"


async def pump(reader, writer, direction, cid, fh, prefix=b""):
    try:
        if prefix:
            fh.write(prefix)
            log(preview(f" {direction}(preface)", prefix))
            writer.write(prefix)          # bytes already read from the client must be forwarded
            await writer.drain()          # ...and flushed, or the upstream never sees the request
        while True:
            data = await reader.read(65536)
            if not data:
                break
            if fh.tell() < MAXRAW:
                fh.write(data)
            log(preview(direction, data))
            writer.write(data)
            await writer.drain()
    except Exception as exc:
        log(f"PUMP_END id={cid} dir={direction} err={exc!r}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def relay(creader, cwriter, host, cid, prefix=b""):
    """Forward to the real upstream. `prefix` carries bytes already read from the client."""
    ip = resolve(host)
    if not ip:
        log(f"RESOLVE_FAIL id={cid} host={host}")
        cwriter.close()
        return
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            log(f"LOOP_GUARD id={cid} host={host} ip={ip} -> refusing")
            cwriter.close()
            return
    except ValueError:
        pass
    try:
        uctx = ssl.create_default_context()
        uctx.set_alpn_protocols(["http/1.1"])
        ureader, uwriter = await asyncio.open_connection(ip, 443, ssl=uctx, server_hostname=host)
    except Exception as exc:
        log(f"UPSTREAM_FAIL id={cid} host={host} ip={ip} err={exc!r} (pinning or unreachable?)")
        cwriter.close()
        return
    log(f"UPSTREAM_OK id={cid} host={host} ip={ip} "
        f"ualpn={uwriter.get_extra_info('ssl_object').selected_alpn_protocol()}")
    with open(f"{CAP_DIR}/{cid}_{host}.req.bin", "wb") as fhq, \
         open(f"{CAP_DIR}/{cid}_{host}.resp.bin", "wb") as fhr:
        await asyncio.gather(
            pump(creader, uwriter, "C->S", cid, fhq, prefix),
            pump(ureader, cwriter, "S->C", cid, fhr),
        )


async def handle(creader, cwriter):
    cid = f"{int(time.time())}-{id(cwriter) % 10000}"
    sslobj = cwriter.get_extra_info("ssl_object")
    host = getattr(sslobj, "server_hostname", None) or _sni_of.pop(id(sslobj), None)
    alpn = sslobj.selected_alpn_protocol() if sslobj else None
    peer = cwriter.get_extra_info("peername")
    log(f"CONN id={cid} from={peer} sni={host} alpn={alpn}")
    if not host:
        log(f"NO_SNI id={cid} -> closing")
        cwriter.close()
        return
    first = b""
    if SINKHOLE or HYBRID:
        try:
            first = await asyncio.wait_for(creader.read(65536), timeout=10)
        except Exception:
            first = b""

    if HYBRID and first:
        req = first.split(b"\r\n", 1)[0].decode("latin1", "replace")
        method = req.split(" ", 1)[0].upper()
        # Method-based, NOT path-based: only idempotent reads are relayed. Any other method
        # (POST/PUT/DELETE/unknown) is an upload/write and is sinkholed, so no telemetry can
        # egress by accident through an untested path.
        keep_local = method not in ("GET", "HEAD") and host.lower() not in RELAY_POST_HOSTS
        log(f"HYBRID_DECISION id={cid} host={host} method={method} req={req[:70]!r} -> "
            f"{'SINKHOLE' if keep_local else 'RELAY'}")
        if not keep_local:
            await relay(creader, cwriter, host, cid, prefix=first)
            return

    if SINKHOLE or HYBRID:
        if first:
            log(f"SINKHOLE_REQ id={cid} host={host} bytes={len(first)}")
            log(preview(" C->S(sinkhole)", first))
            try:
                with open(f"{CAP_DIR}/{cid}_{host}.sinkhole.bin", "wb") as fh:
                    fh.write(first)
            except Exception:
                pass
        cwriter.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      b"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
        try:
            await cwriter.drain()
        except Exception:
            pass
        cwriter.close()
        return
    await relay(creader, cwriter, host, cid)


async def main():
    ensure_ca()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_alpn_protocols(ALPN)
    ctx.msg_callback = msg_cb
    ctx.sni_callback = sni_callback
    asyncio.get_running_loop().set_exception_handler(loop_exc_handler)
    server = await asyncio.start_server(handle, BIND, PORT, ssl=ctx)
    log(f"LISTEN {BIND}:{PORT} ca={CA_CRT} upstream_dns={DNS}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
