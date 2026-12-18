"""Chapter 10 lab: inspect a TLS 1.3 connection and its certificate.
Offline mode (default) uses the CA built in Chapter 9; pass a host name to
inspect a live site:
    python ch10_tls.py            # offline, localhost
    python ch10_tls.py example.com"""

import socket, ssl, sys, threading
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
from cryptography.x509.oid import ExtensionOID


def describe_certificate(der: bytes):
    cert = x509.load_der_x509_certificate(der)
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_desc = f"RSA {key.key_size}-bit"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_desc = f"EC {key.curve.name}"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_desc = "Ed25519"
    else:
        key_desc = type(key).__name__
    try:
        sans = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    life = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    print("  Subject    :", cert.subject.rfc4514_string())
    print("  Issuer     :", cert.issuer.rfc4514_string())
    print(
        "  Valid      :",
        cert.not_valid_before_utc.date(),
        "to",
        cert.not_valid_after_utc.date(),
        f"({life} days)",
    )
    print("  Public key :", key_desc)
    h = cert.signature_hash_algorithm
    print(
        "  Signed with:",
        h.name if h else "built-in hash (EdDSA or ML-DSA)",
        "by the issuer's key",
    )
    print(
        "  SANs       :",
        ", ".join(sans[:5]) + (" ..." if len(sans) > 5 else ""),
    )


def inspect(host, port, context):
    with socket.create_connection(
        ("127.0.0.1" if host == "localhost" else host, port), timeout=10
    ) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            print(f"Connected to {host}:{port}")
            print("  Protocol   :", tls.version())
            print("  Cipher     :", tls.cipher()[0])
            describe_certificate(tls.getpeercert(binary_form=True))


def run_local_server(ready: threading.Event, port_holder: list):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # created by the Chapter 9 lab
    ctx.load_cert_chain("server.pem", "server.key")
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port_holder.append(srv.getsockname()[1])
        ready.set()
        conn, _ = srv.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            pass  # client hung up or refused us


if len(sys.argv) > 1:
    # system trust store
    inspect(sys.argv[1], 443, ssl.create_default_context())
else:
    ready, port = threading.Event(), []
    threading.Thread(
        target=run_local_server, args=(ready, port), daemon=True
    ).start()
    ready.wait()
    # trust only our lab root
    client_ctx = ssl.create_default_context(cafile="root.pem")
    inspect("localhost", port[0], client_ctx)

    # A client that does NOT trust the lab root must refuse the connection
    ready2, port2 = threading.Event(), []
    threading.Thread(
        target=run_local_server, args=(ready2, port2), daemon=True
    ).start()
    ready2.wait()
    try:
        inspect("localhost", port2[0], ssl.create_default_context())
    except ssl.SSLCertVerificationError as err:
        print("Untrusting client refused:", err.verify_message)
