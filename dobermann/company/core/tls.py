"""The company's own certificate authority and one certificate per web server."""
from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DAY = dt.timedelta(days=1)


def _write(path: Path, key, *certificates) -> None:
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(pem + b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certificates))


def _build(subject: str, issuer: str, public_key, days: int):
    now = dt.datetime.now(dt.timezone.utc)
    name = lambda text: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Brackenfield Logistics"), x509.NameAttribute(NameOID.COMMON_NAME, text)])
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(now - DAY).not_valid_after(now + days * DAY))


def server_context(folder: Path, host: str, ip: str, names: list[str]) -> ssl.SSLContext:
    folder.mkdir(parents=True, exist_ok=True)
    ca_file, issuer = folder / "ca.pem", "Brackenfield Internal CA"
    if not ca_file.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        cert = _build(issuer, issuer, key.public_key(), 3650).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256())
        _write(ca_file, key, cert)
        (folder / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    server_file = folder / f"{host}.pem"
    if not server_file.exists():
        data = ca_file.read_bytes()
        ca_key, ca_cert = serialization.load_pem_private_key(data, None), x509.load_pem_x509_certificate(data)
        key = ec.generate_private_key(ec.SECP256R1())
        alternatives = x509.SubjectAlternativeName([x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(ip))])
        cert = _build(names[0], issuer, key.public_key(), 825).add_extension(alternatives, critical=False).sign(ca_key, hashes.SHA256())
        _write(server_file, key, cert, ca_cert)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server_file)
    return context
