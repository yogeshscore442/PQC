"""
Local & Production TLS 1.3 Certificate Provisioning, Hardened SSLContext, and SPKI Pinning.
- Automatically generates a local Root CA (`quant-local-ca.crt`) and a SAN-scoped
  ECDSA P-256 server certificate (`quant-server.crt` / `quant-server.key`) covering
  localhost, 127.0.0.1, ::1, and detected LAN IPv4 addresses.
- Computes SHA-256 SubjectPublicKeyInfo (SPKI) pin hashes (`sha256/<b64>`) for
  certificate pinning and MITM proxy detection.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import ipaddress
import os
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def compute_spki_pin_from_cert_pem(cert_pem_bytes: bytes) -> tuple[str, str]:
    """Returns `(spki_sha256_pin, cert_fingerprint_sha256)` for a PEM X.509 certificate."""
    cert = x509.load_pem_x509_certificate(cert_pem_bytes)
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")
    fp_hex = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return f"sha256/{spki_b64}", fp_hex


def ensure_local_tls_certificates(certs_dir: str | Path, lan_ip: str = "127.0.0.1") -> dict[str, str]:
    """
    Ensures local Root CA + SAN-enabled TLS server cert/key exist inside `certs_dir`.
    Re-issues server leaf cert if missing, expiring soon, or LAN IP SAN changed.
    """
    cdir = Path(certs_dir)
    cdir.mkdir(parents=True, exist_ok=True)
    ca_cert_path = cdir / "quant-local-ca.crt"
    ca_key_path = cdir / "quant-local-ca.key"
    srv_cert_path = cdir / "quant-server.crt"
    srv_key_path = cdir / "quant-server.key"

    now = _dt.datetime.now(_dt.timezone.utc)

    # 1. Load or generate local Root CA
    if ca_cert_path.exists() and ca_key_path.exists():
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    else:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QUANT Security Authority"),
            x509.NameAttribute(NameOID.COMMON_NAME, "QUANT Local Root CA"),
        ])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )
        ca_key_path.write_bytes(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    # 2. Check whether server leaf cert already covers current SANs
    desired_ips = {"127.0.0.1", "::1"}
    if lan_ip and lan_ip != "0.0.0.0":
        desired_ips.add(lan_ip)

    need_leaf = not (srv_cert_path.exists() and srv_key_path.exists())
    if not need_leaf:
        try:
            existing_srv = x509.load_pem_x509_certificate(srv_cert_path.read_bytes())
            if existing_srv.not_valid_after_utc < now + _dt.timedelta(days=7):
                need_leaf = True
            else:
                san_ext = existing_srv.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                existing_ips = {str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)}
                if not desired_ips.issubset(existing_ips):
                    need_leaf = True
        except Exception:
            need_leaf = True

    if need_leaf:
        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QUANT PQC Platform"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ])
        san_entries: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.DNSName("*.localhost"),
            x509.DNSName("quant.local"),
        ]
        for ip_s in sorted(desired_ips):
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_s)))
            except ValueError:
                pass

        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_subject)
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )
        srv_key_path.write_bytes(
            srv_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        # Bundle leaf + CA chain
        srv_cert_path.write_bytes(
            srv_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
        )

    spki_pin, fp_hex = compute_spki_pin_from_cert_pem(srv_cert_path.read_bytes())
    return {
        "ca_cert": str(ca_cert_path),
        "cert_file": str(srv_cert_path),
        "key_file": str(srv_key_path),
        "spki_sha256_pin": spki_pin,
        "cert_fingerprint_sha256": fp_hex,
    }


def build_tls13_ssl_context(cert_file: str, key_file: str) -> ssl.SSLContext:
    """Builds a hardened TLS 1.3-only `ssl.SSLContext` blocking legacy TLS <= 1.2 downgrade."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    ctx.options |= getattr(ssl, "OP_SINGLE_ECDH_USE", 0)
    ctx.options |= getattr(ssl, "OP_NO_SSLv2", 0)
    ctx.options |= getattr(ssl, "OP_NO_SSLv3", 0)
    ctx.options |= getattr(ssl, "OP_NO_TLSv1", 0)
    ctx.options |= getattr(ssl, "OP_NO_TLSv1_1", 0)
    ctx.options |= getattr(ssl, "OP_NO_TLSv1_2", 0)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return ctx
