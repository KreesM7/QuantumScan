"""Inventory public X.509 material without exposing key bytes."""

from __future__ import annotations

import logging
import re
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import SignatureAlgorithmOID

from quantumscan.models import Finding
from quantumscan.utils import open_input

LOG = logging.getLogger(__name__)
EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der", ".p12"})
_BEGIN = b"-----BEGIN CERTIFICATE-----"
_END = b"-----END CERTIFICATE-----"
_KEY_HEADER = re.compile(rb"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")
_SIGNATURE_NAMES = {
    oid.dotted_string: name.strip("_").replace("_", "-")
    for name, oid in vars(SignatureAlgorithmOID).items()
    if isinstance(oid, x509.ObjectIdentifier)
}
_PQ_KEYS = {f"2.16.840.1.101.3.4.3.{n}": f"ML-DSA-{p}"
            for n, p in [(17, 44), (18, 65), (19, 87)]}


def signature_name(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid.dotted_string
    return _SIGNATURE_NAMES.get(oid, _PQ_KEYS.get(oid, oid))


def _display_name(name: x509.Name) -> str:
    text = name.rfc4514_string()
    if "PRIVATE KEY" in text.upper():
        return "[redacted certificate name]"
    text = re.sub(r"[A-Za-z0-9+/=]{64,}", "[encoded value omitted]", text)
    return "".join(char if char.isprintable() else " " for char in text)[:2048]


def _key_properties(cert: x509.Certificate) -> tuple[str, int | None, str | None, str]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        key = None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None, "signature"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size, key.curve.name, "signature"
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None, "signature"
    oid = cert.public_key_algorithm_oid.dotted_string
    if oid in {"1.2.840.113549.1.3.1", "1.2.840.10046.2.1"}:
        return "DH", getattr(key, "key_size", None), None, "key-exchange"
    for kind, name, bits, category in (
        (ed25519.Ed25519PublicKey, "Ed25519", 256, "signature"),
        (ed448.Ed448PublicKey, "Ed448", 448, "signature"),
        (x25519.X25519PublicKey, "X25519", 255, "key-exchange"),
        (x448.X448PublicKey, "X448", 448, "key-exchange"),
    ):
        if isinstance(key, kind):
            return name, bits, name, category
    name = _PQ_KEYS.get(oid, "unclassified")
    return name, None, None, "signature"


def certificate_findings(cert: x509.Certificate, location: str, line: int) -> list[Finding]:
    name, bits, curve, category = _key_properties(cert)
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if usage.key_agreement:
            category = "key-exchange"
        elif usage.key_encipherment or usage.data_encipherment:
            category = "encryption"
    except x509.ExtensionNotFound:
        pass
    before, after = cert.not_valid_before_utc, cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    signature = signature_name(cert)
    classical_key = name not in {"unclassified", *_PQ_KEYS.values()}
    classical_sig = signature.startswith(("RSA", "ECDSA", "DSA", "ED25519", "ED448"))
    pq_ready = name in _PQ_KEYS.values() and cert.signature_algorithm_oid.dotted_string in _PQ_KEYS
    if classical_key or classical_sig:
        verdict = "Shor-vulnerable public key or certificate signature"
    elif pq_ready:
        verdict = "ML-DSA public key and certificate signature"
    else:
        verdict = "Unclassified public key or certificate signature"
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    details = {
        "subject": _display_name(cert.subject), "issuer": _display_name(cert.issuer),
        "key_type": name, "curve": curve, "signature_algorithm": signature,
        "signature_oid": cert.signature_algorithm_oid.dotted_string,
        "not_before": before.isoformat(), "not_after": after.isoformat(),
        "days_to_expiry": (after - now).days, "fingerprint_sha256": fingerprint,
        "pqc_verdict": verdict,
    }
    item = Finding(
        rule_id="CERT-PUBLIC-KEY", path=location, line=line,
        snippet=f"X.509 SHA-256 {fingerprint}", algorithm=name, category=category,
        quantum_risk="shor" if classical_key or classical_sig else ("pqc" if pq_ready else "unknown"),
        algorithm_risk=4 if classical_key or classical_sig else 0,
        fix=("Plan PKI reissuance with supported post-quantum keys and signatures."
             if classical_key or classical_sig else "Record certificate capabilities and verify relying-party support."),
        asset_type="certificate", key_size=bits, details=details,
    )
    findings = [item]
    if now < before or now >= after:
        expired = now >= after
        findings.append(replace(
            item, rule_id="CERT-EXPIRED" if expired else "CERT-NOT-YET-VALID",
            quantum_risk="none", algorithm_risk=5 if expired else 3,
            fix="Reissue the certificate for its intended validity period and verify deployment.",
        ))
    if "MD5" in signature or "SHA1" in signature:
        digest = "MD5" if "MD5" in signature else "SHA-1"
        findings.append(replace(item, rule_id="CERT-WEAK-DIGEST", algorithm=digest,
                                category="hash", quantum_risk="broken", algorithm_risk=5,
                                fix="Replace the certificate and its weak signature digest."))
    return findings


def _pem_content(data: bytes, relative: str) -> list[Finding]:
    findings: list[Finding] = []
    block = bytearray()
    start = 0
    for line_no, raw in enumerate(data.splitlines(), start=1):
        line = raw.strip()
        if _KEY_HEADER.fullmatch(line):
            findings.append(Finding(
                rule_id="SEC-PRIVATE-KEY", path=relative, line=line_no,
                snippet="[REDACTED PRIVATE KEY]", algorithm="Private key", category="secret",
                quantum_risk="none", algorithm_risk=5,
                fix="Remove the key from source control and rotate it wherever it was used.",
                evidence_hash=sha256(line).hexdigest(),
            ))
        if line == _BEGIN:
            start = line_no
            block.clear()
        if start:
            block.extend(line + b"\n")
            if line == _END:
                try:
                    findings.extend(certificate_findings(x509.load_pem_x509_certificate(bytes(block)), relative, start))
                except (ValueError, UnsupportedAlgorithm, x509.InvalidVersion,
                        x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
                    LOG.debug("Skipped malformed PEM block in %s at line %d", relative, start)
                start = 0
                block.clear()
    return findings


def scan_cert(path: Path, relative: str) -> list[Finding]:
    with open_input(path) as stream:
        data = stream.read()
    try:
        if path.suffix.lower() == ".p12":
            _, leaf, extra = pkcs12.load_key_and_certificates(data, None)
            certs = ([leaf] if leaf else []) + list(extra)
        elif b"-----BEGIN " in data:
            return _pem_content(data, relative)
        else:
            certs = [x509.load_der_x509_certificate(data)]
        return [f for cert in certs for f in certificate_findings(cert, relative, 1)]
    except (ValueError, UnsupportedAlgorithm, x509.InvalidVersion,
            x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        LOG.debug("Skipped unreadable or password-protected certificate file %s", relative)
        return []
