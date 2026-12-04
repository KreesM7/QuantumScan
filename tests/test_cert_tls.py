from __future__ import annotations

import os
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from quantumscan.scanners import tls_scanner as tls
from quantumscan.scanners.cert_scanner import certificate_findings, scan_cert

TestKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey


def _cert(key: TestKey, subject: str = "localhost", days: int = 30,
          issuer_key: TestKey | None = None, issuer: str | None = None,
          usage: x509.KeyUsage | None = None) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, subject)])
    issuer_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer or subject)])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=20)).not_valid_after(now + timedelta(days=days)))
    if usage:
        builder = builder.add_extension(usage, critical=True)
    signer = issuer_key or key
    return builder.sign(signer, None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256())


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_pem_bundle_lines_metadata_and_recovery(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> None:
    expired = _cert(rsa_key, days=-5).public_bytes(serialization.Encoding.PEM)
    ec_cert = _cert(ec.generate_private_key(ec.SECP256R1())).public_bytes(serialization.Encoding.PEM)
    prefix = b"# bundle\n-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n"
    path = tmp_path / "bundle.pem"
    path.write_bytes(prefix + expired + ec_cert)
    rsa_finding, expiry, elliptic = scan_cert(path, "bundle.pem")
    assert (rsa_finding.key_size, rsa_finding.line) == (2048, 5)
    assert rsa_finding.details["subject"] == rsa_finding.details["issuer"] == "CN=localhost"
    assert expiry.rule_id == "CERT-EXPIRED" and expiry.details["days_to_expiry"] < 0
    assert elliptic.line == len((prefix + expired).splitlines()) + 1
    assert elliptic.algorithm == "EC" and elliptic.details["curve"] == "secp256r1"
    assert elliptic.quantum_risk == "shor" and elliptic.key_size == 256
    assert elliptic.details["signature_algorithm"] == "ECDSA-WITH-SHA256"


def test_der_and_sanitization(tmp_path: Path) -> None:
    cert = _cert(ed25519.Ed25519PrivateKey.generate(), subject="BEGIN RSA PRIVATE KEY fakebody")
    path = tmp_path / "sample.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    item, = scan_cert(path, path.name)
    assert item.algorithm == "Ed25519"
    assert "fakebody" not in repr(item)
    assert item.details["not_after"] > item.details["not_before"]


def test_key_usage_categories(rsa_key: rsa.RSAPrivateKey) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    usage = x509.KeyUsage(False, False, False, False, True, False, False, False, False)
    item, = certificate_findings(_cert(key, usage=usage), "ec.pem", 1)
    assert item.category == "key-exchange"
    usage = x509.KeyUsage(False, False, True, False, False, False, False, False, False)
    item, = certificate_findings(_cert(rsa_key, usage=usage), "rsa.pem", 1)
    assert item.category == "encryption"


def test_p12_and_malformed(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> None:
    cert = _cert(rsa_key)
    path = tmp_path / "test.p12"
    for protection, count in [(serialization.NoEncryption(), 1), (serialization.BestAvailableEncryption(b"test"), 0)]:
        path.write_bytes(pkcs12.serialize_key_and_certificates(b"test", rsa_key, cert, None, protection))
        assert len(scan_cert(path, path.name)) == count
    broken = tmp_path / "bad.cer"
    broken.write_bytes(b"invalid DER")
    assert scan_cert(broken, broken.name) == []
    secret = tmp_path / "legacy.pem"
    secret.write_bytes(b"-----BEGIN RSA PRIVATE KEY-----\nFAKE-SENSITIVE-CONTENT\n-----END RSA PRIVATE KEY-----")
    item, = scan_cert(secret, secret.name)
    assert item.rule_id == "SEC-PRIVATE-KEY" and "FAKE-SENSITIVE" not in repr(item)


@pytest.fixture()
def server(tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> Iterator[tuple[str, list[str | None], list[int]]]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, subject="unit root")
    leaf = _cert(rsa_key, issuer_key=ca_key, issuer="unit root")
    pem = tmp_path / "chain.pem"
    pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    private = tmp_path / "ephemeral.key"
    private.write_bytes(rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    ctx.load_cert_chain(pem, private)
    names: list[str | None] = []
    ctx.set_servername_callback(lambda sock, host, context: names.append(host))
    stop = threading.Event()
    attempts: list[int] = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.1)

        def serve() -> None:
            while not stop.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                attempts.append(1)
                with client:
                    client.settimeout(2)
                    try:
                        with ctx.wrap_socket(client, server_side=True):
                            pass
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield f"localhost:{listener.getsockname()[1]}", names, attempts
        finally:
            stop.set()
            thread.join(timeout=3)
            assert not thread.is_alive()


def test_local_tls_single_address_pinning_and_chain(
    server: tuple[str, list[str | None], list[int]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    endpoint, names, attempts = server
    resolver = MagicMock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    with pytest.raises(ValueError, match="allow-private"):
        tls.scan_tls(endpoint)
    assert not attempts
    records = tls.scan_tls(endpoint, allow_private=True, timeout=2, enrich=False)
    info, cert, aes = records
    assert resolver.call_count == 2  # Exactly once per invocation, including the rejected invocation.
    assert names and all(name == "localhost" for name in names)
    assert len(attempts) <= 5
    assert info.algorithm_risk == 0
    assert info.details["negotiated_version"] == info.details["minimum_supported_version"] == "TLSv1.2"
    assert info.details["cipher_suite"] == "ECDHE-RSA-AES128-GCM-SHA256"
    assert info.details["leaf_key_size"] == cert.key_size == 2048
    assert info.details["negotiated_group"] == tls.UNKNOWN_GROUP
    assert info.details["chain_signature_algorithms"][0] == "ECDSA-WITH-SHA256"
    if info.details["chain_visibility"].startswith("peer-presented"):
        assert len(info.details["chain_signature_algorithms"]) == 2
    assert aes.rule_id == "TLS-AES-128"


@pytest.mark.parametrize("endpoint", ["https://host:443", "host:0", "[broken]:443", "-option:4",
                                      "a..b:443", "u@x:443", "host:65536", "host/path:80", "a:443?q=x"])
def test_bad_endpoint(endpoint: str) -> None:
    with pytest.raises(ValueError):
        tls.scan_tls(endpoint)


@pytest.mark.parametrize("addr", ["::1", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.2.17",
                                  "169.254.169.254", "ff02::1", "224.0.0.1", "::ffff:127.0.0.1",
                                  "100.64.0.1", "2002:7f00:0001::", "64:ff9b::7f00:1"])
def test_private_addresses(addr: str) -> None:
    assert not tls._public_address(addr)


def test_mixed_public_and_private_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def resolve(*args: object, **kwargs: object) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ("1.1.1.1", "127.0.0.1")]
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    with pytest.raises(ValueError, match="non-public"):
        tls.scan_tls("example.invalid:443")
    with pytest.raises(ValueError, match="timeout"):
        tls.scan_tls("example.invalid:443", timeout=float("nan"))


@pytest.mark.parametrize("version,output,expected", [
    (b"OpenSSL 3.5.0", b"Negotiated TLS1.3 group: X25519MLKEM768\r\n", "X25519MLKEM768"),
    (b"OpenSSL 3.5.1", b"Peer Temp Key: ECDH, prime256v1, 256 bits\n", "prime256v1"),
    (b"OpenSSL 4.0.0", b"Peer Temp Key: X25519, 253 bits\n", "X25519"),
    (b"LibreSSL 5.0.1", b"", tls.UNKNOWN_GROUP),
    (b"OpenSSL 3.4.1", b"", tls.UNKNOWN_GROUP),
    (b"OpenSSL 3.6.1", b"No negotiated group in connection parameters", tls.UNKNOWN_GROUP),
])
def test_optional_openssl_pins_address(monkeypatch: pytest.MonkeyPatch, version: bytes,
                                      output: bytes, expected: str) -> None:
    target = tls.Target("test.invalid", 8443, socket.AF_INET6, "2001:db8::1")
    run = MagicMock(side_effect=[subprocess.CompletedProcess([], 0, stdout=version),
                                 subprocess.CompletedProcess([], 0, stderr=output)])
    monkeypatch.setattr(tls, "_openssl_path", lambda: Path("trusted-openssl"))
    monkeypatch.setattr(subprocess, "run", run)
    assert tls._openssl_group(target, 0.5) == expected
    if run.call_count > 1:
        args = run.call_args.args[0]
        assert args[args.index("-connect") + 1] == "[2001:db8::1]:8443"
        assert args[args.index("-servername") + 1] == "test.invalid"
        assert run.call_args.kwargs["stdout"] == subprocess.DEVNULL
        assert run.call_args.kwargs["timeout"] == 0.5


def test_openssl_lookup_and_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tls.Target("127.0.0.1", 443, socket.AF_INET, "127.0.0.1")
    monkeypatch.setattr(os, "get_exec_path", lambda: [".", str(Path.cwd()), str(tmp_path)])
    assert tls._openssl_group(target, 1) == tls.UNKNOWN_GROUP
    executable = tmp_path / ("openssl.exe" if os.name == "nt" else "openssl")
    executable.touch()
    executable.chmod(0o700)
    assert tls._openssl_path() == executable
    run = MagicMock(side_effect=[subprocess.CompletedProcess([], 0, stdout=b"OpenSSL 3.5.2"),
                                 subprocess.TimeoutExpired("s_client", 1)])
    monkeypatch.setattr(subprocess, "run", run)
    assert tls._openssl_group(target, 1) == tls.UNKNOWN_GROUP
    assert "-noservername" in run.call_args.args[0]


def test_chain_fallback_and_minimum_uncertainty(rsa_key: rsa.RSAPrivateKey,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    conn = MagicMock(spec=ssl.SSLSocket)
    conn.get_unverified_chain = MagicMock(return_value=[b"malformed"])
    signatures, visibility = tls._chain(conn, _cert(rsa_key))
    assert visibility.startswith("leaf only") and signatures == ["RSA-WITH-SHA256"]
    monkeypatch.setattr(tls, "_handshake", MagicMock(side_effect=TimeoutError()))
    minimum, probes = tls._probe_versions(tls.Target("localhost", 443, socket.AF_INET, "127.0.0.1"), 1, "TLSv1.3")
    assert minimum == "TLSv1.3" and len(probes) == 4 and all("inconclusive" in p for p in probes.values())


def test_legacy_minimum_and_separate_group_evidence(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch,
) -> None:
    der = _cert(rsa_key).public_bytes(serialization.Encoding.DER)
    primary = MagicMock()
    primary.__enter__.return_value = primary
    primary.getpeercert.return_value = der
    primary.get_unverified_chain.return_value = [der]
    primary.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
    primary.version.return_value = "TLSv1.3"
    pinned = MagicMock()
    pinned.__enter__.return_value = pinned
    pinned.version.return_value = "TLSv1"
    exchange = MagicMock(side_effect=[primary, pinned])
    monkeypatch.setattr(tls, "_handshake", exchange)
    monkeypatch.setattr(tls, "_openssl_group", lambda target, timeout: "X25519")
    records = tls.scan_tls("[::1]:8443", allow_private=True)
    assert {r.rule_id for r in records} == {
        "TLS-LEGACY-VERSION", "CERT-PUBLIC-KEY", "TLS-AES-128", "TLS-CLASSICAL-GROUP",
    }
    observation = records[0]
    assert observation.details["minimum_supported_version"] == "TLSv1"
    assert observation.details["negotiated_version"] == "TLSv1.3"
    assert observation.details["group_source"].startswith("separate OpenSSL")
    assert exchange.call_count == 2 and records[-1].category == "key-exchange"


def test_version_pin_and_failed_connection_closure(monkeypatch: pytest.MonkeyPatch) -> None:
    context = tls._context(ssl.TLSVersion.TLSv1_2)
    assert context.minimum_version == context.maximum_version == ssl.TLSVersion.TLSv1_2
    assert tls._context(None).minimum_version == ssl.TLSVersion.TLSv1
    raw = MagicMock()
    raw.connect.side_effect = TimeoutError()
    monkeypatch.setattr(socket, "socket", lambda *args: raw)
    target = tls.Target("localhost", 443, socket.AF_INET, "127.0.0.1")
    with pytest.raises(TimeoutError):
        tls._handshake(target, 1.5, ssl.TLSVersion.TLSv1_2)
    raw.connect.assert_called_once_with(("127.0.0.1", 443))
    raw.settimeout.assert_called_once_with(1.5)
    raw.close.assert_called_once_with()
