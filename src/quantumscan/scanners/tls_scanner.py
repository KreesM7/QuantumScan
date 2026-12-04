"""Bounded TLS inventory for one explicitly named endpoint."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import ssl
import subprocess
import warnings
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from quantumscan.models import Finding
from quantumscan.scanners.cert_scanner import certificate_findings, signature_name

UNKNOWN_GROUP = "unknown (not exposed by Python ssl)"
_VERSIONS = (
    ("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    family: socket.AddressFamily
    address: str

    @property
    def location(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"tls://{host}:{self.port}"


def _public_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.is_site_local or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved)


def _target(endpoint: str, allow_private: bool) -> Target:
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:.]+)\]|([^:\s/\[\]@]+)):([0-9]{1,5})", endpoint)
    if not match:
        raise ValueError("expected host:port or [IPv6]:port")
    ipv6, hostname, port_text = match.groups()
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("TLS port must be between 1 and 65535")
    if ipv6:
        host = str(ipaddress.IPv6Address(ipv6))
    else:
        host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                      for label in host.split(".")):
            raise ValueError("invalid TLS hostname")
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not records:
        raise ValueError("TLS host resolved to no addresses")
    if not allow_private and any(not _public_address(record[4][0]) for record in records):
        raise ValueError("host resolves to a non-public address; use --allow-private for an authorized endpoint")
    family, _, _, _, sockaddr = records[0]
    return Target(host, port, family, sockaddr[0])


def _context(version: ssl.TLSVersion | None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # This connection observes even expired/self-signed and legacy deployments and sends no payload.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = version or ssl.TLSVersion.TLSv1
        if version is not None:
            ctx.maximum_version = version
    if version is None or version < ssl.TLSVersion.TLSv1_2:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    return ctx


def _handshake(target: Target, timeout: float, version: ssl.TLSVersion | None) -> ssl.SSLSocket:
    ctx = _context(version)
    raw = socket.socket(target.family, socket.SOCK_STREAM)
    try:
        raw.settimeout(timeout)
        raw.connect((target.address, target.port))
        return ctx.wrap_socket(raw, server_hostname=target.host)
    except BaseException:
        raw.close()
        raise


def _chain(conn: ssl.SSLSocket, leaf: x509.Certificate) -> tuple[list[str], str]:
    # CPython 3.11/3.12 have an OpenSSL-backed private equivalent to the 3.13 public method.
    public = getattr(conn, "get_unverified_chain", None)
    native = getattr(getattr(conn, "_sslobj", None), "get_unverified_chain", None)
    try:
        if public:
            certs = [x509.load_der_x509_certificate(der) for der in public()]
        elif native:
            certs = [x509.load_pem_x509_certificate(cert.public_bytes().encode("ascii")) for cert in native()]
        else:
            certs = []
        if certs:
            return [signature_name(cert) for cert in certs], "peer-presented chain (unverified)"
    except (ValueError, TypeError, AttributeError, OSError):
        pass
    return [signature_name(leaf)], "leaf only (chain unavailable)"


def _probe_versions(target: Target, timeout: float, negotiated: str) -> tuple[str, dict[str, str]]:
    probes: dict[str, str] = {}
    for label, version in _VERSIONS:
        try:
            with _handshake(target, timeout, version) as conn:
                observed = conn.version()
            if observed == label:
                probes[label] = "negotiated"
                return label, probes
            probes[label] = "inconclusive"
        except (OSError, ValueError) as exc:
            reason = getattr(exc, "reason", None)
            probes[label] = ("peer rejected protocol version" if reason == "TLSV1_ALERT_PROTOCOL_VERSION"
                             else "inconclusive (client, network or peer policy)")
    return negotiated, probes


def _openssl_path() -> Path | None:
    executable = "openssl.exe" if os.name == "nt" else "openssl"
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute() or directory.resolve() == Path.cwd().resolve():
            continue
        candidate = directory / executable
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _openssl_group(target: Target, timeout: float) -> str:
    executable = _openssl_path()
    if executable is None:
        return UNKNOWN_GROUP
    try:
        check = subprocess.run([str(executable), "version"], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=timeout, check=True)
        ver = re.match(rb"OpenSSL (\d+)\.(\d+)\.", check.stdout)
        if not ver or tuple(map(int, ver.groups())) < (3, 5):
            return UNKNOWN_GROUP
        address = f"[{target.address}]" if ":" in target.address else target.address
        command = [str(executable), "s_client", "-brief", "-no_ign_eof",
                   "-connect", f"{address}:{target.port}"]
        try:
            ipaddress.ip_address(target.host)
            command.append("-noservername")
        except ValueError:
            command.extend(["-servername", target.host])
        # -brief writes its connection parameters to stderr. Discard all peer application bytes.
        run = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, timeout=timeout, check=True)
        group = re.search(rb"(?m)^(?:Negotiated TLS1\.3 group|(?:Peer|Server) Temp Key): "
                          rb"(?:ECDH, )?([A-Za-z0-9_.-]{1,80})(?:, \d+ bits)?\r?$", run.stderr)
        if group:
            return group[1].decode("ascii")
    except (OSError, subprocess.SubprocessError):
        pass
    return UNKNOWN_GROUP


def scan_tls(endpoint: str, allow_private: bool = False, timeout: float = 3.0,
             enrich: bool = True) -> list[Finding]:
    if not math.isfinite(timeout) or not 0 < timeout <= 60:
        raise ValueError("TLS timeout must be greater than zero and at most 60 seconds")
    target = _target(endpoint, allow_private)
    with _handshake(target, timeout, None) as conn:
        leaf_der = conn.getpeercert(binary_form=True)
        cipher = conn.cipher()
        version = conn.version()
        if not leaf_der or not cipher or not version:
            raise ValueError("TLS handshake did not return complete peer information")
        leaf = x509.load_der_x509_certificate(leaf_der)
        signatures, visibility = _chain(conn, leaf)
    certs = certificate_findings(leaf, target.location, 1)
    minimum, probes = _probe_versions(target, timeout, version)
    group = _openssl_group(target, timeout) if enrich else UNKNOWN_GROUP
    legacy = minimum in {"TLSv1", "TLSv1.1"}
    legacy_label = f"; {minimum} accepted" if legacy else ""
    result = Finding(
        rule_id="TLS-LEGACY-VERSION" if legacy else "TLS-SESSION",
        path=target.location, line=1, algorithm="TLS", category="protocol", asset_type="protocol",
        snippet=f"{version}, {cipher[0]}{legacy_label}", quantum_risk="none", algorithm_risk=5 if legacy else 0,
        fix=("Retire TLS 1.0 and 1.1 after upgrading dependent clients." if legacy
             else "Track TLS configuration and negotiated key exchange during migration."),
        details={
            "negotiated_version": version, "cipher_suite": cipher[0],
            "leaf_key_type": certs[0].algorithm, "leaf_key_size": certs[0].key_size,
            "chain_signature_algorithms": signatures, "chain_visibility": visibility,
            "minimum_supported_version": minimum, "version_probes": probes,
            "minimum_version_status": "Lowest observed among TLS 1.0–1.3 for this client and address",
            "negotiated_group": group, "group_source": ("unavailable" if group == UNKNOWN_GROUP
                                                      else "separate OpenSSL s_client handshake"),
        },
    )
    findings = [result, *certs]
    if "AES128" in cipher[0] or "AES_128" in cipher[0]:
        findings.append(Finding("TLS-AES-128", target.location, 1, cipher[0], "AES-128",
                                "encryption", "grover", 2,
                                "Assess AES-256 support for data with long confidentiality lifetimes.", key_size=128))
    if group.casefold() in {"x25519", "x448", "dh", "prime256v1", "secp256r1", "secp384r1",
                            "secp521r1", "p-256", "p-384", "p-521"}:
        findings.append(Finding("TLS-CLASSICAL-GROUP", target.location, 1, group, group,
                                "key-exchange", "shor", 4,
                                "Test hybrid ML-KEM key exchange with supported clients and servers."))
    return findings
