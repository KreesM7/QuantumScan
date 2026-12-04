"""CycloneDX 1.6 assets and their observed occurrences."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from quantumscan.models import Finding


def _primitive(item: Finding) -> str:
    name = item.algorithm.upper()
    if name in {"DES", "3DES", "TRIPLE DES", "TDES"} or name.startswith("AES"):
        return "block-cipher"
    if name in {"RC4", "ARC4"}:
        return "stream-cipher"
    return {"signature": "signature", "key-exchange": "key-agree", "hash": "hash",
            "encryption": "pke" if name == "RSA" else "unknown"}.get(item.category, "unknown")


def _component(item: Finding) -> tuple[str, dict[str, Any]]:
    detail = item.details
    name = item.algorithm
    extra = ""
    if item.asset_type == "library" or item.category == "dependency":
        name, version = str(detail.get("library", name)), str(detail.get("version", "unspecified"))
        ecosystem = str(detail.get("ecosystem", "unknown"))
        identity = json.dumps(["library", ecosystem, name, version])
        comp: dict[str, Any] = {"type": "library", "name": name, "properties": [
            {"name": "quantumscan:ecosystem", "value": ecosystem},
            {"name": "quantumscan:declared-version", "value": version},
        ]}
        return identity, comp
    if item.asset_type == "certificate":
        props: dict[str, Any] = {"certificateFormat": "X.509"}
        for source, dest in (("subject", "subjectName"), ("issuer", "issuerName"),
                             ("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
            if detail.get(source):
                props[dest] = detail[source]
        crypto = {"assetType": "certificate", "certificateProperties": props}
        name = str(detail.get("subject") or item.algorithm)
        extra = str(detail.get("fingerprint_sha256") or item.fingerprint)
    elif item.asset_type == "protocol" or item.category == "protocol":
        observed = str(detail.get("negotiated_version") or name)
        protocol = "tls" if any(t in observed.upper() for t in ("TLS", "SSL")) else "unknown"
        props = {"type": protocol}
        version_match = re.search(r"(?:TLS|SSL)[v\s-]*(\d(?:\.\d+)?)", observed, re.IGNORECASE)
        if version_match:
            props["version"] = version_match[1]
        crypto = {"assetType": "protocol", "protocolProperties": props}
        if protocol == "tls":
            name = "SSL" if observed.upper().startswith("SSL") else "TLS"
            if version_match:
                name += " " + version_match[1]
    elif item.category == "secret":
        crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}}
        extra = item.fingerprint
    else:
        props = {"primitive": _primitive(item)}
        if item.key_size is not None:
            props["parameterSetIdentifier"] = str(item.key_size)
        if detail.get("curve"):
            props["curve"] = detail["curve"]
        if name.upper() == "ECB":
            props["mode"] = "ecb"
        crypto = {"assetType": "algorithm", "algorithmProperties": props}
    identity = json.dumps([name, extra, crypto], sort_keys=True)
    return identity, {"type": "cryptographic-asset", "name": name, "cryptoProperties": crypto}


def build_cbom(findings: list[Finding]) -> dict[str, Any]:
    assets: dict[str, dict[str, Any]] = {}
    locations: dict[str, set[tuple[str, int]]] = {}
    suites: dict[str, set[str]] = {}
    for item in findings:
        key, comp = _component(item)
        assets.setdefault(key, comp)
        locations.setdefault(key, set()).add((item.path.replace("\\", "/"), item.line))
        if comp.get("cryptoProperties", {}).get("assetType") == "protocol" and item.details.get("cipher_suite"):
            suites.setdefault(key, set()).add(str(item.details["cipher_suite"]))
    components = []
    for key, comp in sorted(assets.items()):
        comp["bom-ref"] = uuid.uuid5(uuid.NAMESPACE_URL, "quantumscan:" + key).urn
        occurrences = []
        for path, line in sorted(locations[key]):
            occurrence: dict[str, Any] = {"location": path}
            if line > 0:
                occurrence["line"] = line
            occurrences.append(occurrence)
        comp["evidence"] = {"occurrences": occurrences}
        if key in suites:
            comp["cryptoProperties"]["protocolProperties"]["cipherSuites"] = [
                {"name": suite} for suite in sorted(suites[key])
            ]
        components.append(comp)
    return {"$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": uuid.uuid4().urn, "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "tools": {"components": [{"type": "application", "name": "QuantumScan"}]}},
            "components": components}
