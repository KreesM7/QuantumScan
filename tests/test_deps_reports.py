import csv
import io
import json
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner

from quantumscan.cli import app
from quantumscan.models import Finding
from quantumscan.report import render
from quantumscan.scanners.dependency_scanner import scan_dependencies


@pytest.mark.parametrize(("file", "body", "expected"), [
    ("requirements.txt", "# fake\nPyCrypto==2.6.1 # legacy\n-r next.txt\n"
     "M2Crypto; python_version >= '3'\npycryptodomex==3.20\npyOpenSSL>=19,<23\n"
     "pyOpenSSL>=24\nopenssl~=1.1.0\n", [("pycrypto", "==2.6.1"), ("m2crypto", "unspecified"),
                                          ("pycryptodomex", "==3.20"), ("pyopenssl", ">=19,<23"),
                                          ("openssl", "~=1.1.0")]),
    ("pyproject.toml", '[project]\ndependencies=["pyOpenSSL==19.0"]\n'
     '[project.optional-dependencies]\nlegacy=["M2Crypto"]\n'
     '[tool.poetry.group.legacy.dependencies]\npycrypto={version="^2.6"}',
     [("pyopenssl", "==19.0"), ("m2crypto", "unspecified"), ("pycrypto", "^2.6")]),
    ("package.json", '{"dependencies":{"node-forge":"1.3.1","old":"npm:crypto-js@4.1.1"},'
     '"devDependencies":{"openssl":"^1.0.0"}}',
     [("node-forge", "1.3.1"), ("crypto-js", "4.1.1"), ("openssl", "^1.0.0")]),
    ("go.mod", "module example.invalid/fake\nrequire (\n github.com/openssl/openssl v1.1.1 // indirect\n)\n"
     "require github.com/openssl/openssl v3.0.0\n", [("github.com/openssl/openssl", "v1.1.1")]),
    ("pom.xml", '<project xmlns="urn:test"><properties><bc.version>1.70</bc.version></properties>'
     '<dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId>'
     '<version>' + '$' + '{bc.version}</version></dependency></dependencies></project>',
     [("org.bouncycastle:bcprov-jdk15on", "1.70")]),
    ("build.gradle", 'dependencies {\n// implementation "ignored:one:1"\n'
     ' implementation("org.bouncycastle:bcpkix-jdk18on:1.75")\n'
     " api group: 'org.bouncycastle', name: 'bcprov-jdk15on', version: '1.64'\n"
     ' /* implementation "org.bouncycastle:bcprov-jdk15on:1.3" */\n}\n',
     [("org.bouncycastle:bcpkix-jdk18on", "1.75"), ("org.bouncycastle:bcprov-jdk15on", "1.64")]),
])
def test_manifest_formats(tmp_path: Path, file: str, body: str, expected: list[tuple[str, str]]) -> None:
    path = tmp_path / file
    path.write_text(body, encoding="utf-8")
    findings = scan_dependencies(path, file)
    assert [(f.details["library"], f.details["version"]) for f in findings] == expected
    assert all(f.details["reason"] and f.details["replacement"] and f.asset_type == "library" for f in findings)


@pytest.mark.parametrize(("constraint", "detected"), [
    ("==22.0", True), ("==23.0", False), ("<23.0", True), ("<=23.0", False),
    ("!=22", False), (">=20", False), ("~=22.1", True), ("==22.*", True),
    ("", False), (" @ https://example.invalid/token", False),
])
def test_version_evidence(tmp_path: Path, constraint: str, detected: bool) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("pyOpenSSL" + constraint, encoding="utf-8")
    assert bool(scan_dependencies(path, path.name)) is detected


def test_no_secrets_or_build_evaluation(tmp_path: Path) -> None:
    path = tmp_path / "package.json"
    path.write_text(json.dumps({"dependencies": {"node-forge": "https://secret@example.invalid/path"}}),
                    encoding="utf-8")
    result = scan_dependencies(path, path.name)[0]
    assert result.details["version"] == "unresolved" and "secret@" not in str(result.to_dict())
    assert scan_dependencies(tmp_path / "Makefile", "Makefile") == []


@pytest.mark.parametrize(("file", "raw"), [("pyproject.toml", b"x=["), ("package.json", b"[]"),
                                          ("pom.xml", b'<!DOCTYPE project><project/>'),
                                          ("requirements.txt", b"\xff")])
def test_malformed_manifest(tmp_path: Path, file: str, raw: bytes) -> None:
    path = tmp_path / file
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="invalid or unsupported"):
        scan_dependencies(path, file)


@pytest.fixture
def observations() -> list[Finding]:
    ref = Finding("HASH", "some file.py", 3, "MD5 call", "MD5", "hash", "classical", 5,
                  "Replace MD5.", severity="Critical", score=45)
    return [ref, replace(ref, path="src/other.py", line=8), replace(ref, line=9),
            Finding("TLS", "tls://localhost:8443", 1, "TLSv1.3", "TLS", "protocol", "unknown", 0,
                    "Inventory.", "protocol", details={"negotiated_version": "TLSv1.3",
                                                      "cipher_suite": "TLS_AES_256_GCM_SHA384"},
                    severity="Info")]


def test_cbom_structure_and_dedup(observations: list[Finding]) -> None:
    cbom = json.loads(render(observations, "cbom"))
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    assert UUID(cbom["serialNumber"]).version == 4
    assert cbom["metadata"]["tools"]["components"][0]["type"] == "application"
    md5, tls = sorted(cbom["components"], key=lambda x: x["name"])
    assert md5["cryptoProperties"]["algorithmProperties"] == {"primitive": "hash"}
    assert len(md5["evidence"]["occurrences"]) == 3
    assert md5["bom-ref"] != tls["bom-ref"]
    assert tls["cryptoProperties"]["protocolProperties"]["version"] == "1.3"
    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_demo_app"
    result = CliRunner().invoke(app, ["scan", str(demo), "--format", "cbom"])
    assert result.exit_code == 0, result.output
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(result.stdout) is None
    components = json.loads(result.stdout)["components"]
    private = next(c for c in components if c.get("cryptoProperties", {}).get("assetType") == "related-crypto-material")
    assert private["cryptoProperties"]["relatedCryptoMaterialProperties"] == {"type": "private-key"}
    certificate = next(c["cryptoProperties"]["certificateProperties"] for c in components
                       if c.get("cryptoProperties", {}).get("assetType") == "certificate")
    assert certificate["subjectName"] == certificate["issuerName"] and certificate["notValidAfter"]
    assert any(c["type"] == "library" and c["properties"] for c in components)


def test_cbom_cipher_and_curve_parameters(observations: list[Finding]) -> None:
    base = observations[0]
    items = [replace(base, algorithm="AES-128", key_size=128), replace(base, algorithm="RC4"),
             replace(base, algorithm="ECB"), replace(base, algorithm="ECDSA", category="signature",
                                                     details={"curve": "secp256r1"})]
    props = {c["name"]: c["cryptoProperties"]["algorithmProperties"]
             for c in json.loads(render(items, "cbom"))["components"]}
    assert props["AES-128"] == {"primitive": "block-cipher", "parameterSetIdentifier": "128"}
    assert props["RC4"]["primitive"] == "stream-cipher"
    assert props["ECB"]["mode"] == "ecb" and props["ECDSA"]["curve"] == "secp256r1"


def test_sarif_alerts(observations: list[Finding]) -> None:
    sarif = json.loads(render(observations, "sarif"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 1 and len(run["results"]) == 3
    result = run["results"][0]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "some%20file.py"
    assert physical["region"]["startLine"] == 3 and result["level"] == "error"
    assert result["partialFingerprints"]["quantumscanFinding/v1"] == observations[0].fingerprint


def test_other_reports_and_output_safety(observations: list[Finding]) -> None:
    observations.append(replace(observations[0], path="=calculation.py", snippet="<script>danger</script>"))
    obj = json.loads(render(observations, "json"))
    assert obj["migration"][0]["occurrences"] == 4 and obj["summary"]["Info"] == 1
    html = render(observations, "html")
    assert "<script>danger</script>" not in html and "&lt;script&gt;" in html
    assert "@media print" in html and "prefers-color-scheme:dark" in html
    rows = list(csv.DictReader(io.StringIO(render(observations, "csv"))))
    assert any(row["path"] == "'=calculation.py" for row in rows)
    with pytest.raises(ValueError):
        render([], "pdf")
