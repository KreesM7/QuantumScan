"""Offline inventory of declared dependencies. No resolution or build steps."""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from quantumscan.models import Finding
from quantumscan.utils import open_input

MANIFEST_NAMES = frozenset({"requirements.txt", "pyproject.toml", "package.json", "go.mod", "pom.xml", "build.gradle"})


@dataclass(frozen=True)
class Declaration:
    name: str
    version: str
    ecosystem: str
    line: int


@dataclass(frozen=True)
class Policy:
    label: str
    weight: int
    reason: str
    replacement: str
    before: tuple[int, ...] = ()


POLICIES = {
    "pycrypto": Policy("PyCrypto", 5, "Legacy PyCrypto dependency.", "Port the used primitives to a maintained cryptographic library."),
    "pycrypto-fork": Policy("PyCrypto-compatible API", 1, "A PyCrypto-compatible API may retain legacy algorithms.", "Review the primitives in use and retire obsolete operations."),
    "m2crypto": Policy("M2Crypto", 2, "Native OpenSSL bindings need a linked-provider and API review.", "Inventory the linked OpenSSL version and review migration to cryptography."),
    "pyopenssl": Policy("pyOpenSSL", 3, "Declaration selects an older pyOpenSSL release line.", "Update pyOpenSSL and verify its cryptography and OpenSSL dependencies.", (23, 0)),
    "node-forge": Policy("node-forge", 2, "User-space crypto implementation warrants a primitive inventory.", "Review call sites and use platform crypto APIs where supported."),
    "crypto-js": Policy("crypto-js", 4, "CryptoJS development has been discontinued.", "Migrate to Web Crypto or node:crypto and check ciphertext interoperability."),
    "bouncycastle": Policy("Bouncy Castle", 3, "Provider declaration selects an older standard Java release line.", "Upgrade the provider and test key, certificate and message compatibility.", (1, 78, 1)),
    "openssl": Policy("OpenSSL", 4, "Dependency declaration selects a pre-3 release line.", "Check the native runtime version and migrate to a supported OpenSSL 3 release.", (3,)),
}
PYTHON_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]{0,256}\])?\s*(.*)$")
VERSION_ATOM = r"\d{1,5}(?:\.(?:\d{1,5}|[xX*])){0,5}[a-z]?"
TERM = re.compile(rf"(\^|~=|~|===|==|=|<=|>=|!=|<|>)?\s*v?({VERSION_ATOM})", re.ASCII)
GRADLE = re.compile(r"""^\s*\w+\s*(?:\(\s*)?["']([^"':\s]+):([^"':\s]+):([^"'\s]{1,100})["']""")
GRADLE_PAIR = re.compile(r"""(?:^|[,( \t])(group|name|version)\s*:\s*["']([^"']{1,100})["']""")


def _requirement(text: str, line: int) -> Declaration | None:
    match = PYTHON_REQ.fullmatch(text.split(";", 1)[0].strip())
    if not match:
        return None
    return Declaration(match[1], match[2].split(" #", 1)[0].strip(), "python", line)


def _items(value: Any) -> Iterable[tuple[str, Any]]:
    return value.items() if isinstance(value, dict) else ()


def _values(value: Any) -> Iterable[Any]:
    return value if isinstance(value, list) else ()


class SourceLines:
    """Return a source line only when a package token occurs on exactly one line."""

    def __init__(self, source: str) -> None:
        self.numbers: dict[str, int] = {}
        for line, text in enumerate(source.splitlines(), 1):
            for token in set(re.findall(r"[A-Za-z0-9][A-Za-z0-9_.-]*", text.lower())):
                self.numbers[token] = 0 if token in self.numbers else line

    def find(self, name: str) -> int:
        return self.numbers.get(name.lower(), 0)


def _python_project(source: str) -> Iterator[Declaration]:
    data = tomllib.loads(source)
    lines = SourceLines(source)
    project = data.get("project", {})
    groups = [project.get("dependencies", [])]
    groups.extend(v for _, v in _items(project.get("optional-dependencies")))
    groups.extend(v for _, v in _items(data.get("dependency-groups")))
    groups.append(data.get("build-system", {}).get("requires", []))
    for group in groups:
        for req in _values(group):
            if isinstance(req, str) and (dep := _requirement(req, 0)):
                yield Declaration(dep.name, dep.version, "python", lines.find(dep.name))
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables.extend(g.get("dependencies") for _, g in _items(poetry.get("group")) if isinstance(g, dict))
    for table in tables:
        for name, value in _items(table):
            version = value.get("version", "") if isinstance(value, dict) else value
            yield Declaration(name, version if isinstance(version, str) else "", "python", lines.find(name))


def _node(source: str) -> Iterator[Declaration]:
    data = json.loads(source)
    lines = SourceLines(source)
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, value in _items(data.get(section)):
            if isinstance(value, str):
                line = lines.find(name)
                if value.startswith("npm:"):
                    name, _, value = value[4:].rpartition("@")
                yield Declaration(name, value, "npm", line)


def _go(source: str) -> Iterator[Declaration]:
    block = False
    for line, raw in enumerate(source.splitlines(), 1):
        words = raw.partition("//")[0].split()
        if words == ["require", "("]:
            block = True
        elif words == [")"]:
            block = False
        elif words:
            pair = words if block else words[1:] if words[0] == "require" else []
            if len(pair) == 2:
                yield Declaration(*pair, "go", line)


def _maven(source: str) -> Iterator[Declaration]:
    if re.search(r"<!DOCTYPE|<!ENTITY", source, re.IGNORECASE):
        raise ValueError("XML declarations with DTDs or entities are unsupported")
    root = ET.fromstring(source)
    lines = SourceLines(source)
    properties = {p.tag.rsplit("}", 1)[-1]: p.text or "" for p in root.findall("./{*}properties/*")}
    for entry in root.findall(".//{*}dependencies/{*}dependency"):
        group = entry.findtext("{*}groupId", "").strip()
        artifact = entry.findtext("{*}artifactId", "").strip()
        version = entry.findtext("{*}version", "").strip()
        if version.startswith("${") and version.endswith("}"):
            version = properties.get(version[2:-1], "")
        yield Declaration(f"{group}:{artifact}", version, "maven", lines.find(artifact))


def _gradle(source: str) -> Iterator[Declaration]:
    source = re.sub(r"/\*[\s\S]*?(?:\*/|\Z)", lambda m: "\n" * m[0].count("\n"), source)
    for line, raw in enumerate(source.splitlines(), 1):
        if len(raw) > 8192:
            continue
        raw = raw.strip()
        match = GRADLE.match(raw)
        if match:
            group, artifact, version = match.groups()
        else:
            if not re.match(r"^\s*\w+\s*[( ]\s*(?:group|name)\s*:", raw):
                continue
            fields = dict(GRADLE_PAIR.findall(raw.partition("//")[0]))
            if not {"group", "name", "version"} <= fields.keys():
                continue
            group, artifact, version = (fields[k] for k in ("group", "name", "version"))
        yield Declaration(f"{group}:{artifact}", version, "maven", line)


def _declarations(name: str, source: str) -> Iterator[Declaration]:
    if name == "requirements.txt":
        for line, raw in enumerate(source.splitlines(), 1):
            if dep := _requirement(raw, line):
                yield dep
    else:
        parser = {"pyproject.toml": _python_project, "package.json": _node, "go.mod": _go,
                  "pom.xml": _maven, "build.gradle": _gradle}[name]
        yield from parser(source)


def _identity(dep: Declaration) -> tuple[str, str] | None:
    name = dep.name.lower()
    if dep.ecosystem == "python":
        name = re.sub(r"[-_.]+", "-", name)
        if name in {"pycryptodome", "pycryptodomex", "pycrypto-ng", "pycrypto-plus", "pycryptoplus"}:
            return "pycrypto-fork", name
        if name in {"pycrypto", "m2crypto", "pyopenssl", "openssl"}:
            return name, name
    if dep.ecosystem == "npm" and name in {"node-forge", "crypto-js", "openssl"}:
        return name, name
    if dep.ecosystem == "go" and name == "github.com/openssl/openssl":
        return "openssl", name
    if dep.ecosystem == "maven" and re.fullmatch(
        r"org\.bouncycastle:(?:bcprov|bcpkix|bctls|bcpg|bcutil|bcmail|bcjmail)(?:-ext)?-jdk(?:18on|15to18|15on|14|15|16)", name
    ):
        return "bouncycastle", name
    return None


def _numeric(version: str) -> tuple[int, ...]:
    numbers = [int(n) for n in re.findall(r"\d+", version)]
    return tuple((numbers + [0] * 6)[:6])


def _version(value: str, floor: tuple[int, ...]) -> tuple[str, bool]:
    """Only fixed, upper-bounded or compatible ranges known to stay below the floor."""
    if not value:
        return "unspecified", False
    if len(value) > 96:
        return "unresolved", False
    terms = [TERM.fullmatch(t.strip()) for t in value.split(",")]
    if any(t is None for t in terms):
        return "unresolved", False
    threshold = (floor + (0,) * 6)[:6]
    obsolete = False
    for term in terms:
        assert term is not None
        op, version = term.groups()
        pin = _numeric(version)
        if op in ("~=", "~", "^") or re.search(r"[Xx*]", version):
            parts = re.findall(r"\d+", version)
            index = 0 if op == "^" else max(len(parts) - 2, 0) if op == "~=" else min(1, len(parts) - 1)
            if op == "^":
                index = next((i for i, p in enumerate(parts) if int(p)), len(parts) - 1)
            if re.search(r"[Xx*]", version):
                index = len(parts) - 1
            ceiling = pin[:index] + (pin[index] + 1,) + (0,) * (5 - index)
            obsolete |= ceiling <= threshold
        elif op == "<":
            obsolete |= pin <= threshold
        elif op in (None, "=", "==", "===", "<="):
            obsolete |= pin < threshold
    return value.strip(), obsolete


def scan_dependencies(path: Path, relative: str) -> list[Finding]:
    name = path.name.lower()
    if name not in MANIFEST_NAMES:
        return []
    with open_input(path) as stream:
        raw = stream.read()
    output: list[Finding] = []
    try:
        source = raw.decode("utf-8-sig")
        for declaration in _declarations(name, source):
            identity = _identity(declaration)
            if identity is None:
                continue
            policy_id, library = identity
            policy = POLICIES[policy_id]
            version, obsolete = _version(declaration.version, policy.before)
            if policy.before and not obsolete:
                continue
            details = {"library": library, "version": version, "ecosystem": declaration.ecosystem,
                       "reason": policy.reason, "replacement": policy.replacement}
            output.append(Finding(
                rule_id="dep-" + policy_id, path=relative, line=declaration.line,
                snippet=f"{library} {version}", algorithm=policy.label, category="dependency",
                quantum_risk="review", algorithm_risk=policy.weight, fix=policy.replacement,
                asset_type="library", details=details,
            ))
    except (ValueError, AttributeError, RecursionError, ET.ParseError):
        raise ValueError(f"invalid or unsupported {name} manifest") from None
    return output
