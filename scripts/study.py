"""Public vocabulary, anonymous statistics, and UTF-8 study files."""

import hashlib
import json
import math
import os
import re
import statistics
import tempfile
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

LEVELS = ("Critical", "High", "Medium", "Low", "Info")
CLASSES = ("production", "test_or_vendor")
NON_PRODUCTION = set("test tests testing spec specs fixture fixtures testdata example examples demo docs doc vendor third_party node_modules mock mocks".split())
LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".java": "Java",
    ".go": "Go", ".c": "C", ".cpp": "C++", ".cs": "C Sharp", ".rb": "Ruby",
    ".php": "PHP", ".tf": "Terraform", ".json": "JSON", ".yaml": "YAML",
    ".yml": "YAML", ".conf": "Configuration", ".properties": "Properties",
}
VOCAB = {
    "3DES": "PY-DES3 JAVA-CIPHER-DESEDE GO-DES-NEWTRIPLEDESCIPHER NET-TRIPLEDES C-EVP_DES_EDE3_CBC",
    "AES-128": "PY-AES128 NODE-AES128 C-EVP_AES_128_GCM",
    "DES": "PY-DES JAVA-CIPHER-DES GO-DES-NEWCIPHER NET-DES C-EVP_DES_CBC GO-IMPORT-DES",
    "DH": "PY-DH JAVA-KEY-DH NODE-KEY-DH NODE-DH C-DH_COMPUTE_KEY OPENSSL-GEN-DH",
    "DSA": "PY-DSA JAVA-KEY-DSA GO-DSA-GENERATEKEY NODE-KEY-DSA NET-DSA C-DSA_SIGN OPENSSL-GEN-DSA GO-IMPORT-DSA",
    "EC": "PY-EC JAVA-KEY-EC NODE-KEY-EC OPENSSL-GEN-EC",
    "ECB": "PY-ECB JAVA-ECB NET-ECB",
    "ECDH": "PY-ECDH JAVA-ECDH GO-ECDH-P256 NODE-ECDH NET-ECDIFFIEHELLMAN C-ECDH_COMPUTE_KEY GO-IMPORT-ECDH",
    "ECDSA": "PY-ECDSA JAVA-ECDSA GO-ECDSA-GENERATEKEY NET-ECDSA C-ECDSA_SIGN GO-IMPORT-ECDSA",
    "EdDSA": "PY-EDDSA JAVA-KEY-ED25519 GO-ED25519-GENERATEKEY NODE-KEY-ED25519 OPENSSL-GEN-ED25519 GO-IMPORT-ED25519",
    "MD5": "PY-MD5 JAVA-DIGEST-MD5 GO-MD5-NEW NODE-HASH-MD5 NET-MD5 C-EVP_MD5 PHP-MD5 GO-IMPORT-MD5",
    "Private key": "SEC-PRIVATE-KEY",
    "RC4": "PY-ARC4 JAVA-CIPHER-RC4 GO-RC4-NEWCIPHER C-EVP_RC4 GO-IMPORT-RC4",
    "RSA": "PY-RSA-KEY PY-RSA-OAEP PY-RSA-SIGN JAVA-KEY-RSA JAVA-CIPHER-RSA GO-RSA-GENERATEKEY GO-RSA-OAEP NODE-KEY-RSA NET-RSA C-RSA_GENERATE_KEY_EX OPENSSL-GEN-RSA OPENSSL-GENRSA SSH-KEYGEN-RSA RUBY-OPENSSL-RSA GO-IMPORT-RSA",
    "SHA-1": "PY-SHA1 JAVA-DIGEST-SHA-1 GO-SHA1-NEW NODE-HASH-SHA1 NET-SHA1 C-EVP_SHA1 GO-IMPORT-SHA1",
    "SSLv3": "PY-PROTOCOL-SSLV3 CFG-SSLV3",
    "TLS 1.0": "PY-PROTOCOL-TLSV1 CFG-TLSV1",
    "TLS 1.1": "PY-PROTOCOL-TLSV1_1 CFG-TLSV1-1",
    "TLS peer verification": "PY-VERIFY-OFF PY-CERT-NONE GO-CERT-VERIFY-OFF",
    "X25519": "PY-X25519 JAVA-KEY-X25519 GO-ECDH-X25519 NODE-KEY-X25519 C-EVP_PKEY_NEW_RAW_PRIVATE_KEY_EX-X25519 OPENSSL-GEN-X25519",
    "PyCrypto": "dep-pycrypto", "PyCrypto-compatible API": "dep-pycrypto-fork",
    "M2Crypto": "dep-m2crypto", "pyOpenSSL": "dep-pyopenssl", "node-forge": "dep-node-forge",
    "CryptoJS": "dep-crypto-js", "Bouncy Castle": "dep-bouncycastle", "OpenSSL": "dep-openssl",
}
RULE_ALGORITHM = {rule: alg for alg, rules in VOCAB.items() for rule in rules.split()}
CERT_RULES = {"CERT-PUBLIC-KEY", "CERT-EXPIRED", "CERT-NOT-YET-VALID", "CERT-WEAK-DIGEST"}
CERT_ALGS = {"RSA", "EC", "DSA", "DH", "Ed25519", "Ed448", "X25519", "X448", "ML-DSA-44",
             "ML-DSA-65", "ML-DSA-87", "unclassified", "MD5", "SHA-1"}
RULES = set(RULE_ALGORITHM) | CERT_RULES
ECC = {"EC", "ECDSA", "ECDH", "EdDSA", "X25519", "Ed25519", "Ed448", "X448"}
GROUPS = {"RSA": {"RSA"}, "ECC": ECC, "RSA or ECC": ECC | {"RSA"}, "DH or DSA": {"DH", "DSA"},
          "Weak hashes": {"MD5", "SHA-1"}, "Broken ciphers or ECB": {"DES", "3DES", "RC4", "ECB"},
          "TLS below 1.2": {"TLS 1.0", "TLS 1.1", "SSLv3"},
          "TLS verification disabled": {"TLS peer verification"}, "Private-key marker": {"Private key"}}
DEPRECATED = {"dep-pycrypto", "dep-crypto-js", "dep-pyopenssl", "dep-bouncycastle", "dep-openssl"}
DEPENDENCY = "Deprecated or obsolete crypto dependency"
FIXTURE_MARKER = "Private-key marker (likely fixture)"
NOTICE = "Aggregate results only; no repositories are identified."
VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_text(content, encoding="utf-8", newline="\n")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def put_json(path: Path, value: object) -> None:
    atomic_text(path, json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def get_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def ratio(a: int, b: int, scale: int = 1) -> float | None:
    return round(scale * a / b, 6) if b else None


def percent(value: float | None) -> str:
    return "unavailable" if value is None else f"{value:.2f}%"


def path_class(path: str) -> str:
    parts = set(re.split(r"[\\/]", path.casefold()))
    return CLASSES[1] if NON_PRODUCTION & parts else CLASSES[0]


def evidence(rule: str, alg: str, bits: int | None = None) -> str:
    if rule == "SEC-PRIVATE-KEY":
        return "[REDACTED PRIVATE KEY]"
    suffix = f" ({bits} bits)" if type(bits) is int and 0 < bits <= 65536 else ""
    return f"{alg} [{rule}]{suffix}"


def anonymous(key: str, languages: set[str], report: dict) -> dict:
    rows = []
    findings = report["findings"]
    if not isinstance(findings, list):
        raise ValueError("invalid findings array")
    for index, item in enumerate(findings):
        rule, level, path = item["rule_id"], item["severity"], item["path"]
        if rule not in RULES or level not in LEVELS or not isinstance(path, str):
            raise ValueError("unsupported finding vocabulary")
        source = "code"
        if rule.startswith("dep-"):
            source = "dep"
        elif rule in CERT_RULES or (rule == "SEC-PRIVATE-KEY" and Path(path).suffix.lower() in
                                     {".pem", ".crt", ".cer", ".der", ".p12"}):
            source = "cert"
        alg = item["algorithm"] if rule in CERT_RULES else RULE_ALGORITHM[rule]
        if rule in CERT_RULES and alg not in CERT_ALGS:
            alg = "unclassified"
        rows.append({"finding_id": digest(f"{key}:{index}:{rule}")[:24], "rule_id": rule,
                     "severity": level, "algorithm": alg, "source": source, "path_class": path_class(path),
                     "snippet_redacted": evidence(rule, alg, item.get("key_size"))})
    return {"key": key, "languages": sorted(languages), "findings": rows}


def check_record(record: dict) -> None:
    if (set(record) != {"key", "languages", "findings"} or not re.fullmatch("[a-f0-9]{12}", record["key"])
            or not isinstance(record["languages"], list) or set(record["languages"]) - set(LANGUAGES.values())
            or not isinstance(record["findings"], list)):
        raise ValueError("invalid anonymous record")
    seen = set()
    for f in record["findings"]:
        fields = {"finding_id", "rule_id", "algorithm", "source", "severity", "path_class", "snippet_redacted"}
        if set(f) != fields:
            raise ValueError("invalid anonymous finding fields")
        rule, alg, key = f["rule_id"], f["algorithm"], f["finding_id"]
        allowed = CERT_ALGS if rule in CERT_RULES else {RULE_ALGORITHM.get(rule)}
        if (rule not in RULES or alg not in allowed or f["severity"] not in LEVELS or f["path_class"] not in CLASSES
                or f["source"] not in {"dep", "code", "cert"} or not re.fullmatch("[0-9a-f]{24}", key)
                or key in seen or not re.fullmatch(re.escape(evidence(rule, alg)) + r"(?: \([0-9]{1,5} bits\))?",
                                                    f["snippet_redacted"])):
            raise ValueError("invalid anonymous finding")
        seen.add(key)


def aggregate(records: list[dict], failed: int, skipped: int, stamp: str, version: str) -> dict:
    date.fromisoformat(stamp)
    if not VERSION.fullmatch(version):
        raise ValueError("invalid QuantumScan version")
    n = len(records)
    counts = {c: dict.fromkeys(LEVELS, 0) for c in ("all", *CLASSES)}
    by_alg: dict[str, Counter] = defaultdict(Counter)
    langs: Counter = Counter()
    hits: Counter = Counter()
    rule_hits: Counter = Counter()
    production = []
    for record in records:
        check_record(record)
        langs.update(set(record["languages"]))
        present, rules = set(), set()
        count = 0
        for f in record["findings"]:
            group, alg, severity, rule = f["path_class"], f["algorithm"], f["severity"], f["rule_id"]
            counts[group][severity] += 1
            counts["all"][severity] += 1
            by_alg[alg][severity] += 1
            if group == "production":
                count += 1
                rules.add(rule)
                present.update(label for label, algorithms in GROUPS.items() if alg in algorithms)
                if rule in DEPRECATED:
                    present.add(DEPENDENCY)
            elif rule == "SEC-PRIVATE-KEY":
                present.add(FIXTURE_MARKER)
        production.append(count)
        rule_hits.update(rules)
        hits.update(present)
    production.sort()
    def frequency(h: int) -> dict:
        return {"repos": h, "percent": ratio(h, n, 100)}
    return {"date": stamp, "version": version, "N": n, "repos": {"scanned": n, "failed": failed, "skipped": skipped},
            "counts": {c: {"total": sum(row.values()), **row} for c, row in counts.items()},
            "production_per_repo": {"median": statistics.median(production) if n else None,
                                    "p90": production[math.ceil(.9 * n) - 1] if n else None},
            "prevalence": {g: frequency(hits[g]) for g in (*GROUPS, DEPENDENCY, FIXTURE_MARKER)},
            "top_rules": [{"rule": rule, **frequency(k)} for rule, k in
                          sorted(rule_hits.items(), key=lambda pair: (-pair[1], pair[0]))[:15]],
            "algorithms": dict(by_alg), "languages": dict(langs), "notice": NOTICE}


def table(headers: tuple, rows) -> str:
    def line(row) -> str:
        return "| " + " | ".join(str(x) for x in row) + " |"
    return "\n".join([line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)])


def result_tables(a: dict) -> str:
    levels = ("total", *LEVELS)
    d = a["production_per_repo"]
    return "\n\n".join([
        table(("Path class", *levels), ((k, *(v[s] for s in levels)) for k, v in a["counts"].items())),
        f"Production findings per repository: median {d['median']}, nearest-rank p90 {d['p90']}.",
        table(("Production prevalence except likely fixtures", "Repositories", "Percent"),
              ((k, v["repos"], percent(v["percent"])) for k, v in a["prevalence"].items())),
        table(("Top production rules", "Repositories", "Percent"),
              ((v["rule"], v["repos"], percent(v["percent"])) for v in a["top_rules"])),
        table(("Algorithm, all paths", *LEVELS),
              ((k, *(v.get(s, 0) for s in LEVELS)) for k, v in sorted(a["algorithms"].items()))),
        table(("Language or format seen", "Repositories"), sorted(a["languages"].items())),
    ])


def aggregate_markdown(a: dict) -> str:
    return (f"# Aggregate findings\n\n{a['date']} · QuantumScan {a['version']} · N = {a['N']}\n\n"
            + table(("Scanned", "Failed", "Skipped"), [tuple(a["repos"][k] for k in ("scanned", "failed", "skipped"))])
            + "\n\n" + result_tables(a) + "\n\n" + NOTICE + "\n")
