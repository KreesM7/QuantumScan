from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from quantumscan.scanners.code_scanner import Rule, load_rules, scan_code

FIXTURES = Path(__file__).parent / "fixtures"
CASES = sorted((FIXTURES / "rules").iterdir())


@pytest.fixture(scope="module")
def rules() -> tuple[Rule, ...]:
    return load_rules()


def test_each_rule_has_a_fixture(rules: tuple[Rule, ...]) -> None:
    assert len(rules) >= 40
    assert {r.id for r in rules} == {p.stem for p in CASES}


@pytest.mark.parametrize("sample", CASES, ids=lambda sample: sample.stem)
def test_fixture(sample: Path, rules: tuple[Rule, ...]) -> None:
    hits = scan_code(sample, sample.name, rules)
    assert sample.stem in {h.rule_id for h in hits}
    assert all(h.line == 1 and h.path == sample.name for h in hits)


@pytest.mark.parametrize("name", ["negative.py", "negative.js"])
def test_negative_cases(name: str, rules: tuple[Rule, ...]) -> None:
    assert scan_code(FIXTURES / name, name, rules) == []


def test_quoted_config_keys(tmp_path: Path, rules: tuple[Rule, ...]) -> None:
    path = tmp_path / "ssl.json"
    path.write_text('{"description":"MinProtocol=TLSv1.0","tls_version":"TLSv1.1"}', encoding="utf-8")
    assert [item.rule_id for item in scan_code(path, path.name, rules)] == ["CFG-TLSV1-1"]


@pytest.mark.parametrize(("name", "line", "bits"), [
    ("a.py", "RSA.generate(1024)", 1024),
    ("a.py", "rsa.generate_private_key(public_exponent=65537, key_size = 2048)", 2048),
    ("a.ts", "crypto.generateKeyPairSync('rsa', {modulusLength: 3072})", 3072),
    ("a.conf", "ssh-keygen -t rsa -b 4096", 4096),
    ("a.go", "rsa.GenerateKey(rand.Reader, 2048)", 2048),
    ("a.py", "RSA.generate(variable); unrelated(key_size=9999)", None),
])
def test_sizes(tmp_path: Path, rules: tuple[Rule, ...], name: str, line: str, bits: int | None) -> None:
    target = tmp_path / name
    target.write_text(line, encoding="utf-8")
    assert [f.key_size for f in scan_code(target, name, rules)] == [bits]


def test_sensitive_input(tmp_path: Path, rules: tuple[Rule, ...]) -> None:
    target = tmp_path / "private.py"
    target.write_text('# -----BEGIN OPENSSH PRIVATE KEY----- never_echo_this\n'
                      'secret = "private-value"; digest = hashlib.md5(secret)\n', encoding="utf-8")
    findings = scan_code(target, target.name, rules)
    assert len(findings) == 2 and findings[0].snippet == "[REDACTED PRIVATE KEY]"
    for f in findings:
        assert "never_echo_this" not in str(f.to_dict())
        assert "private-value" not in str(f.to_dict())


def test_lexical_context_and_boundaries(tmp_path: Path, rules: tuple[Rule, ...]) -> None:
    sample = tmp_path / "x.js"
    sample.write_text('const url = "http://127.0.0.1"; crypto.createHash("md5"); // createHash("sha1")\n'
                      '/* ignored */ crypto.createHash("sha1");\n'
                      'const more = ' + chr(96) + 'something\ncrypto.createHash("md5")\n' + chr(96) + ';\n'
                      + " " * 15 + "x" * 8185 + '; crypto.createHash("md5");\n', encoding="utf-8")
    assert [f.line for f in scan_code(sample, "x.js", rules)] == [1, 2, 6]
    sample = tmp_path / "src.rb"
    sample.write_text("=begin\nOpenSSL::PKey::RSA.new(2048)\n=end\nOpenSSL::PKey::RSA.new(2048)", encoding="utf-8")
    assert [f.line for f in scan_code(sample, "src.rb", rules)] == [4]


def test_binary_encoding_and_extensions(tmp_path: Path, rules: tuple[Rule, ...]) -> None:
    path = tmp_path / "x.py"
    path.write_bytes(b"hashlib.md5(x)\n\x00")
    assert scan_code(path, path.name, rules) == []
    path.write_bytes(b"\xef\xbb\xbfhashlib.md5(x) # \xff")
    assert scan_code(path, path.name, rules)[0].line == 1
    assert scan_code(tmp_path / "readme.md", "readme.md", rules) == []


def test_in_comments_override(tmp_path: Path, rules: tuple[Rule, ...]) -> None:
    rule = next(r for r in rules if r.id == "PY-MD5")
    path = tmp_path / "x.py"
    path.write_text("# hashlib.md5(data)", encoding="utf-8")
    assert not scan_code(path, path.name, (rule,))
    assert scan_code(path, path.name, (replace(rule, in_comments=True),))


@pytest.mark.parametrize(("field", "value"), [
    ("pattern", "(a+)+"), ("pattern", "(?:ab){2,4}"), ("pattern", "(?=abc)abc"),
    ("pattern", "a{64}b{64}c{64}d{64}e{64}f{64}g{64}h{64}"),
    ("pattern", "(a?b?c?d?e?f?g?h?i?j?k?)x"), ("pattern", "["),
    ("pattern", "x"*1025), ("id", "bad?id"), ("unknown", 1), ("algorithm", ""),
    ("severity", "Urgent"), ("languages", []), ("languages", ["english"]),
    ("key_size", False), ("in_comments", 1), ("references", ["unqualified"]),
])
def test_invalid_rule_names(tmp_path: Path, field: str, value: object) -> None:
    row = dict(id="TEST", pattern="abc", algorithm="Test", category="hash", quantum_risk="none",
               severity="Low", fix="Review.", languages=["python"], references=["https://example.org"])
    row[field] = value
    p = tmp_path / "rule.yml"
    p.write_text(yaml.safe_dump([row]), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid rule"):
        load_rules(p)


@pytest.mark.parametrize("text", ["[", "[]", "[1]", "a" * (512*1024+1)])
def test_invalid_documents(tmp_path: Path, text: str) -> None:
    p = tmp_path / "rules.yml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules(p)
