"""Bounded source-text inventory. Scanned files are never imported."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from re import _constants as rx, _parser as parser
from typing import Any

import yaml

from quantumscan.models import Finding
from quantumscan.utils import open_input

LANGUAGES = {
    ".py": "python", ".js": "javascript", ".ts": "typescript", ".java": "java",
    ".go": "go", ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".rb": "ruby",
    ".php": "php", ".yaml": "yaml", ".yml": "yaml", ".json": "json",
    ".conf": "conf", ".properties": "properties", ".tf": "terraform",
}
CODE_EXTENSIONS = frozenset(LANGUAGES)
_PROTOCOLS = {"protocol", "tls-configuration"}
_WINDOW = 8192
_OVERLAP = 512
_RISK = {"Low": 2, "Medium": 3, "High": 4, "Critical": 5}
_PUNCT = re.compile(r" ?([().,:=]) ?")
_KEY_SIZES = re.compile(
    r"""(?ix)(?:\b(?:key_size|modulusLength|rsa_keygen_bits)['"]?[:=]|"""
    r"""\b(?:RSA|DSA)\.(?:generate|Create)\(|\bRSA_generate_key\(|"""
    r"""\brsa\.GenerateKey\([\w.]{1,64},|\bopenssl\ genrsa\ |"""
    r"""(?:^|\ )-b\ )([1-9][0-9]{2,4})(?=[\s,;)}\]"']|$)"""
)
_SYNTAX = re.compile(r"""['"`/#;!]""")
_QUOTES = re.compile(r"""['"`]""")
_RULE_FIELDS = {
    "id", "pattern", "algorithm", "category", "quantum_risk", "severity",
    "fix", "languages", "key_size", "references", "prefilter", "in_comments",
}


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    algorithm: str
    category: str
    quantum_risk: str
    severity: str
    fix: str
    languages: tuple[str, ...]
    references: tuple[str, ...]
    prefilter: tuple[str, ...]
    key_size: int | None = None
    in_comments: bool = False


def _complexity(nodes: Iterable[tuple[Any, Any]]) -> int:
    """Bound regex backtracking paths. No unbounded repeats or lookarounds."""
    paths = 1
    for op, arg in nodes:
        if op is rx.BRANCH:
            paths *= sum(_complexity(branch) for branch in arg[1])
        elif op is rx.SUBPATTERN:
            paths *= _complexity(arg[3])
        elif op in (rx.MAX_REPEAT, rx.MIN_REPEAT):
            lower, upper, children = arg
            if upper == 1:
                paths *= _complexity(children) + 1 - lower
            elif upper > 64 or len(children) != 1 or children[0][0] not in (
                rx.LITERAL, rx.IN, rx.CATEGORY, rx.NOT_LITERAL,
            ):
                raise ValueError("repeats must be bounded single characters (maximum 64)")
            else:
                paths *= 1 + upper - lower
        elif op not in (rx.LITERAL, rx.IN, rx.CATEGORY, rx.NOT_LITERAL, rx.AT):
            raise ValueError(f"unsupported regex operation {op}")
        if paths > 512:
            raise ValueError("regex exceeds the backtracking budget")
    return paths


def _strings(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ValueError(f"{name} must be a nonempty list of strings")
    return tuple(value)


def _rule(row: Mapping[str, Any]) -> Rule:
    extra = set(row) - _RULE_FIELDS
    if extra:
        raise ValueError(f"unknown field {next(iter(extra))}")
    for field in ("id", "pattern", "algorithm", "category", "quantum_risk", "severity", "fix"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            raise ValueError(f"{field} must be a nonempty string")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,79}", row["id"]):
        raise ValueError("invalid id")
    if row["severity"] not in _RISK or row["quantum_risk"] not in {
        "shor", "grover", "classical", "none",
    }:
        raise ValueError("invalid severity or quantum_risk")
    languages = _strings(row.get("languages"), "languages")
    if set(languages) - {*LANGUAGES.values(), "*"}:
        raise ValueError("unsupported language")
    references = _strings(row.get("references"), "references")
    if any(not ref.startswith("https://") for ref in references):
        raise ValueError("references must be HTTPS URLs")
    bits = row.get("key_size")
    if bits is not None and (type(bits) is not int or not 1 <= bits <= 65536):
        raise ValueError("key_size must be a positive integer up to 65536")
    comment = row.get("in_comments", False)
    if type(comment) is not bool:
        raise ValueError("in_comments must be boolean")
    source = row["pattern"]
    if len(source) > 1024:
        raise ValueError("regex exceeds 1024 characters")
    tree = parser.parse(source, re.ASCII | re.IGNORECASE)
    minimum, maximum = tree.getwidth()
    if minimum < 1 or maximum >= _OVERLAP:
        raise ValueError("regex match width must be between 1 and 511 characters")
    _complexity(tree)
    hints = _strings(row["prefilter"], "prefilter") if "prefilter" in row else ()
    return Rule(row["id"], re.compile(source, re.ASCII | re.IGNORECASE), row["algorithm"],
                row["category"], row["quantum_risk"], row["severity"], row["fix"],
                languages, references, tuple(s.lower() for s in hints), bits, comment)


def load_rules(path: Path | None = None) -> tuple[Rule, ...]:
    item = path if path is not None else files("quantumscan").joinpath("rules/crypto_rules.yaml")
    with item.open("rb") as stream:
        content = stream.read(512 * 1024 + 1)
    if len(content) > 512 * 1024:
        raise ValueError("rule file exceeds 512 KiB")
    try:
        rows = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise ValueError(f"invalid rules YAML{where}") from None
    if not isinstance(rows, list) or not 1 <= len(rows) <= 512:
        raise ValueError("rules must be a list of 1 to 512 entries")
    result: list[Rule] = []
    seen: set[str] = set()
    for index, row in enumerate(rows, 1):
        label = row.get("id", f"#{index}") if isinstance(row, dict) else f"#{index}"
        try:
            if not isinstance(row, dict):
                raise ValueError("entry must be a mapping")
            rule = _rule(row)
            if rule.id in seen:
                raise ValueError("duplicate id")
        except (ValueError, re.error, RecursionError, OverflowError) as exc:
            raise ValueError(f"invalid rule {label}: {exc}") from exc
        result.append(rule)
        seen.add(rule.id)
    return tuple(result)


@dataclass
class _Lexer:
    language: str
    block_end: str = ""

    def strip_comments(self, line: str) -> str:
        lang = self.language
        if lang == "ruby" and line.startswith("=begin"):
            self.block_end = "=end"
        if self.block_end == "=end":
            if line.startswith("=end"):
                self.block_end = ""
            return ""
        slash = lang in {"javascript", "typescript", "java", "go", "c", "cpp",
                         "csharp", "php", "terraform"}
        hash_comment = lang in {"python", "ruby", "php", "yaml", "conf", "properties", "terraform"}
        out: list[str] = []
        pos = 0
        first_content = len(line) - len(line.lstrip())
        while pos < len(line):
            if self.block_end:
                end = line.find(self.block_end, pos)
                if end < 0:
                    break
                pos = end + len(self.block_end)
                self.block_end = ""
                out.append(" ")
                continue
            token = _SYNTAX.search(line, pos)
            if not token:
                out.append(line[pos:])
                break
            start = token.start()
            out.append(line[pos:start])
            char = line[start]
            if (char == "#" and hash_comment) or (slash and line.startswith("//", start)):
                break
            if char in ";!" and lang in {"properties", "conf"} and start == first_content:
                break
            if slash and line.startswith("/*", start):
                self.block_end = "*/"
                pos = start + 2
            elif char in "'\"" and lang == "python" and line.startswith(char * 3, start):
                self.block_end = char * 3
                pos = start + 3
            elif char in "'\"`":
                end = _quoted_end(line, start)
                out.append(line[start:end])
                if char == "`" and not _has_closing_quote(line, start, end):
                    self.block_end = char
                pos = end
            else:
                out.append(char)
                pos = start + 1
        return "".join(out)


def _quoted_end(text: str, start: int) -> int:
    quote = text[start]
    pos = start + 1
    while True:
        end = text.find(quote, pos)
        if end < 0:
            return len(text)
        slash = end
        while slash > start and text[slash - 1] == "\\":
            slash -= 1
        if (end - slash) % 2 == 0:
            return end + 1
        pos = end + 1


def _has_closing_quote(text: str, start: int, end: int) -> bool:
    if end <= start + 1 or text[end - 1] != text[start]:
        return False
    pos = end - 1
    while pos > start and text[pos - 1] == "\\":
        pos -= 1
    return (end - 1 - pos) % 2 == 0


def _string_mask(text: str) -> bytearray:
    mask = bytearray(len(text))
    pos = 0
    while token := _QUOTES.search(text, pos):
        start = token.start()
        pos = _quoted_end(text, start)
        mask[start + 1:pos] = b"\x01" * (pos - start - 1)
    return mask


def _compact(text: str) -> str:
    return _PUNCT.sub(r"\1", " ".join(text.split()))


@lru_cache(maxsize=64)
def _select(rules: tuple[Rule, ...], language: str) -> tuple[Rule, ...]:
    return tuple(rule for rule in rules if language in rule.languages or "*" in rule.languages)


def _matches(text: str, rule: Rule) -> Iterator[tuple[int, str]]:
    # Windows overlap by more than the largest permitted match. The extra
    # character at either edge preserves real word, start and end boundaries.
    for offset in range(0, len(text), _WINDOW):
        left = max(0, offset - 1)
        part = text[left:offset + _WINDOW + _OVERLAP]
        for match in rule.pattern.finditer(part):
            start = left + match.start()
            if offset <= start < offset + _WINDOW:
                yield start, match.group()


def _find(line: str, rules: tuple[Rule, ...], relative: str, number: int,
          *, allow_quoted: bool) -> Iterator[Finding]:
    if not line:
        return
    text = _compact(line)
    folded = text.lower()
    mask: bytearray | None = None
    for rule in rules:
        if rule.prefilter and not any(hint in folded for hint in rule.prefilter):
            continue
        for start, matched in _matches(text, rule):
            if not allow_quoted:
                if mask is None:
                    mask = _string_mask(text)
                if mask[start]:
                    continue
            secret = rule.category == "secret"
            bits = rule.key_size
            if bits is None and rule.algorithm in {"RSA", "DSA", "DH"}:
                context = text[start:start + 256].split(";", 1)[0]
                size = _KEY_SIZES.search(context)
                if size:
                    bits = int(size[1])
            snippet = "[REDACTED PRIVATE KEY]" if secret else f"{rule.algorithm} [{rule.id}]"
            if bits and str(bits) not in snippet:
                snippet += f" ({bits} bits)"
            evidence = matched.upper() if secret or "PRIVATE KEY-----" in text.upper() else text
            yield Finding(rule_id=rule.id, path=relative, line=number, snippet=snippet,
                          algorithm=rule.algorithm, category=rule.category,
                          quantum_risk=rule.quantum_risk, algorithm_risk=_RISK[rule.severity],
                          fix=rule.fix, asset_type="protocol" if rule.category in _PROTOCOLS else "algorithm",
                          key_size=bits, evidence_hash=hashlib.sha256(evidence.encode("utf-8")).hexdigest())
            break


@lru_cache(maxsize=64)
def _groups(rules: tuple[Rule, ...], language: str) -> tuple[tuple[Rule, ...], tuple[Rule, ...]]:
    selected = _select(rules, language)
    return (tuple(r for r in selected if r.in_comments),
            tuple(r for r in selected if not r.in_comments))


def scan_code(path: Path, relative: str, rules: tuple[Rule, ...]) -> list[Finding]:
    language = LANGUAGES.get(path.suffix.lower())
    if language is None:
        return []
    raw_rules, code_rules = _groups(rules, language)
    lexer = _Lexer(language)
    findings: list[Finding] = []
    with open_input(path) as stream:
        for number, raw in enumerate(stream, 1):
            if b"\0" in raw:
                return []
            line = raw.decode("utf-8-sig" if number == 1 else "utf-8", errors="replace")
            findings.extend(_find(line, raw_rules, relative, number, allow_quoted=True))
            code = lexer.strip_comments(line)
            findings.extend(_find(code, code_rules, relative, number, allow_quoted=False))
    return findings
