"""Coordinate local scanners, policy overrides and portable baselines."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event
from typing import Any

import yaml

from .models import Finding, priority
from .risk import RiskContext, assess
from .scanners.cert_scanner import EXTENSIONS as CERT_EXTENSIONS, scan_cert
from .scanners.code_scanner import CODE_EXTENSIONS, load_rules, scan_code
from .scanners.dependency_scanner import MANIFEST_NAMES, scan_dependencies
from .utils import PathPattern, SkippedInput, discover, normalized_path, open_input

POLICY_FIELDS = {"sensitivity", "exposure", "data_lifetime_years"}


@dataclass(slots=True)
class Policy:
    default: RiskContext
    overrides: list[tuple[PathPattern, dict[str, int]]]

    def at(self, path: str) -> RiskContext:
        context = self.default
        for pattern, values in self.overrides:
            if pattern.matches(path):
                context = replace(context, **values)
        return context


def load_policy(directory: Path, cli_values: dict[str, int | None]) -> Policy:
    try:
        with open_input(directory / ".quantumscan.yaml", 65536) as fp:
            raw = fp.read().decode("utf-8-sig")
    except FileNotFoundError:
        raw = ""
    try:
        for event in yaml.parse(raw, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise ValueError("YAML aliases are unsupported in .quantumscan.yaml")
        config: Any = yaml.safe_load(raw)
    except (yaml.YAMLError, RecursionError):
        raise ValueError("invalid YAML in .quantumscan.yaml") from None
    if config is None:
        config = {}
    if not isinstance(config, dict) or config.keys() - (POLICY_FIELDS | {"overrides"}):
        raise ValueError("unknown configuration fields in .quantumscan.yaml")
    values = {k: v for k, v in config.items() if k in POLICY_FIELDS}
    base = RiskContext(**values)
    base = replace(base, **{k: v for k, v in cli_values.items() if v is not None})
    entries = config.get("overrides", [])
    if not isinstance(entries, list):
        raise ValueError("overrides must be a list of path policies")
    overrides = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.keys() - (POLICY_FIELDS | {"path"}):
            raise ValueError("invalid override in .quantumscan.yaml")
        path = entry.get("path")
        if not isinstance(path, str) or not path or path.startswith(("#", "!")) or path.endswith("/"):
            raise ValueError("override requires a file glob in path")
        changes = {k: v for k, v in entry.items() if k in POLICY_FIELDS}
        replace(base, **changes)
        pattern = PathPattern.parse("", path)
        if pattern is None:
            raise ValueError("empty override pattern")
        overrides.append((pattern, changes))
    return Policy(base, overrides)


def parse_kinds(value: str) -> set[str]:
    kinds = {item.strip() for item in value.split(",")}
    if kinds - {"code", "certs", "deps"}:
        raise ValueError("--only accepts a comma-separated list of code,certs,deps")
    return kinds


@dataclass(slots=True)
class ScanStats:
    files_scanned: int = 0


def scan_local(
    root: Path, kinds: set[str], excludes: Iterable[str], omitted: set[Path],
    context: dict[str, int | None], progress: Callable[[int, int], None],
    stats: ScanStats | None = None,
) -> list[Finding]:
    root = normalized_path(root)
    omitted = {normalized_path(path) for path in omitted}
    if stats is None:
        stats = ScanStats()
    stats.files_scanned = 0
    directory = root if root.is_dir() else root.parent
    files = []
    for path, relative in discover(root, excludes, omitted | {directory / ".quantumscan.yaml"}):
        suffix = path.suffix.lower()
        code = "code" in kinds and suffix in CODE_EXTENSIONS
        cert = "certs" in kinds and suffix in CERT_EXTENSIONS
        deps = "deps" in kinds and path.name.lower() in MANIFEST_NAMES
        if code or cert or deps:
            files.append((path, relative, code, cert, deps))
    policy = load_policy(directory, context)
    rules = load_rules() if "code" in kinds else ()
    stop = Event()

    def scan_batch(start: int) -> tuple[int, int, list[Finding]]:
        batch = files[start:start + 32]
        results: list[Finding] = []
        scanned = 0
        for path, name, code, cert, deps in batch:
            if stop.is_set():
                break
            found = []
            try:
                if code:
                    found.extend(scan_code(path, name, rules))
                if cert:
                    found.extend(scan_cert(path, name))
                if deps:
                    found.extend(scan_dependencies(path, name))
            except (FileNotFoundError, SkippedInput):
                continue
            except ValueError as exc:
                raise ValueError(f"{name}: {exc}") from None
            scanned += 1
            if found:
                local = policy.at(name)
                results.extend(assess(f, local) for f in found)
        return len(batch), scanned, results

    total = len(files)
    progress(0, total)
    if total <= 32:
        _, stats.files_scanned, result = scan_batch(0)
        progress(total, total)
        return sorted(result, key=priority)
    workers = min(16, (os.cpu_count() or 2) + 4)
    pool = ThreadPoolExecutor(max_workers=workers)
    pending = set()
    starts = iter(range(0, total, 32))
    results: list[Finding] = []
    completed = 0
    try:
        for _ in range(min(2 * workers, (total + 31) // 32)):
            pending.add(pool.submit(scan_batch, next(starts)))
        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for job in done:
                count, scanned, findings = job.result()
                stats.files_scanned += scanned
                results.extend(findings)
                completed += count
                progress(completed, total)
                start = next(starts, None)
                if start is not None:
                    pending.add(pool.submit(scan_batch, start))
    finally:
        stop.set()
        pool.shutdown(wait=True, cancel_futures=True)
    return sorted(results, key=priority)


def read_baseline(path: Path) -> set[str]:
    with open_input(path, 32 * 1024 * 1024) as fp:
        try:
            obj = json.load(fp)
        except (ValueError, RecursionError):
            raise ValueError("invalid baseline JSON") from None
    if not isinstance(obj, dict) or obj.get("version") != 1:
        raise ValueError("expected a QuantumScan version 1 baseline")
    values = obj.get("fingerprints")
    if not isinstance(values, list) or any(
        not isinstance(v, str) or not re.fullmatch("[0-9a-f]{64}", v) for v in values
    ):
        raise ValueError("invalid fingerprints in baseline")
    return set(values)


def make_baseline(findings: list[Finding]) -> str:
    fingerprints = sorted({f.fingerprint for f in findings})
    return json.dumps({"version": 1, "fingerprints": fingerprints}, indent=2) + "\n"
