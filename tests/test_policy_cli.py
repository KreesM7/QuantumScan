import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from quantumscan.cli import app
from quantumscan.inventory import ScanStats, load_policy, read_baseline, scan_local
from quantumscan.models import Finding
from quantumscan.risk import RiskContext, assess
from quantumscan.utils import MAX_FILE_SIZE, SkippedInput, discover, open_input

runner = CliRunner()
DEMO = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_demo_app"
RSA = Finding("TEST", "key.py", 1, "call(  5 )", "RSA", "encryption", "shor", 4, "Migrate.")


@pytest.mark.parametrize(("weight", "s", "e", "severity"), [
    (1, 1, 1, "Low"), (3, 2, 2, "Medium"), (3, 2, 5, "High"), (4, 3, 5, "Critical"),
    (5, 5, 5, "Critical"), (0, 5, 5, "Info"),
])
def test_thresholds(weight: int, s: int, e: int, severity: str) -> None:
    result = assess(replace(RSA, algorithm_risk=weight), RiskContext(s, e))
    assert (result.score, result.severity) == (weight*s*e, severity)


@pytest.mark.parametrize("algorithm", ["MD5", "DES", "RC4"])
def test_classically_broken(algorithm: str) -> None:
    assert assess(replace(RSA, algorithm=algorithm), RiskContext(1, 1)).severity == "Critical"


@pytest.mark.parametrize(("category", "years", "severity"), [
    ("key-exchange", 10, "High"), ("encryption", 10, "High"), ("encryption", 9, "Medium"),
    ("signature", 100, "Medium"), ("public-key", 100, "Medium"),
])
def test_hndl(category: str, years: int, severity: str) -> None:
    f = assess(replace(RSA, category=category), RiskContext(2, 2, years))
    assert (f.score, f.severity) == (16, severity)


def test_risk_bounds_and_fingerprints() -> None:
    for context in [(False, 1, 0), (1, 6, 0), (3, 3, -1)]:
        with pytest.raises(ValueError):
            RiskContext(*context)
    with pytest.raises(ValueError):
        assess(replace(RSA, algorithm_risk=6), RiskContext())
    assert RSA.fingerprint == replace(RSA, snippet="call( 5 )", line=99).fingerprint
    assert RSA.fingerprint != replace(RSA, path="another.py").fingerprint
    assert RSA.fingerprint != replace(RSA, snippet="call( 6 )").fingerprint


def test_override_order_and_defaults(tmp_path: Path) -> None:
    (tmp_path / ".quantumscan.yaml").write_text(
        "sensitivity: 1\nexposure: 5\noverrides:\n  - path: src/**/key.py\n"
        "    exposure: 2\n  - path: src/nested/*\n    data_lifetime_years: 15\n", encoding="utf-8")
    policy = load_policy(tmp_path, {"sensitivity": 4})
    assert policy.at("key.py") == RiskContext(4, 5, 0)
    assert policy.at("src/nested/key.py") == RiskContext(4, 2, 15)
    assert policy.at("src/key.py") == RiskContext(4, 2, 0)


@pytest.mark.parametrize("content", ["[", "unknown: 1", "overrides: 42", "overrides: [42]",
                                     "sensitivity: true", "overrides: [{path: ''}]", "a: &a [*a]"])
def test_invalid_config(tmp_path: Path, content: str) -> None:
    (tmp_path / ".quantumscan.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(tmp_path, {})


def test_tree_filters_reinclude_and_nested_ignore(tmp_path: Path) -> None:
    for rel in ("src/use.py", "src/drop.py", "drop.py", "node_modules/file.py", "build/file.py"):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (tmp_path / ".gitignore").write_text("/drop.py\nsrc/*.py\n!src/use.py\n", encoding="utf-8")
    (tmp_path / "src/.gitignore").write_text("extra*\n", encoding="utf-8")
    (tmp_path / "src/extra.py").touch()
    assert [rel for _, rel in discover(tmp_path, [], set()) if rel.endswith(".py")] == ["src/use.py"]
    assert not [rel for _, rel in discover(tmp_path, ["src/"], set()) if rel.endswith(".py")]
    (tmp_path / ".gitignore").write_text("src/**\n!src/use.py\n", encoding="utf-8")
    assert "src/use.py" in {rel for _, rel in discover(tmp_path, [], set())}


def test_size_cap_and_growing_file(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    path.write_bytes(b"abc")
    with open_input(path) as stream:
        with path.open("ab") as writer:
            writer.write(b"late bytes")
        assert stream.read() == b"abc"
    with path.open("wb") as writer:
        writer.truncate(MAX_FILE_SIZE + 1)
    assert not list(discover(tmp_path, [], set()))
    with pytest.raises(SkippedInput):
        with open_input(path):
            pass


def test_symlinks_outside(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    other = outside / "contents.py"
    other.write_text("private contents", encoding="utf-8")
    link = root / "inside.py"
    try:
        link.symlink_to(other)
    except OSError:
        if os.name != "nt":
            raise
        # Junctions exercise reparse-point handling on Windows without Developer Mode.
        junction = root / "linked-directory"
        env = dict(os.environ, QS_TEST_JUNCTION=str(junction), QS_TEST_TARGET=str(outside))
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "New-Item -ItemType Junction -Path $env:QS_TEST_JUNCTION "
                        "-Target $env:QS_TEST_TARGET -ErrorAction Stop | Out-Null"],
                       check=True, env=env)
        link = junction / other.name
    assert list(discover(root, [], set())) == []
    with pytest.raises((SkippedInput, OSError)):
        with open_input(link):
            pass


def test_threaded_scan_reports_progress(tmp_path: Path) -> None:
    for i in range(105):
        (tmp_path / f"file_{i}.py").write_text("value = 42\n", encoding="utf-8")
    samples = []
    stats = ScanStats()
    assert not scan_local(tmp_path, {"code"}, [], set(), {}, lambda n, t: samples.append((n, t)), stats)
    assert stats.files_scanned == 105
    assert samples[0] == (0, 105) and samples[-1] == (105, 105)
    assert len(samples) > 2


@pytest.mark.skipif(os.name != "nt", reason="requires Windows short file names")
def test_short_path_scans_same_files_as_long_path(tmp_path: Path) -> None:
    import ctypes
    from ctypes import wintypes

    root = tmp_path / "Directory with a long name"
    root.mkdir()
    (root / "legacy.py").write_bytes((DEMO / "legacy.py").read_bytes())
    output = root / "Previous Report.py"
    output.write_bytes((DEMO / "legacy.py").read_bytes())
    short_name = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    short_name.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    short_name.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    length = short_name(str(root), buf, len(buf))
    if not length or Path(buf.value) == root:
        pytest.skip("this volume does not supply an 8.3 alias")
    assert length < len(buf)
    reports = []
    for scan_root in (Path(buf.value), root):
        result = runner.invoke(app, ["scan", str(scan_root), "--format", "json", "-o", str(output)])
        assert result.exit_code == 0, result.output
        reports.append(json.loads(output.read_text("utf-8")))
    assert reports[0] == reports[1]
    assert reports[0]["summary"]["files_scanned"] == 1
    assert {f["rule_id"] for f in reports[0]["findings"]} == {"PY-MD5", "PY-SHA1"}


def test_spaces_and_excluded_parent_names(tmp_path: Path) -> None:
    root = tmp_path / "build/dist/node_modules/tests/Project with spaces"
    (root / "build").mkdir(parents=True)
    for path in (root / "legacy.py", root / "build/legacy.py"):
        path.write_bytes((DEMO / "legacy.py").read_bytes())
    result = runner.invoke(app, ["scan", str(root), "--format", "json", "--exclude", "tests/"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["summary"]["files_scanned"] == 1
    assert [f["path"] for f in data["findings"]] == ["legacy.py", "legacy.py"]


@pytest.mark.parametrize("contents, scanned, warning", [
    (None, 0, False), ("notes.txt", 0, True), ("clean.py", 1, False),
])
def test_zero_file_warning(tmp_path: Path, contents: str | None, scanned: int, warning: bool) -> None:
    if contents:
        (tmp_path / contents).touch()
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--quiet"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["summary"]["files_scanned"] == scanned and data["findings"] == []
    assert len(result.stderr.splitlines()) == int(warning)
    if warning:
        assert "no files were scanned" in result.stderr


def test_rejected_file_does_not_count_as_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "input.py").touch()

    def reject(*args):
        raise SkippedInput("redirected input")

    monkeypatch.setattr("quantumscan.inventory.scan_code", reject)
    result = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["summary"]["files_scanned"] == 0
    assert "no files were scanned" in result.stderr


def test_demo_and_gate() -> None:
    demo = runner.invoke(app, ["scan", str(DEMO), "--format", "json", "--fail-on", "high"])
    assert demo.exit_code == 1, demo.output
    items = json.loads(demo.stdout)["findings"]
    assert len({f["rule_id"] for f in items}) >= 15
    assert {"certificate", "algorithm", "library"} <= {f["asset_type"] for f in items}
    clean = runner.invoke(app, ["--no-color", "scan", str(DEMO / "migrated"), "--format", "json",
                                "--fail-on", "low"])
    assert clean.exit_code == 0, clean.output
    assert json.loads(clean.stdout)["findings"] == []


def test_baseline_lifecycle(tmp_path: Path) -> None:
    src, base = tmp_path / "app.py", tmp_path / "baseline.json"
    src.write_text("a = hashlib.md5(b'example')\n", encoding="utf-8")
    saved = runner.invoke(app, ["baseline", "create", str(tmp_path), "-o", str(base), "--quiet"])
    assert saved.exit_code == 0, saved.output
    assert len(read_baseline(base)) == 1
    src.write_text("\n\n  a = hashlib.md5(b'example')\n", encoding="utf-8")
    args = ["scan", str(tmp_path), "--baseline", str(base), "--fail-on", "low", "--format", "json"]
    known = runner.invoke(app, args)
    assert known.exit_code == 0, known.output
    with src.open("a", encoding="utf-8") as out:
        out.write("b = hashlib.md5(b'another')\n")
    changed = runner.invoke(app, args)
    assert changed.exit_code == 1, changed.output
    assert len(json.loads(changed.stdout)["findings"]) == 1


@pytest.mark.parametrize("flags", [["--only", "images"], ["--sensitivity", "0"],
                                   ["--format", "docx"], ["--fail-on", "invalid"]])
def test_usage_exit(tmp_path: Path, flags: list[str]) -> None:
    assert runner.invoke(app, ["scan", str(tmp_path), *flags]).exit_code == 2


def test_runtime_error_and_verbose(tmp_path: Path) -> None:
    for verbose in (False, True):
        args = ["scan", str(tmp_path / "missing")] + (["--verbose"] if verbose else [])
        result = runner.invoke(app, args)
        assert result.exit_code == 2
        assert ("Traceback" in result.output) == verbose


def test_relative_path_certificate_and_rules_commands() -> None:
    result = runner.invoke(app, ["certs", str(DEMO), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert {f["path"] for f in json.loads(result.stdout)["findings"]} == {"public-demo.crt"}
    assert runner.invoke(app, ["rules", "validate"]).exit_code == 0
    assert runner.invoke(app, ["rules", "list"]).exit_code == 0
    assert runner.invoke(app, ["version"]).exit_code == 0


def test_private_endpoint_exit() -> None:
    result = runner.invoke(app, ["tls", "127.0.0.1:443"])
    assert result.exit_code == 2 and "--allow-private" in result.output


@pytest.mark.parametrize(("threshold", "expected"), [
    ("low", 1), ("medium", 1), ("high", 0), ("critical", 0),
])
def test_gate_matrix(tmp_path: Path, threshold: str, expected: int) -> None:
    source = tmp_path / "label.py"
    source.write_text("key = RSA.generate(2048)\n", encoding="utf-8")
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["scan", str(source), "--sensitivity", "2", "--exposure", "2",
                                 "--fail-on", threshold, "--format", "json", "-o", str(out)])
    assert result.exit_code == expected and json.loads(out.read_text("utf-8"))["summary"]["Medium"] == 1


def test_console_and_interruption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = runner.invoke(app, ["scan", str(DEMO), "--no-color"])
    assert result.exit_code == 0 and "Migration priorities" in result.stdout and "Findings" in result.stdout
    def interrupt(*args: object) -> None:
        raise KeyboardInterrupt()
    monkeypatch.setattr("quantumscan.cli.scan_local", interrupt)
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 130 and "interrupted" in result.output
