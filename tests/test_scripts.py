import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import bulk_scan as bulk
from scripts import fp_sample as fp
from scripts import study

DEMO = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_demo_app"


def local_repo(root: Path, name: str, source: Path | None = None) -> Path:
    repo = root / name
    repo.mkdir(parents=True)
    if source is None:
        (repo / "sample.py").write_text("print('clean')\n", encoding="utf-8")
    else:
        shutil.copytree(source, repo, dirs_exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    git = ["git", "-c", "core.hooksPath=" + str(root / "empty-hooks"),
           "-c", "user.name=Test Author", "-c", "user.email=unit@example.invalid",
           "-c", "commit.gpgsign=false"]
    for command in (["init", "-q"], ["add", "--", "."], ["commit", "-qm", "Synthetic fixture"]):
        subprocess.run(git + command, env=env, cwd=repo, check=True, capture_output=True)
    return repo


def inputs(root: Path, repos: list[Path]) -> Path:
    f = root / "repos.txt"
    f.write_text("\n".join(r.as_uri() for r in repos) + "\n", encoding="utf-8")
    return f


def obs(key: str, pairs: list[tuple[str, str]]) -> dict:
    findings = [{"rule_id": r, "severity": "High", "path": p, "snippet": "hidden-canary",
                 "algorithm": "RSA", "details": {"url": "https://owner-canary.invalid"}}
                for r, p in pairs]
    return study.anonymous(key, {"Python"}, {"findings": findings})


def save_labels(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fp.FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def sheet(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def test_urls_and_line_numbers(tmp_path: Path) -> None:
    f = tmp_path / "repos.txt"
    f.write_text("# cohort\n\nhttps://github.com/Org-One/Repo.git/\nhttps://github.com/org-one/repo\n"
                 "https://github.com/o/another.repo/\n", encoding="utf-8")
    assert bulk.read_urls(f) == ["https://github.com/org-one/repo", "https://github.com/o/another.repo"]
    with f.open("a", encoding="utf-8") as s:
        s.write("https://elsewhere.invalid/team/app\nssh://example.invalid/a/b\n"
                "https://github.com/ok/../\nhttps://github.com/user/app?q=1\nfile:///nope\n"
                "https://user@github.com/o/r\nhttps://github.com/o/r/tree/main\n")
    with pytest.raises(ValueError, match=r"6, 7, 8, 9, 10, 11, 12$"):
        bulk.read_urls(f)
    f.write_text("#\n" * 100 + "https://github.com/o/r\n", encoding="utf-8")
    with pytest.raises(ValueError, match="101"):
        bulk.read_urls(f)


@pytest.mark.parametrize(("path", "group"), [
    ("src/contest/fixtures.py", "production"), ("src/mockery/main.py", "production"),
    (r"src\TeStDaTa\public.py", "test_or_vendor"), ("root/third_party/c.go", "test_or_vendor"),
    ("examples/usage.js", "test_or_vendor"), ("src/lib/cert.pem", "production"),
])
def test_path_class(path: str, group: str) -> None:
    assert study.path_class(path) == group


def test_aggregate_from_jsonl(tmp_path: Path) -> None:
    rows = [obs("a"*12, [("PY-RSA-KEY", "a.py"), ("PY-RSA-KEY", "b.py"), ("PY-EC", "c.py"),
                          ("SEC-PRIVATE-KEY", "Tests/marker.py")]),
            obs("b"*12, [("PY-EC", "a.py"), ("PY-MD5", "doc/old.py")]), obs("c"*12, [])]
    path = tmp_path / "per_repo.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    report = study.aggregate([json.loads(line) for line in path.read_text("utf-8").splitlines()],
                             1, 2, "2026-12-04", "0.1.0")
    assert report["repos"] == {"scanned": 3, "failed": 1, "skipped": 2}
    assert report["N"] == 3 and report["production_per_repo"] == {"median": 1, "p90": 3}
    assert [report["counts"][g]["High"] for g in ("all", *study.CLASSES)] == [6, 4, 2]
    assert report["algorithms"]["RSA"] == {"High": 2} and report["languages"] == {"Python": 3}
    assert report["prevalence"]["RSA"] == {"repos": 1, "percent": pytest.approx(100/3)}
    assert report["prevalence"]["RSA or ECC"]["repos"] == 2
    assert report["prevalence"]["Weak hashes"]["repos"] == 0
    assert report["prevalence"]["Private-key marker"]["repos"] == 0
    assert report["prevalence"][study.FIXTURE_MARKER]["repos"] == 1
    assert [r["rule"] for r in report["top_rules"]] == ["PY-EC", "PY-RSA-KEY"]
    assert study.NOTICE in study.aggregate_markdown(report)
    rows[0]["languages"].append("owner-canary")
    with pytest.raises(ValueError):
        study.aggregate(rows, 0, 0, "2026-12-04", "0.1.0")


@pytest.mark.parametrize("mode", ["success", "failure", "scan timeout", "clone timeout", "oversize"])
def test_clone_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    repo = local_repo(tmp_path, "offline-source")
    actual = bulk.bounded
    workspaces = []
    def execute(args, cwd, timeout, env=None):
        if env is not None:
            workspaces.append(cwd)
            assert args[-2] == repo.as_uri() and env["GIT_ALLOW_PROTOCOL"] == "file"
            assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_CONFIG_GLOBAL"] == os.devnull
            assert {"--depth", "--single-branch", "--no-tags", "--filter=blob:limit=2m", "core.symlinks=false"} <= set(args)
            assert timeout == 180
        else:
            assert (cwd / "tree/.git").is_dir()
            assert timeout == 300
        if (env is not None and mode == "clone timeout") or (env is None and mode == "scan timeout"):
            return actual([sys.executable, "-I", "-c", "import time; time.sleep(10)"], cwd, .1)
        if env is None and mode == "failure":
            return 2
        return actual(args, cwd, timeout, env)
    monkeypatch.setattr(bulk, "bounded", execute)
    if mode == "oversize":
        monkeypatch.setattr(bulk, "LIMIT_BYTES", 1)
    if "timeout" in mode:
        with pytest.raises(subprocess.TimeoutExpired):
            bulk.scan_one(repo.as_uri(), "a"*12, bulk.cli_path(), True)
    elif mode == "failure":
        with pytest.raises(ValueError, match="scanner failed"):
            bulk.scan_one(repo.as_uri(), "a"*12, bulk.cli_path(), True)
    else:
        record = bulk.scan_one(repo.as_uri(), "a"*12, bulk.cli_path(), True)
        assert (record is None) == (mode == "oversize")
    assert len(workspaces) == 1 and not workspaces[0].exists() and repo.is_dir()


def test_never_uses_file_transport_for_https(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def intercept(args, cwd, timeout, env):
        assert env["GIT_ALLOW_PROTOCOL"] == "https" and "protocol.file.allow=never" in args
        assert any(a.startswith("core.hooksPath=") and not list(Path(a.split("=", 1)[1]).iterdir()) for a in args)
        return 1
    monkeypatch.setattr(bulk, "bounded", intercept)
    with pytest.raises(ValueError, match="clone failed"):
        bulk.scan_one("https://github.com/owner-canary/source-canary", "a"*12, bulk.cli_path(), True)


def test_stop_after_three_consecutive_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    f = inputs(tmp_path, [tmp_path / f"absent-{i}" for i in range(5)])
    delays = []
    monkeypatch.setattr(bulk, "sleep", delays.append)
    out = tmp_path / "out"
    args = [str(f), "--allow-file-urls", "--workdir", str(out)]
    assert bulk.main(args) == 1 and delays == [2, 2]
    assert "3 consecutive failures" in capsys.readouterr().err
    assert study.get_json(out / "aggregate.json")["repos"] == {"scanned": 0, "failed": 3, "skipped": 0}
    assert len(study.get_json(out / "state.json")["outcomes"]) == 3


def test_sample_stratification_and_precision(tmp_path: Path, capsys) -> None:
    cases = [(rule, f"src/{n}.py") for rule in ("PY-MD5", "PY-EC", "PY-RSA-KEY") for n in range(16)]
    cases.extend([("PY-MD5", "tests/unused.py"), ("PY-X25519", "tests/client.py")])
    records = [obs("a"*12, cases)]
    drawn = fp.draw(records, 100, 1337, 8)
    assert drawn == fp.draw(records, 100, 1337, 8)
    assert drawn != fp.draw(records, 100, 17, 8)
    assert len({r["rule_id"] for r in fp.draw(records, 3, 1337, 8)}) == 3
    assert len(drawn) == 25 and all(r["path_class"] == "production" for r in drawn[:-1])
    assert drawn[-1]["path_class"] == "test_or_vendor"
    for rule in ("PY-MD5", "PY-EC", "PY-RSA-KEY"):
        group = [r for r in drawn if r["rule_id"] == rule]
        for i, row in enumerate(group):
            row["label"] = "TP" if i < (3 if rule == "PY-MD5" else 8) else "FP"
    drawn[-1]["label"] = "TEST_FIXTURE"
    csv_path = tmp_path / "labels.csv"
    save_labels(csv_path, drawn)
    args = ["score", "--workdir", str(tmp_path)]
    assert fp.main(args) == 0
    measured = study.get_json(tmp_path / "precision.json")
    assert (measured["tp"], measured["fp"], measured["test_fixture"]) == (19, 5, 1)
    assert measured["fixtures_as_tp"] == 20/25
    assert measured["precision"] == measured["fixtures_excluded"] == pytest.approx(19/24)
    assert measured["tune"] == ["PY-MD5"]
    assert measured["per_rule"]["PY-MD5"]["n"] == 8
    assert measured["per_rule"]["PY-X25519"]["precision"] is None
    drawn[0]["label"], drawn[2]["label"] = "", "WRONG"
    save_labels(csv_path, drawn)
    assert fp.main(args) == 2 and "line(s) 2, 4" in capsys.readouterr().err
    csv_path.write_text(",".join(fp.FIELDS) + '\n"unterminated\n', encoding="utf-8")
    assert fp.main(args) == 2 and "line 2" in capsys.readouterr().err


def test_zero_file_repo_excluded_from_aggregate(tmp_path: Path) -> None:
    source = tmp_path / "input"
    source.mkdir()
    (source / "README.md").write_text("Documentation only.", encoding="utf-8")
    repo = local_repo(tmp_path, "docs-only", source)
    args = [str(inputs(tmp_path, [repo])), "--allow-file-urls", "--workdir", str(tmp_path / "out")]
    assert bulk.main(args) == 0
    out = tmp_path / "out"
    aggregate = study.get_json(out / "aggregate.json")
    assert aggregate["repos"] == {"scanned": 0, "failed": 0, "skipped": 1} and aggregate["N"] == 0
    assert (out / "per_repo.jsonl").read_bytes() == b""
    state = study.get_json(out / "state.json")
    del state["schema"]
    study.put_json(out / "state.json", state)
    assert bulk.main([*args, "--resume"]) == 2


def test_offline_study_end_to_end_and_resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    owner = tmp_path / "private-owner-canary"
    repos = [local_repo(owner, "private-vulnerable-canary", DEMO),
             local_repo(owner, "private-clean-canary", DEMO / "migrated")]
    url_file = inputs(tmp_path, repos)
    out = tmp_path / "out"
    args = [str(url_file), "--allow-file-urls", "--workdir", str(out)]
    real = bulk.scan_one
    visited = []
    def audit(url, key, cli, allow_file):
        assert url.startswith("file:///") and allow_file
        visited.append(url)
        return real(url, key, cli, allow_file)
    monkeypatch.setattr(bulk, "scan_one", audit)
    assert bulk.main(args + ["--limit", "1"]) == 0
    assert bulk.main(args + ["--resume"]) == 0
    assert bulk.main(args + ["--resume"]) == 0
    assert visited == [p.as_uri() for p in repos]
    aggregate = study.get_json(out / "aggregate.json")
    assert aggregate["N"] == 2 and aggregate["counts"]["all"]["total"] == 20
    assert aggregate["production_per_repo"] == {"median": 10.0, "p90": 20}
    state = study.get_json(out / "state.json")
    observations = [json.loads(line) for line in (out / "per_repo.jsonl").read_text("utf-8").splitlines()]
    assert observations[0]["key"] == hashlib.sha256((repos[0].as_uri()+state["salt"]).encode()).hexdigest()[:12]
    assert {r["source"] for r in observations[0]["findings"]} == {"code", "cert", "dep"}
    assert observations[1]["findings"] == []
    assert fp.main(["sample", "--workdir", str(out)]) == 0
    labels = sheet(out / "labels.csv")
    assert len(labels) == 20 and all(row["label"] == "" for row in labels)
    for row in labels:
        row["label"] = "TP"
    save_labels(out / "labels.csv", labels)
    assert fp.main(["score", "--workdir", str(out)]) == 0
    result = study.get_json(out / "precision.json")
    assert result["sample_size"] == 20 and result["precision"] == 1 and result["tune"] == []
    for artifact in out.iterdir():
        text = artifact.read_text("utf-8").lower()
        for forbidden in ("github.com", "http", "/", "\\", owner.name, *(r.name for r in repos),
                          "legacy.py", "hidden-canary", "-----begin"):
            assert forbidden not in text
        if artifact.name != "state.json":
            assert state["salt"] not in text
