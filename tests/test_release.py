from pathlib import Path
import json
import shlex
import tomllib

from typer.testing import CliRunner
import yaml

from quantumscan import __version__
from quantumscan.cli import app

ROOT = Path(__file__).resolve().parents[1]


def test_release_metadata() -> None:
    with (ROOT / "pyproject.toml").open("rb") as stream:
        config = tomllib.load(stream)
    project = config["project"]
    assert project["version"] == __version__ == "0.1.0"
    assert project["license"] == "MIT"
    assert (ROOT / project["readme"]).is_file()
    assert (ROOT / "LICENSE").is_file() and (ROOT / ".gitignore").is_file()
    assert project["description"] and project["authors"][0]["name"] and project["keywords"]
    assert project["urls"] and all(url.startswith("https://") for url in project["urls"].values())
    assert project["optional-dependencies"]["dev"]
    assert {
        "Development Status :: 3 - Alpha", "Environment :: Console",
        "Intended Audience :: Developers", "Topic :: Security :: Cryptography",
        "Programming Language :: Python :: 3.11", "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    } <= set(project["classifiers"])
    patterns = config["tool"]["setuptools"]["package-data"]["quantumscan"]
    package = ROOT / "src" / "quantumscan"
    packaged = {path.relative_to(package).as_posix() for p in patterns for path in package.glob(p)}
    assert {"rules/crypto_rules.yaml", "report/templates/report.html.j2"} <= packaged


def test_sarif_workflow(tmp_path, monkeypatch) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/quantumscan-sarif.yml").read_text("utf-8"))
    events = workflow["on"]
    assert events["push"]["branches"] == ["main"] and "pull_request" in events
    assert events["schedule"] == [{"cron": "17 7 * * 1"}]
    assert workflow["permissions"] == {"contents": "read", "security-events": "write"}
    steps = workflow["jobs"]["scan"]["steps"]
    checkout, python, install, scan, upload = steps
    assert checkout["uses"] == "actions/checkout@v4"
    assert python["uses"] == "actions/setup-python@v5" and python["with"]["python-version"] == "3.11"
    assert install["run"] == "python -m pip install ."
    command = scan["run"].replace("\\\n", " ").split("quantumscan scan ", 1)[1].split(" || status=$?", 1)[0]
    args = shlex.split(command)
    assert args[:5] == [".", "--format", "sarif", "-o", "quantumscan.sarif"]
    assert 'if (( status > 1 )); then exit "$status"; fi' in scan["run"]
    monkeypatch.chdir(tmp_path)
    paths = ["examples/vulnerable_demo_app/legacy.py", "src/package/module.py",
             "tests/fixtures/example.py", "tests/test_example.py", "scripts/example.py",
             "examples/other/example.py", "root.py"]
    for name in paths:
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((ROOT / "examples/vulnerable_demo_app/legacy.py").read_bytes())
    result = CliRunner().invoke(app, ["scan", *args])
    assert result.exit_code == 0, result.output
    findings = json.loads(Path("quantumscan.sarif").read_text("utf-8"))["runs"][0]["results"]
    assert {f["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for f in findings} == set(paths[:2])
    assert upload["uses"] == "github/codeql-action/upload-sarif@v4"
    assert upload["if"] == "always()"
    assert upload["with"] == {"sarif_file": "quantumscan.sarif", "category": "quantumscan"}
