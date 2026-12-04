"""Inventory a supplied repository list and retain anonymous observations."""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import sleep
from urllib.parse import urlsplit
from urllib.request import url2pathname

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import study

LIMIT_BYTES = 300_000_000
CLONE_TIMEOUT = 180
SCAN_TIMEOUT = 300
GITHUB = re.compile(r"https://github\.com/([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?)/([A-Za-z0-9_.-]{1,104})/?")


def read_urls(path: Path, allow_file: bool = False) -> list[str]:
    lines = path.read_text("utf-8-sig").splitlines()
    errors, urls = [], {}
    for number, raw in enumerate(lines, 1):
        value = raw.strip()
        if number > 100:
            errors.append(number)
            continue
        if not value or value.startswith("#"):
            continue
        match = GITHUB.fullmatch(value)
        if match:
            owner, name = match.groups()
            name = name.removesuffix(".git")
            if "--" not in owner and name not in {"", ".", ".."} and len(name) <= 100:
                urls[f"https://github.com/{owner.lower()}/{name.lower()}"] = None
                continue
        if allow_file and value.startswith("file:///") and not value.startswith("file:////"):
            url = urlsplit(value)
            local = Path(url2pathname(url.path))
            if not (url.netloc or url.query or url.fragment) and local.is_absolute() and not local.drive.startswith("\\\\"):
                urls[local.resolve().as_uri()] = None
                continue
        errors.append(number)
    if errors:
        raise ValueError("invalid repository input (maximum 100 lines), line(s) " + ", ".join(map(str, errors)))
    if not urls:
        raise ValueError("the repository list is empty")
    return list(urls)


def inspect_tree(root: Path) -> tuple[int, set[str]]:
    size, langs = 0, set()
    pending = [root]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if entry.name.casefold() == ".git":
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    size += info.st_size
                    if size > LIMIT_BYTES:
                        return size, langs
                    lang = study.LANGUAGES.get(Path(entry.name).suffix.lower())
                    if lang:
                        langs.add(lang)
    return size, langs


def cli_path() -> str:
    local = Path(sysconfig.get_path("scripts")) / ("quantumscan.exe" if os.name == "nt" else "quantumscan")
    path = str(local) if local.is_file() else shutil.which("quantumscan")
    if not path:
        raise ValueError("install the QuantumScan CLI first")
    return path


def bounded(args: list[str], cwd: Path, timeout: float, env: dict | None = None) -> int:
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=os.name != "nt") as process:
        try:
            return process.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.kill()
            process.wait()
            raise


def scan_one(url: str, key: str, cli: str, allow_file: bool) -> dict | None:
    local = allow_file and url.startswith("file:///")
    with tempfile.TemporaryDirectory(prefix="qs-study-") as temp:
        tmp = Path(temp)
        hooks = tmp / "empty"
        hooks.mkdir()
        clone, report = tmp / "tree", tmp / "scan.json"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_ALLOW_PROTOCOL="file" if local else "https", GIT_LFS_SKIP_SMUDGE="1",
                   GIT_TEMPLATE_DIR=str(hooks), GCM_INTERACTIVE="Never")
        git = shutil.which("git")
        if not git:
            raise ValueError("Git is unavailable")
        args = [git, "-c", f"core.hooksPath={hooks}", "-c", "core.symlinks=false",
                "-c", "protocol.file.allow=" + ("always" if local else "never"),
                "-c", "credential.helper=", "clone", "--depth", "1", "--single-branch", "--no-tags",
                "--filter=blob:limit=2m", "--no-recurse-submodules", "--", url, str(clone)]
        if bounded(args, tmp, CLONE_TIMEOUT, env):
            raise ValueError("clone failed")
        size, languages = inspect_tree(clone)
        if size > LIMIT_BYTES:
            return None
        status = bounded([cli, "scan", str(clone), "--format", "json", "-o", str(report), "--quiet"],
                         tmp, SCAN_TIMEOUT)
        if status not in (0, 1):
            raise ValueError("scanner failed")
        data = study.get_json(report)
        scanned = data.get("summary", {}).get("files_scanned")
        if type(scanned) is not int or scanned < 0:
            raise ValueError("scanner report has no valid files_scanned count")
        if scanned == 0:
            return None
        return study.anonymous(key, languages, data)


@contextmanager
def single_writer(directory: Path):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".study.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValueError("another scan is writing to this study directory") from None
        yield


def run(args: argparse.Namespace) -> int:
    urls = read_urls(args.repos, args.allow_file_urls)
    if not 1 <= args.limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    cli = cli_path()
    version = subprocess.run([cli, "version"], capture_output=True, check=True, timeout=30,
                             encoding="utf-8").stdout.strip()
    if not study.VERSION.fullmatch(version):
        raise ValueError("unrecognized CLI version")
    out = args.workdir
    with single_writer(out):
        state_file, rows_file = out / "state.json", out / "per_repo.jsonl"
        if state_file.exists():
            if not args.resume:
                raise ValueError("a study already exists; use --resume or a fresh work directory")
            state = study.get_json(state_file)
            if state.get("schema") != 2:
                raise ValueError("this study predates verified file counts; use a fresh work directory")
            if state["version"] != version or not re.fullmatch("[a-f0-9]{64}", state["salt"]):
                raise ValueError("incompatible study state")
        else:
            if any((out / name).exists() for name in ("per_repo.jsonl", "aggregate.json", "labels.csv")):
                raise ValueError("incomplete study state; use a fresh work directory")
            state = {"schema": 2, "salt": secrets.token_hex(32), "outcomes": {}, "version": version,
                     "date": datetime.now(timezone.utc).date().isoformat()}
            study.put_json(state_file, state)
        outcomes = state["outcomes"]
        records = {}
        if rows_file.exists():
            for line in rows_file.read_text("utf-8").splitlines():
                record = json.loads(line)
                if outcomes.get(record["key"]) == "scanned":
                    study.check_record(record)
                    records[record["key"]] = record
        if set(records) != {k for k, v in outcomes.items() if v == "scanned"}:
            raise ValueError("incomplete anonymous observations")
        keys = [(url, study.digest(url + state["salt"])[:12]) for url in urls[:args.limit]]
        if len(set(outcomes) | {k for _, k in keys}) > 100:
            raise ValueError("a study can include at most 100 repositories")
        consecutive = 0
        for number, (url, key) in enumerate((p for p in keys if p[1] not in outcomes)):
            if number:
                sleep(2)
            try:
                record = scan_one(url, key, cli, args.allow_file_urls)
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RecursionError):
                outcomes[key] = "failed"
                consecutive += 1
                print(f"Repository attempt {number + 1} failed.", file=sys.stderr)
            else:
                consecutive = 0
                outcomes[key] = "skipped" if record is None else "scanned"
                if record is not None:
                    records[key] = record
                    study.atomic_text(rows_file, "".join(json.dumps(r) + "\n" for r in records.values()))
            study.put_json(state_file, state)
            if consecutive == 3:
                print("Stopped after 3 consecutive failures.", file=sys.stderr)
                break
        if not rows_file.exists():
            study.atomic_text(rows_file, "")
        report = study.aggregate(list(records.values()), list(outcomes.values()).count("failed"),
                                 list(outcomes.values()).count("skipped"), state["date"], version)
        study.put_json(out / "aggregate.json", report)
        study.atomic_text(out / "aggregate.md", study.aggregate_markdown(report))
        print("Scanned {scanned}, failed {failed}, skipped {skipped}.".format(**report["repos"]))
        return int(report["repos"]["failed"] > 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repos", nargs="?", type=Path, default=Path("repos.txt"))
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--workdir", type=Path, default=Path("out"))
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--allow-file-urls", action="store_true", help=argparse.SUPPRESS)
    try:
        return run(parser.parse_args(argv))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if type(exc) is ValueError else "could not read or complete the study"
        print(f"Study error: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
