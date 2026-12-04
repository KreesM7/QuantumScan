"""Draw and score a stratified, manually adjudicated findings sample."""

import argparse
import csv
import io
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import study

FIELDS = ("finding_id", "rule_id", "severity", "path_class", "snippet_redacted", "label")
LABELS = {"TP", "FP", "TEST_FIXTURE"}


def identity(rows: list[dict]) -> str:
    return study.digest(json.dumps(sorted(tuple(r[f] for f in FIELDS[:-1]) for r in rows)))


def draw(records: list[dict], size: int, seed: int, cap: int) -> list[dict]:
    if size < 1 or cap < 1:
        raise ValueError("sample size and per-rule cap must be positive")
    rng = random.Random(seed)
    pools: dict = {c: defaultdict(list) for c in study.CLASSES}
    seen = set()
    for record in records:
        study.check_record(record)
        for item in record["findings"]:
            rule, key = item["rule_id"], item["finding_id"]
            if key in seen:
                raise ValueError("duplicate anonymous finding")
            seen.add(key)
            pools[item["path_class"]][rule].append({f: item[f] for f in FIELDS[:-1]} | {"label": ""})
    taken: Counter = Counter()
    sample = []
    for buckets in pools.values():
        rules = sorted(buckets)
        rng.shuffle(rules)
        for rows in buckets.values():
            rows.sort(key=lambda r: r["finding_id"])
            rng.shuffle(rows)
        while rules and len(sample) < size:
            following = []
            for rule in rules:
                if buckets[rule] and taken[rule] < cap:
                    sample.append(buckets[rule].pop())
                    taken[rule] += 1
                    if buckets[rule] and taken[rule] < cap:
                        following.append(rule)
                    if len(sample) == size:
                        break
            rules = following
    return sample


def read_labels(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        rows, errors, seen = [], [], set()
        try:
            if tuple(next(reader, ())) != FIELDS:
                raise ValueError("invalid label columns on line 1")
            for fields in reader:
                if len(fields) != len(FIELDS):
                    errors.append(reader.line_num)
                    continue
                row = dict(zip(FIELDS, fields))
                key = row["finding_id"]
                if (row["label"] not in LABELS or row["rule_id"] not in study.RULES
                        or row["severity"] not in study.LEVELS or row["path_class"] not in study.CLASSES
                        or not re.fullmatch("[a-f0-9]{24}", key) or key in seen):
                    errors.append(reader.line_num)
                rows.append(row)
                seen.add(key)
        except csv.Error:
            raise ValueError(f"malformed CSV on line {reader.line_num}") from None
    if errors:
        raise ValueError("invalid or unlabeled row on line(s) " + ", ".join(map(str, errors)))
    if not rows:
        raise ValueError("no labeled findings")
    return rows


def measures(counts: Counter) -> dict:
    tp, fp, fixture = (counts[k] for k in ("TP", "FP", "TEST_FIXTURE"))
    return {"tp": tp, "fp": fp, "test_fixture": fixture, "n": tp + fp, "sample_size": tp + fp + fixture,
            "precision": study.ratio(tp, tp + fp), "fixtures_excluded": study.ratio(tp, tp + fp),
            "fixtures_as_tp": study.ratio(tp + fixture, tp + fp + fixture)}


def score(rows: list[dict]) -> dict:
    by_rule = defaultdict(Counter)
    for row in rows:
        by_rule[row["rule_id"]][row["label"]] += 1
    per_rule = {k: measures(v) for k, v in sorted(by_rule.items())}
    tune = [k for k, v in per_rule.items() if v["n"] >= 5 and 10 * v["tp"] < 7 * v["n"]]
    return measures(Counter(r["label"] for r in rows)) | {"per_rule": per_rule, "tune": tune}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sample = sub.add_parser("sample")
    sample.add_argument("--size", type=int, default=100)
    sample.add_argument("--seed", type=int, default=1337)
    sample.add_argument("--per-rule-cap", type=int, default=8)
    sample.add_argument("--replace", action="store_true", help="replace an existing label sheet")
    for cmd in (sample, sub.add_parser("score")):
        cmd.add_argument("--workdir", type=Path, default=Path("out"))
    args = parser.parse_args(argv)
    out = args.workdir
    csv_path, meta_path = out / "labels.csv", out / "sample_meta.json"
    try:
        if args.command == "sample":
            if csv_path.exists() and not args.replace:
                raise ValueError("labels already exist; use --replace to redraw")
            records = [json.loads(line) for line in (out / "per_repo.jsonl").read_text("utf-8").splitlines()]
            rows = draw(records, args.size, args.seed, args.per_rule_cap)
            buffer = io.StringIO(newline="")
            writer = csv.DictWriter(buffer, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
            meta = {"sample": identity(rows), "seed": args.seed, "size": args.size, "cap": args.per_rule_cap}
            if (out / "aggregate.json").exists():
                meta["cohort"] = study.digest((out / "aggregate.json").read_text("utf-8"))
            study.put_json(meta_path, meta)
            study.atomic_text(csv_path, buffer.getvalue())
            print(f"Drew {len(rows)} findings. Fill the label column before scoring.")
        else:
            rows = read_labels(csv_path)
            result = score(rows)
            if meta_path.exists():
                meta = study.get_json(meta_path)
                if meta["sample"] != identity(rows) or ("cohort" in meta and meta["cohort"] !=
                        study.digest((out / "aggregate.json").read_text("utf-8"))):
                    raise ValueError("the sample or cohort changed; draw and review a fresh sample")
                if any(type(meta[k]) is not int for k in ("size", "seed", "cap")):
                    raise ValueError("invalid sample metadata")
                result["sampling"] = {k: meta[k] for k in ("size", "seed", "cap")}
            study.put_json(out / "precision.json", result)
            print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
        message = str(exc) if type(exc) is ValueError else "invalid or missing study input"
        print(f"Sample error: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
