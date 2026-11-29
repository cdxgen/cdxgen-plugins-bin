#!/usr/bin/env python3
"""Dependency-cache payload encoding comparison.

Runs the ignored `measure_package_encodings` test of `rusi-core` over the
projects of a corpus tier, once per project, and aggregates the per-package
records into a Markdown table comparing the candidate payload encodings:

    python3 scripts/eval/encoding_comparison.py --tier medium
    python3 scripts/eval/encoding_comparison.py --tier small --rusi-bin target/release/rusi

The test builds `rusi-core` with the `package-cache-eval` feature, runs the
full `--deps` analysis of each project, and appends one record per
dependency package to a JSONL file: the bytes each encoding produced and the
nanoseconds its encode and decode took. The candidates are `serde_json`
plain and `serde_json` compressed with zstd at level 3. A compact binary
encoding was part of the original comparison and is not measured here: the
schema types inside the values carry `skip_serializing_if` attributes for
the report JSON, and a non-self-describing format such as `postcard` reads
a skipped field as the next field's bytes, so it fails on the first package
whose per-file evidence lists are empty. The
script also runs the release `rusi` binary with `--deps --stats-json` per
project, so the table can set the encoding times against the time the
stable backend spends producing the same values (the
`module_tree_macro_prepass`, `macro_prepass` and `parse` phases, which
cover the workspace packages as well as the dependency ones).

Corpus projects are cloned by `scripts/corpus/fetch.py`; a project that has
not been fetched is skipped with a note rather than fetched here.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import (  # noqa: E402
    REPO_ROOT,
    resolve_target_path,
    run_with_timeout,
)

# The production phases that compute the cached values: one read and parse
# per file for the module tree and the macro pre-pass, then the per-file
# analysis pass. Their sum covers the workspace packages as well, which the
# per-package records do not, so the comparison reads it as an upper bound
# on the producing cost.
PRODUCTION_PHASES = ["module_tree_macro_prepass", "macro_prepass", "parse"]

FORMATS = ["json", "zstd"]


def load_tier(tier_arg: str) -> list[dict]:
    with (REPO_ROOT / "corpus.toml").open("rb") as handle:
        data = tomllib.load(handle)
    wanted = {"small", "medium"} if tier_arg in ("all", "small+medium") else {tier_arg}
    return [entry for entry in data.get("fixtures", []) if entry.get("tier") in wanted]


def run_measure_test(project: Path, records: Path) -> None:
    environment = dict(os.environ)
    environment["RUSI_EVAL_ENCODINGS_PROJECT"] = str(project)
    environment["RUSI_EVAL_ENCODINGS_OUT"] = str(records)
    # The release profile, so the encode and decode times are comparable
    # with the production run the release binary makes.
    command = [
        "cargo",
        "+stable",
        "test",
        "--release",
        "-p",
        "rusi-core",
        "--features",
        "package-cache-eval",
        "--locked",
        "--lib",
        "--",
        "--ignored",
        "measure_package_encodings",
    ]
    result = subprocess.run(
        command, cwd=REPO_ROOT, env=environment, capture_output=True, text=True
    )
    if result.returncode != 0:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise SystemExit(f"measurement test failed for {project}")


def production_seconds(stats_path: Path) -> float:
    try:
        stats = json.loads(stats_path.read_text())
    except (OSError, ValueError):
        return 0.0
    total = 0.0
    for entry in stats.get("phases") or []:
        if entry.get("name") in PRODUCTION_PHASES:
            total += entry.get("seconds", 0.0)
    return total


def run_production(rusi_bin: Path, target: Path, stats_path: Path) -> None:
    command = [
        str(rusi_bin),
        "analyze",
        "--dir",
        str(target),
        "--deps",
        "--stats-json",
        str(stats_path),
    ]
    result, _elapsed, _peak = run_with_timeout(command, cwd=REPO_ROOT, timeout=1800)
    if result.returncode != 0:
        raise SystemExit(f"production run failed for {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tier",
        default="medium",
        help="small, medium, or small+medium (default: medium)",
    )
    parser.add_argument("--rusi-bin", type=Path, default=None)
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT / "scripts" / "eval" / "runs" / "encoding-comparison.md",
        help="where the Markdown table is written",
    )
    args = parser.parse_args()

    rusi_bin = args.rusi_bin or REPO_ROOT / "target" / "release" / "rusi"
    if not rusi_bin.exists():
        print(
            f"rusi binary not found at {rusi_bin}; build first: cargo build --release -p rusi-cli",
            file=sys.stderr,
        )
        return 1

    entries = load_tier(args.tier)
    if not entries:
        print(f"no corpus entries for tier '{args.tier}'", file=sys.stderr)
        return 1

    scratch = REPO_ROOT / "scripts" / "eval" / "runs" / "encoding-comparison"
    scratch.mkdir(parents=True, exist_ok=True)
    records = {"json": 0, "zstd": 0}
    sizes = {"json": [], "zstd": []}
    encode_ms = {"json": 0.0, "zstd": 0.0}
    decode_ms = {"json": 0.0, "zstd": 0.0}
    packages = 0
    production_s = 0.0

    for entry in entries:
        slug = entry["slug"]
        target = resolve_target_path(entry)
        if not target.exists():
            print(
                f"[skip] {slug}: {target} not present (run scripts/corpus/fetch.py)",
                file=sys.stderr,
            )
            continue
        records_path = scratch / f"{slug}.records.jsonl"
        stats_path = scratch / f"{slug}.stats.json"
        records_path.unlink(missing_ok=True)
        print(f"[measure] {slug}", file=sys.stderr)
        run_measure_test(target, records_path)
        print(f"[produce] {slug}", file=sys.stderr)
        run_production(rusi_bin, target, stats_path)
        production_s += production_seconds(stats_path)
        with records_path.open() as handle:
            for line in handle:
                record = json.loads(line)
                packages += 1
                for fmt in FORMATS:
                    sizes[fmt].append(record[f"{fmt}_bytes"])
                    encode_ms[fmt] += record[f"{fmt}_encode_ns"] / 1e6
                    decode_ms[fmt] += record[f"{fmt}_decode_ns"] / 1e6

    lines = []
    lines.append("# Rusi dependency-cache payload encoding comparison")
    lines.append("")
    lines.append(f"- tier: {args.tier}, packages measured: {packages}")
    lines.append(
        f"- production phases ({', '.join(PRODUCTION_PHASES)}) total: {production_s:.2f} s"
    )
    lines.append("")
    header = ["encoding", "total MB", "largest package MB", "encode ms", "decode ms"]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "|".join(["---"] * len(header)) + "|")
    names = {"json": "serde_json", "zstd": "serde_json + zstd 3"}
    for fmt in FORMATS:
        total_mb = sum(sizes[fmt]) / 1e6
        largest_mb = max(sizes[fmt], default=0) / 1e6
        lines.append(
            f"| {names[fmt]} | {total_mb:.1f} | {largest_mb:.1f} "
            f"| {encode_ms[fmt]:.0f} | {decode_ms[fmt]:.0f} |"
        )
    table = "\n".join(lines) + "\n"
    args.out.write_text(table)
    print(table)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
