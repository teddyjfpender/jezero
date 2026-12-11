#!/usr/bin/env python3
"""Compare XMSS revisions and the pinned C reference on the same frozen workload."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

import xmss_suite


BENCH = Path(__file__).resolve().parent
ROOT = BENCH.parent
LIBRARY = Path("packages/crypto/xmss")
SOURCES = ("root.zig", "hash.zig", "wots.zig")


def output(command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def build_zig(zig, flags, source, binary):
    subprocess.run(
        [zig, "build-exe", *flags, "--dep", "xmss", "-Mroot=bench/xmss.zig",
         *flags, f"-Mxmss={source / 'root.zig'}", f"-femit-bin={binary}"],
        cwd=ROOT, check=True,
    )


def snapshot(revision, directory):
    directory.mkdir()
    for name in SOURCES:
        data = subprocess.check_output(["git", "show", f"{revision}:{LIBRARY / name}"], cwd=ROOT)
        (directory / name).write_bytes(data)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(args, paths, read_samples):
    scenarios, workloads = xmss_suite.inputs()
    names = list(scenarios)
    labels = list(paths)
    results = {name: {"calls_per_sample": row[1], "rounds": []} for name, row in scenarios.items()}
    for index in range(args.rounds):
        rotation = index % len(names)
        for name in names[rotation:] + names[:rotation]:
            _, calls, operation, workload = scenarios[name]
            order = labels if index % 2 == 0 else labels[::-1]
            observation = {"order": order, "elapsed_ns": {}}
            for label in order:
                samples, checksum = read_samples(paths[label], operation, workloads[workload],
                                                 calls, args.samples, args.cpu)
                expected = results[name].setdefault("workload_fingerprint", checksum)
                if checksum != expected:
                    raise ValueError(f"mismatched workload fingerprint for {name} on {label}")
                observation["elapsed_ns"][label] = samples
            results[name]["rounds"].append(observation)
    for result in results.values():
        raw = [row["elapsed_ns"] for row in result["rounds"]]
        calls = result["calls_per_sample"]
        result["summary_ns_per_call"] = {
            label: {
                "median": round(median(median(row[label]) for row in raw) / calls, 3),
                "minimum": round(min(min(row[label]) for row in raw) / calls, 3),
            }
            for label in labels
        }
        result["paired_to_baseline"] = {
            label: round(median(median(row[label]) / median(row["before"]) for row in raw), 6)
            for label in labels[1:]
        }
        if "intermediate" in labels:
            result["paired_after_to_intermediate"] = round(median(
                median(row["after"]) / median(row["intermediate"]) for row in raw
            ), 6)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, help="baseline Git revision")
    parser.add_argument("--intermediate", type=Path, help="optional directory of intermediate XMSS source files")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--cpu", type=int, help="Linux CPU core for the benchmark workers")
    args = parser.parse_args()
    if min(args.rounds, args.samples) <= 0:
        parser.error("round and sample counts must be positive")

    zig, cc = os.environ.get("ZIG", "zig"), os.environ.get("CC", "cc")
    zig_version = output([zig, "version"])
    if zig_version != (ROOT / ".zigversion").read_text().strip():
        parser.error(f"ZIG must point to the workspace compiler pin (found {zig_version})")
    before = output(["git", "rev-parse", "--verify", "--end-of-options", f"{args.before}^{{commit}}"])
    shared = runpy.run_path(str(BENCH / "run"))
    with TemporaryDirectory(prefix="jezero-xmss-compare-") as dir_path:
        scratch = Path(dir_path)
        revisions = {"before": scratch / "before"}
        snapshot(before, revisions["before"])
        if args.intermediate is not None:
            revisions["intermediate"] = args.intermediate.resolve()
        revisions["after"] = ROOT / LIBRARY
        hashes = {label: {name: sha256(source / name) for name in SOURCES}
                  for label, source in revisions.items()}
        workers, reference = xmss_suite.build(scratch, zig, cc, shared["ZIG_FLAGS"], shared["CC_FLAGS"])
        paths = {}
        for label, source in revisions.items():
            if label == "after":
                paths[label] = workers["Jezero"]
            else:
                paths[label] = scratch / f"jezero-{label}"
                build_zig(zig, shared["ZIG_FLAGS"], source, paths[label])
        paths["RFC8391-C"] = workers["RFC8391-C"]
        results = measure(args, paths, shared["read_samples"])

    _, workloads = xmss_suite.inputs()
    receipt = {
        "schema_version": 1,
        "baseline_commit": before,
        "candidate_workspace_commit": output(["git", "rev-parse", "HEAD"]),
        "source_sha256": hashes,
        "machine": shared["machine"](args.cpu),
        "toolchain": {
            "zig": {"version": zig_version, "flags": shared["ZIG_FLAGS"]},
            "c": {"version": output([cc, "--version"]).splitlines()[0]},
            "openssl": output(["pkg-config", "--modversion", "libcrypto"]),
            "xmss-reference": reference,
        },
        "workload": {
            "rounds": args.rounds,
            "samples_per_round": args.samples,
            "sha256": {name: sha256(path) for name, path in workloads.items()},
        },
        "results": results,
    }
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
