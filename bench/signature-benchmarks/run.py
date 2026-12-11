#!/usr/bin/env python3
"""Inspect and replay pinned Argent signature benchmarks from an upstream checkout."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


UPSTREAM_COMMIT = "c543485c7e306f4b9b253996bd6c210a546e25c9"
CAMPAIGNS = ("dec08", "dec09")
TOOLS = {"scarb": "2.18.0", "snforge": "0.59.0", "universal-sierra-compiler": "2.9.0"}


def pinned_checkout(path):
    source = path.resolve(strict=True)
    command = ["git", "--no-optional-locks", "-C", source]
    root = subprocess.check_output([*command, "rev-parse", "--show-toplevel"], text=True, timeout=10).strip()
    if Path(root).resolve() != source:
        raise ValueError("--upstream must point to the root of the benchmark checkout")
    head = subprocess.check_output([*command, "rev-parse", "HEAD"], text=True, timeout=10).strip()
    if head != UPSTREAM_COMMIT:
        raise ValueError(f"expected upstream commit {UPSTREAM_COMMIT}, found {head}")
    if subprocess.check_output([*command, "status", "--porcelain", "--untracked-files=all"], timeout=15):
        raise ValueError("the upstream checkout has local changes")
    return source


def run_upstream(source, *args, env=None):
    subprocess.run(args, cwd=source, env=env, check=True)


def tool_environment(directory):
    env = os.environ.copy()
    if directory is not None:
        tools = directory.resolve(strict=True)
        if not tools.is_dir():
            raise ValueError("--tools-bin must be a directory")
        env["PATH"] = os.pathsep.join([str(tools), env.get("PATH", "")])
    for command, expected in TOOLS.items():
        executable = shutil.which(command, path=env.get("PATH"))
        if executable is None:
            raise ValueError(f"{command} {expected} is required on PATH or under --tools-bin")
        lines = subprocess.check_output([executable, "--version"], env=env, text=True, timeout=15).splitlines()
        version = lines[0] if lines else ""
        if re.search(rf"\b{re.escape(expected)}(?:\s|$)", version) is None:
            raise ValueError(f"expected {command} {expected}, found {version or 'no version'}")
        print(f"{command}: {version}", file=sys.stderr)
    return env


def replay_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path, help="local checkout at the pinned commit")
    parser.add_argument("--tools-bin", type=Path, help="prepend the pinned tool directory to PATH for replay")
    actions = parser.add_subparsers(dest="action", required=True)
    registry = actions.add_parser("list", help="list campaign scheme IDs and account names")
    registry.add_argument("campaign", nargs="?", choices=CAMPAIGNS)
    for name, help_text in (
        ("recorded", "show archived measurements and class identities as JSON"),
        ("run", "run the original offline validation and compare its archived counters"),
    ):
        command = actions.add_parser(name, help=help_text)
        command.add_argument("campaign", choices=CAMPAIGNS)
        command.add_argument("scheme")
        command.add_argument("--sample", type=int, choices=(1, 2, 3), help="select one signed input; default: all three")
        if name == "run":
            command.add_argument("--mode", choices=("both", "sierra-gas", "cairo-steps"), default="both")
    actions.add_parser("check", help="verify retained SNOS PIE/proof digests and public bindings")
    actions.add_parser("identities", help="recompute all archived transaction and class hashes with the upstream Node tool")
    return parser


def main():
    parser = replay_parser()
    args = parser.parse_args()
    try:
        source = pinned_checkout(args.upstream)
        print(f"cairo-signature-benchmarks {UPSTREAM_COMMIT}", file=sys.stderr)
        if args.action == "check":
            run_upstream(source, sys.executable, "-B", "reproduction/replay.py", "check")
            return
        if args.action == "identities":
            identity = source / "offline/verify-identities"
            dependency = identity / "node_modules/starknet/package.json"
            lock = json.loads((identity / "package-lock.json").read_text())
            expected = lock["packages"]["node_modules/starknet"]["version"]
            if not dependency.is_file() or json.loads(dependency.read_text())["version"] != expected:
                raise ValueError(f"install the locked dependencies with npm ci --ignore-scripts in {identity}")
            run_upstream(source, "node", identity / "check.mjs")
            return

        rows = json.loads((source / "results/samples.json").read_text())
        if args.action == "list":
            print("campaign\tscheme\tsamples\taccount configuration")
            registry = {}
            for row in rows:
                if args.campaign is None or row["campaign"] == args.campaign:
                    key = (row["campaign"], row["scheme"], row["display_name"])
                    registry[key] = registry.get(key, 0) + 1
            for (campaign, scheme, display_name), count in sorted(registry.items()):
                print(f"{campaign}\t{scheme}\t{count}\t{display_name}")
            return

        selected = [row for row in rows if row["campaign"] == args.campaign and row["scheme"] == args.scheme
                    and (args.sample is None or row["sample"] == args.sample)]
        if not selected:
            parser.error(f"no matching sample; use list {args.campaign}")
        if args.action == "recorded":
            for row in selected:
                fixture = source / "offline/fixtures" / row["campaign"] / row["scheme"] / f"{row['sample']}.json"
                case = json.loads(fixture.read_text())
                row.update(account_class=case["account_class"], library_class=case["library_class"])
            print(json.dumps({"source_commit": UPSTREAM_COMMIT, "kind": "archived", "samples": selected}, indent=2))
            return

        command = [sys.executable, "-B", "offline/replay.py", args.campaign, args.scheme, "--mode", args.mode]
        if args.sample is not None:
            command.extend(["--sample", str(args.sample)])
        run_upstream(source, *command, env=tool_environment(args.tools_bin))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
