"""Load a clean, commit-pinned reference checkout read-only."""

import os
from pathlib import Path
import subprocess


def checkout(directory, name, override_variable, url, commit):
    override = os.getenv(override_variable)
    if override:
        source = Path(override).resolve()
    else:
        source = directory / name
        subprocess.run(["git", "init", "--quiet", source], check=True)
        subprocess.run(["git", "-C", source, "fetch", "--quiet", "--depth", "1", url, commit],
                       check=True, timeout=45)
        subprocess.run(["git", "-C", source, "checkout", "--quiet", "--detach", "FETCH_HEAD"], check=True)
    revision = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if revision != commit:
        raise ValueError(f"{name} checkout differs from the benchmark pin")
    subprocess.run(["git", "-C", source, "diff", "--exit-code", "--quiet", "HEAD"], check=True)
    return source
