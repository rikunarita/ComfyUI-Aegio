"""Set a GitHub Actions output when project.version changes in a push."""
from __future__ import annotations

import os
import subprocess

import tomllib


def version_at(revision: str) -> str:
    contents = subprocess.check_output(["git", "show", f"{revision}:pyproject.toml"])
    return tomllib.loads(contents.decode("utf-8"))["project"]["version"]


def main() -> None:
    before = os.environ["BEFORE_SHA"]
    after = os.environ["GITHUB_SHA"]
    changed = before == "0" * 40 or version_at(before) != version_at(after)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"changed={'true' if changed else 'false'}", file=output)


if __name__ == "__main__":
    main()
