"""Fail-closed workspace scope classifier; no network or third-party modules."""
import os
import subprocess
from pathlib import PurePosixPath


def offline_only(path):
    """Narrow allowlist; all unknown, build and security-sensitive paths run."""
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        return False
    if path in {"README.md", "PROJECT_SUMMARY.md", "PROD_PLAN.md", "CHANGELOG.md"}:
        return True
    if p.parts[0] == "docs" and p.suffix == ".md":
        return True
    if p.parts[:2] in {
        ("research", "spectral-analyzer"),
        ("research", "sasrl"),
        ("research", "toeplitz"),
    } and p.suffix in {".md", ".py", ".json"}:
        return True
    return False


def requires_workspace(event, paths):
    # Empty, failed/unknown, push, scheduled and manual runs always validate.
    return event != "pull_request" or not paths or not all(map(offline_only, paths))


def changed_paths(base):
    if len(base) != 40 or any(c not in "0123456789abcdef" for c in base):
        raise ValueError("invalid base SHA")
    # Compare the actual checked-out PR merge tree with its base. Disable
    # rename detection so old AND new names are examined; use NUL delimiting.
    data = subprocess.check_output(
        ["git", "diff", "--no-ext-diff", "--no-renames", "--name-only",
         "-z", base, "HEAD", "--"]
    )
    return [os.fsdecode(p) for p in data.split(b"\0") if p]


def main():
    event = os.environ.get("EVENT", "")
    required = True
    if event == "pull_request":
        try:
            required = requires_workspace(
                event, changed_paths(os.environ.get("BASE_SHA", ""))
            )
        except (OSError, subprocess.CalledProcessError, ValueError):
            print("Scope unavailable; running full workspace checks.")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"required={str(required).lower()}\n")
    print(f"Full workspace required: {required}")


if __name__ == "__main__":
    main()
