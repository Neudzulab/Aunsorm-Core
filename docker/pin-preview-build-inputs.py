#!/usr/bin/env python3
"""Pin only the three established preview build images to their mirrored digests."""

import argparse
from pathlib import Path


INPUTS = (
    ("# syntax=docker/dockerfile:1",
     "# syntax=mirror.gcr.io/docker/dockerfile@sha256:"
     "572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183"),
    ("FROM rustlang/rust:nightly AS builder",
     "FROM mirror.gcr.io/rustlang/rust@sha256:"
     "e628ae796cb326e96f511f810c418ca714d4f88731bcceb559a2f9d173b93733 AS builder"),
    ("FROM debian:bookworm-slim AS runtime",
     "FROM mirror.gcr.io/library/debian@sha256:"
     "e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime"),
)


def pin_inputs(source: str) -> str:
    lines = source.splitlines(keepends=True)
    active = [
        line.rstrip("\n")
        for line in lines
        if line.lstrip().upper().startswith(("FROM ", "FROM\t", "# SYNTAX"))
    ]
    if not lines or lines[0] != INPUTS[0][0] + "\n" or active != [old for old, _ in INPUTS]:
        raise ValueError("preview image inputs changed; review the pins")
    replacements = dict(INPUTS)
    return "".join(
        replacements[line[:-1]] + "\n" if line.endswith("\n")
        and line[:-1] in replacements else line
        for line in lines
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dockerfile", type=Path)
    path = parser.parse_args().dockerfile
    try:
        source = path.read_bytes().decode("utf-8")
        if not source.endswith("\n"):
            raise ValueError("preview Dockerfile lacks a final newline")
        pinned = pin_inputs(source)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Preview inputs rejected: {error}\n")
    path.write_bytes(pinned.encode("utf-8"))


if __name__ == "__main__":
    main()
