#!/usr/bin/env python3
"""Point the three preview build images to the same digests on the mirror."""

import argparse
from pathlib import Path


INPUTS = (
    ("# syntax=docker/dockerfile:1",
     "# syntax=mirror.gcr.io/docker/dockerfile@sha256:"
     "572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183"),
    ("FROM rust:1.100.1-bookworm@sha256:"
     "ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder",
     "FROM mirror.gcr.io/library/rust@sha256:"
     "ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder"),
    ("FROM debian:bookworm-slim@sha256:"
     "8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime",
     "FROM mirror.gcr.io/library/debian@sha256:"
     "8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime"),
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
    pinned = []
    for line in lines:
        body, separator, _ = line.partition("\n")
        pinned.append(replacements.get(body, body) + separator)
    return "".join(pinned)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dockerfile", type=Path)
    path = parser.parse_args().dockerfile
    try:
        source = path.read_bytes().decode("utf-8")
        pinned = pin_inputs(source)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Preview inputs rejected: {error}\n")
    path.write_bytes(pinned.encode("utf-8"))


if __name__ == "__main__":
    main()
