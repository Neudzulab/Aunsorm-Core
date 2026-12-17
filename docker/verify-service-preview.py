#!/usr/bin/env python3
"""Verify one Aunsorm preview image archive without loading it into Docker."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path


def sha(value: str, size: int) -> str:
    if not re.fullmatch(rf"[0-9a-f]{{{size}}}", value):
        raise ValueError("invalid SHA format")
    return value


def metadata(archive: tarfile.TarFile, name: str) -> bytes:
    members = [member for member in archive.getmembers() if member.name == name]
    if len(members) != 1 or not members[0].isreg() or not 0 < members[0].size <= 1_048_576:
        raise ValueError(f"missing, duplicated or oversized image metadata: {name}")
    stream = archive.extractfile(members[0])
    if stream is None:
        raise ValueError(f"unreadable image metadata: {name}")
    with stream:
        return stream.read()


def verify(path: Path, service: str, commit: str, image_id: str,
           archive_sha256: str | None) -> None:
    sha(commit, 40)
    if not image_id.startswith("sha256:"):
        raise ValueError("expected a Docker image configuration SHA-256 ID")
    sha(image_id.removeprefix("sha256:"), 64)
    if archive_sha256 is not None:
        sha(archive_sha256, 64)
    expected_tag = f"aunsorm-{service}-preview:{commit}"
    with path.open("rb") as data:
        if archive_sha256 is not None:
            if hashlib.file_digest(data, "sha256").hexdigest() != archive_sha256:
                raise ValueError("archive SHA-256 does not match the expected value")
            data.seek(0)
        with tarfile.open(fileobj=data, mode="r:gz") as archive:
            manifest = json.loads(metadata(archive, "manifest.json"))
            if (not isinstance(manifest, list) or len(manifest) != 1
                    or manifest[0]["RepoTags"] != [expected_tag]):
                raise ValueError("archive must contain just the expected preview tag")
            config_path = manifest[0]["Config"]
            if not re.fullmatch(r"(?:blobs/sha256/[0-9a-f]{64}|[0-9a-f]{64}\.json)", config_path):
                raise ValueError("unsupported Docker image configuration path")
            raw = metadata(archive, config_path)
            if "sha256:" + hashlib.sha256(raw).hexdigest() != image_id:
                raise ValueError("image configuration ID does not match")
            config = json.loads(raw)
            if (config.get("os"), config.get("architecture")) != ("linux", "amd64"):
                raise ValueError("expected a Linux amd64 image")
            if config["config"]["Labels"]["org.opencontainers.image.revision"] != commit:
                raise ValueError("image revision does not match")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--service", required=True, choices=("auth", "e2ee", "id", "rng", "clock"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--archive-sha256")
    parser.add_argument("--print-pins", action="store_true",
                        help="print verified values to a trusted CI log")
    args = parser.parse_args()
    if args.print_pins and args.archive_sha256 is None:
        parser.error("--print-pins requires --archive-sha256")
    try:
        verify(args.archive, args.service, args.commit, args.image_id, args.archive_sha256)
    except (OSError, EOFError, tarfile.TarError, ValueError, KeyError, TypeError) as error:
        parser.exit(status=1, message=f"Preview archive rejected: {error}\n")
    print(f"Preview image configuration verified: {args.service}")
    if args.print_pins:
        print(f"Preview pins: service={args.service} commit={args.commit} "
              f"image_id={args.image_id} archive_sha256={args.archive_sha256}")


if __name__ == "__main__":
    main()
