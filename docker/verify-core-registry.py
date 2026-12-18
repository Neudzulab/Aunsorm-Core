#!/usr/bin/env python3
"""Verify only explicitly pinned Core registry image candidates. Does not deploy."""
import argparse
import json
import re
import subprocess
import sys

SERVICES = frozenset(("auth", "e2ee", "id", "rng", "clock"))
PLATFORM = "linux/amd64"
HEX = re.compile(r"[0-9a-f]{64}")
SOURCE = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9][a-z0-9.-]{0,31})?")
PREFIX = re.compile(r"ghcr\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*")
MAX_BYTES = 16384


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def verify_manifest(raw, *, registry_prefix, expected_version, expected_revision, public_key_file, run=subprocess.run):
    if (len(raw) > MAX_BYTES or not PREFIX.fullmatch(registry_prefix)
            or not VERSION.fullmatch(expected_version) or not SOURCE.fullmatch(expected_revision)
            or not public_key_file.startswith("/") or "://" in public_key_file):
        raise ValueError("invalid pin or oversized manifest")
    manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if (type(manifest) is not dict or set(manifest) != {"schema", "version", "revision", "platform", "images"}
            or type(manifest["schema"]) is not int or manifest["schema"] != 1
            or manifest["version"] != expected_version or manifest["revision"] != expected_revision
            or manifest["platform"] != PLATFORM or type(manifest["images"]) is not dict
            or set(manifest["images"]) != SERVICES):
        raise ValueError("unexpected release manifest")
    images = {}
    for service in sorted(SERVICES):
        digest = manifest["images"][service]
        if type(digest) is not str or not HEX.fullmatch(digest):
            raise ValueError("invalid image digest")
        images[service] = f"{registry_prefix}-{service}@sha256:{digest}"
    for service, reference in images.items():
        args = ["cosign", "verify", "--key", public_key_file,
                "-a", f"version={expected_version}", "-a", f"revision={expected_revision}",
                "-a", f"platform={PLATFORM}", "-a", f"service={service}", reference]
        run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=45)
    return images


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--registry-prefix", required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--public-key-file", required=True)
    options = vars(parser.parse_args())
    path = options.pop("manifest")
    try:
        with open(path, "rb") as source:
            images = verify_manifest(source.read(MAX_BYTES + 1), **options)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("Core image verification failed. No image references emitted.", file=sys.stderr)
        return 1
    print(json.dumps(images, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
