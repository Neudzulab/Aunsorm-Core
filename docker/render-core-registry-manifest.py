#!/usr/bin/env python3
"""Render a candidate manifest; does not verify or publish any registry image."""
import argparse
import json
import re
import sys

SERVICES = ("auth", "clock", "e2ee", "id", "rng")
PREFIX = re.compile(r"ghcr\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9][a-z0-9.-]{0,31})?")
REVISION = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def render_manifest(*, registry_prefix, version, revision, platform, references):
    if (not PREFIX.fullmatch(registry_prefix) or not VERSION.fullmatch(version)
            or not REVISION.fullmatch(revision) or platform != "linux/amd64"
            or len(references) != len(SERVICES)):
        raise ValueError("invalid manifest inputs")
    images = {}
    for reference in references:
        service, sep, image = reference.partition("=")
        if not sep or service not in SERVICES or service in images:
            raise ValueError("missing, unsupported or duplicate service")
        expected = f"{registry_prefix}-{service}@sha256:"
        if not image.startswith(expected) or not DIGEST.fullmatch(image[len(expected):]):
            raise ValueError("expected exact published OCI digest reference")
        images[service] = image[len(expected):]
    return json.dumps(dict(schema=1, version=version, revision=revision,
                           platform=platform, images=images), indent=2, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry-prefix", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--image", dest="references", action="append", required=True,
                        metavar="SERVICE=REGISTRY_IMAGE@sha256:DIGEST")
    options = vars(parser.parse_args())
    try:
        result = render_manifest(**options)
    except ValueError:
        print("Invalid Core image manifest inputs; nothing emitted.", file=sys.stderr)
        return 1
    sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
