#!/usr/bin/env python3
"""Check four extracted CI preview artifacts and emit an unsigned inventory.

Use a dedicated directory containing the four named artifact directories.
With all three signature arguments, verify the exact inventory before emitting it.
Supply the expected commit and tree from a trusted source, not the artifacts.
No files are extracted, modified, loaded into Docker, signed, or uploaded.
"""

import argparse
import hashlib
import json
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


SERVICES = ("auth", "e2ee", "id", "rng")
PLATFORM = "linux/amd64"
HEX256 = r"[0-9a-f]{64}"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_VERIFY_IMAGE = runpy.run_path(
    str(Path(__file__).with_name("verify-service-preview.py"))
)["verify"]


def require_type(path: Path, predicate) -> None:
    if not predicate(path.lstat().st_mode):
        raise ValueError(f"not the expected file type: {path.name}")


def bounded_ascii(path: Path) -> str:
    with path.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096 or not data.endswith(b"\n"):
        raise ValueError(f"invalid metadata length: {path.name}")
    return data.decode("ascii")


def inventory(root: Path, commit: str, tree: str) -> dict:
    for name, value in (("commit", commit), ("tree", tree)):
        if not re.fullmatch(r"[0-9a-f]{40}", value):
            raise ValueError(f"expected an exact Git {name} SHA")
    require_type(root, stat.S_ISDIR)
    directories = {
        service: f"aunsorm-preview-{service}-{commit}-linux-amd64"
        for service in SERVICES
    }
    if {path.name for path in root.iterdir()} != set(directories.values()):
        raise ValueError("expected exactly four named preview artifact directories")
    images = {}
    for service, directory in directories.items():
        folder = root / directory
        require_type(folder, stat.S_ISDIR)
        name = f"{service}-image.tar.gz"
        expected_names = {name, "source.txt", "SHA256SUMS"}
        if {path.name for path in folder.iterdir()} != expected_names:
            raise ValueError(f"unexpected files for {service} preview")
        for file in expected_names:
            require_type(folder / file, stat.S_ISREG)
        expected_source = [
            f"service={service}", f"commit={commit}", f"tree={tree}",
            f"platform={PLATFORM}", f"image=aunsorm-{service}-preview:{commit}",
        ]
        source = bounded_ascii(folder / "source.txt")
        source_lines = source[:-1].split("\n")
        if (len(source_lines) != 6 or source_lines[:5] != expected_source
                or not re.fullmatch(rf"image_id=sha256:{HEX256}", source_lines[5])):
            raise ValueError(f"source identity mismatch for {service} preview")
        image_id = source_lines[5].removeprefix("image_id=")
        sums = bounded_ascii(folder / "SHA256SUMS")[:-1].split("\n")
        source_sha = hashlib.sha256(source.encode("ascii")).hexdigest()
        archive_line = re.fullmatch(rf"({HEX256})  {re.escape(name)}", sums[0])
        if (len(sums) != 2 or archive_line is None
                or sums[1] != f"{source_sha}  source.txt"):
            raise ValueError(f"checksum metadata mismatch for {service} preview")
        archive_sha = archive_line[1]
        _VERIFY_IMAGE(folder / name, service, commit, image_id, archive_sha)
        images[service] = {
            "archive": f"{directory}/{name}",
            "archive_sha256": archive_sha,
            "image_id": image_id,
        }
    return {"format": "aunsorm-preview-bundle-v1", "commit": commit,
            "tree": tree, "platform": PLATFORM, "images": images}


def exact_bytes(path: Path, length: int) -> bytes:
    require_type(path, stat.S_ISREG)
    with path.open("rb") as stream:
        data = stream.read(length + 1)
    if len(data) != length:
        raise ValueError("invalid signer material length")
    return data


def verify_signature(manifest: bytes, signature: Path, signer: Path, pin: str) -> None:
    if not re.fullmatch(HEX256, pin):
        raise ValueError("expected lowercase SHA-256 of the trusted signer DER public key")
    key = exact_bytes(signer, 44)
    if not key.startswith(ED25519_SPKI_PREFIX) or hashlib.sha256(key).hexdigest() != pin:
        raise ValueError("trusted Ed25519 signer pin mismatch")
    sig = exact_bytes(signature, 64)
    with tempfile.TemporaryDirectory(prefix="aunsorm-preview-signature-") as temporary:
        root = Path(temporary)
        # Verify the same public key bytes that were pinned, not a reopened input path.
        (root / "key.der").write_bytes(key)
        (root / "signature").write_bytes(sig)
        (root / "manifest").write_bytes(manifest)
        check = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", str(root / "key.der"), "-rawin", "-in", str(root / "manifest"),
             "-sigfile", str(root / "signature")],
            capture_output=True, check=False, timeout=15,
        )
    if check.returncode:
        raise ValueError("preview inventory signature verification failed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--signature", type=Path, help="detached Ed25519 signature of the inventory")
    parser.add_argument("--signer-der", type=Path, help="Ed25519 SPKI public key in DER format")
    parser.add_argument("--signer-sha256", help="independently obtained public key SHA-256")
    args = parser.parse_args()
    fields = (args.signature, args.signer_der, args.signer_sha256)
    if any(field is not None for field in fields) and not all(field is not None for field in fields):
        parser.error("--signature, --signer-der and --signer-sha256 are required together")
    try:
        result = inventory(args.directory, args.commit, args.tree)
        serialized = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if args.signature is not None:
            verify_signature(serialized, args.signature, args.signer_der, args.signer_sha256)
    except (OSError, EOFError, tarfile.TarError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Preview bundle rejected: {error}\n")
    sys.stdout.buffer.write(serialized)


if __name__ == "__main__":
    main()
