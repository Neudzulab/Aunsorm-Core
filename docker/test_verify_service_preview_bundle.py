"""Exercise the operator entry point using tiny, non-executable fixture images."""

import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


COMMIT = "a" * 40
TREE = "b" * 40
SERVICES = ("auth", "e2ee", "id", "rng")
SCRIPT = Path(__file__).with_name("verify-service-preview-bundle.py")


class PreviewBundleTest(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        for service in SERVICES:
            self.make_image(service)

    def folder(self, service):
        return self.root / f"aunsorm-preview-{service}-{COMMIT}-linux-amd64"

    def make_image(self, service, architecture="amd64"):
        folder = self.folder(service)
        folder.mkdir(exist_ok=True)
        tag = f"aunsorm-{service}-preview:{COMMIT}"
        config = json.dumps({
            "os": "linux", "architecture": architecture,
            "config": {"Labels": {"org.opencontainers.image.revision": COMMIT}},
        }).encode()
        image_hex = hashlib.sha256(config).hexdigest()
        config_path = f"blobs/sha256/{image_hex}"
        manifest = json.dumps([{"Config": config_path, "RepoTags": [tag]}]).encode()
        archive = folder / f"{service}-image.tar.gz"
        with tarfile.open(archive, "w:gz") as stream:
            for name, data in (("manifest.json", manifest), (config_path, config)):
                item = tarfile.TarInfo(name)
                item.size = len(data)
                stream.addfile(item, io.BytesIO(data))
        (folder / "source.txt").write_text(
            f"service={service}\ncommit={COMMIT}\ntree={TREE}\nplatform=linux/amd64\n"
            f"image={tag}\nimage_id=sha256:{image_hex}\n", encoding="ascii",
        )
        self.write_checksums(service)

    def write_checksums(self, service):
        folder = self.folder(service)
        names = (f"{service}-image.tar.gz", "source.txt")
        (folder / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n"
            for name in names
        ), encoding="ascii")

    def run_check(self, tree=TREE, args=()):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), "--commit", COMMIT, "--tree", tree, *args],
            capture_output=True, text=True, check=False,
        )

    def rejected(self, expected, tree=TREE):
        run = self.run_check(tree)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn(expected, run.stderr)

    def test_produces_deterministic_unsigned_inventory(self):
        run = self.run_check()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.run_check().stdout, run.stdout)
        result = json.loads(run.stdout)
        self.assertEqual((result["commit"], result["tree"]), (COMMIT, TREE))
        self.assertEqual(tuple(result["images"]), SERVICES)
        archive = "auth-image.tar.gz"
        self.assertEqual(result["images"]["auth"]["archive_sha256"],
                         hashlib.sha256((self.folder("auth") / archive).read_bytes()).hexdigest())

    def test_ci_prints_pins_only_for_verified_archive(self):
        folder = self.folder("auth")
        archive = folder / "auth-image.tar.gz"
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        image_id = next(line.split("=", 1)[1] for line in
                        (folder / "source.txt").read_text().splitlines()
                        if line.startswith("image_id="))
        base = [sys.executable, str(SCRIPT.with_name("verify-service-preview.py")),
                str(archive), "--service", "auth", "--commit", COMMIT,
                "--image-id", image_id, "--print-pins"]
        success = subprocess.run([*base, "--archive-sha256", digest],
                                 capture_output=True, text=True, check=True)
        self.assertIn(f"Preview pins: service=auth commit={COMMIT} "
                      f"image_id={image_id} archive_sha256={digest}", success.stdout)
        for extra in ([], ["--archive-sha256", "0" * 64]):
            with self.subTest(extra=extra):
                refused = subprocess.run([*base, *extra], capture_output=True, text=True)
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(refused.stdout, "")

    def signed_fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        manifest = root / "manifest"
        manifest.write_bytes(self.run_check().stdout.encode("ascii"))
        key = root / "synthetic-private.pem"
        pub = root / "public.der"
        sig = root / "manifest.sig"
        for command in (
            ["genpkey", "-algorithm", "ED25519", "-out", str(key)],
            ["pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(pub)],
            ["pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(manifest),
             "-out", str(sig)],
        ):
            subprocess.run(["openssl", *command], capture_output=True, check=True)
        return ("--signature", str(sig), "--signer-der", str(pub), "--signer-sha256",
                hashlib.sha256(pub.read_bytes()).hexdigest())

    def test_accepts_signature_and_independent_signer_pin(self):
        output = self.run_check()
        verified = self.run_check(args=self.signed_fixture())
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(verified.stdout, output.stdout)

    def test_rejects_untrusted_pin_and_incomplete_signature_arguments(self):
        args = self.signed_fixture()
        for invalid in (args[:-1] + ("f" * 64,), args[:2]):
            with self.subTest(invalid=invalid):
                run = self.run_check(args=invalid)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(run.stdout, "")

    def test_rejects_changed_archive_even_with_updated_local_checksum(self):
        args = self.signed_fixture()
        archive = self.folder("auth") / "auth-image.tar.gz"
        # An empty gzip member changes the archive bytes but not its image contents.
        with archive.open("ab") as stream:
            stream.write(gzip.compress(b""))
        self.write_checksums("auth")
        unsigned = self.run_check()
        self.assertEqual(unsigned.returncode, 0, unsigned.stderr)
        rejected = self.run_check(args=args)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(rejected.stdout, "")
        self.assertIn("signature verification failed", rejected.stderr)

    def test_rejects_unexpected_tree(self):
        self.rejected("source identity mismatch", tree="c" * 40)

    def test_rejects_mixed_commit_even_with_self_consistent_checksums(self):
        source = self.folder("rng") / "source.txt"
        source.write_text(source.read_text().replace(f"commit={COMMIT}", "commit=" + "c" * 40))
        self.write_checksums("rng")
        self.rejected("source identity mismatch")

    def test_rejects_missing_service(self):
        self.folder("id").rename(self.root / "unexpected")
        self.rejected("exactly four")

    def test_rejects_corrupt_archive_without_emitting_partial_inventory(self):
        with (self.folder("rng") / "rng-image.tar.gz").open("ab") as stream:
            stream.write(b"wrong checksum")
        self.rejected("archive SHA-256")

    def test_rejects_wrong_image_platform_even_with_consistent_checksums(self):
        self.make_image("rng", architecture="arm64")
        self.rejected("expected a Linux amd64 image")

    def test_rejects_symlink_instead_of_regular_artifact_file(self):
        archive = self.folder("id") / "id-image.tar.gz"
        other = self.root.parent / f"{self.root.name}-external"
        archive.rename(other)
        self.addCleanup(other.unlink)
        archive.symlink_to(other)
        self.rejected("not the expected file type")


if __name__ == "__main__":
    unittest.main()
