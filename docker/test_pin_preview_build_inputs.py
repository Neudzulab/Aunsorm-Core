"""The CI preview uses the last verified manifests and changes no Docker steps."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


DIRECTORY = Path(__file__).resolve().parent
MODULE = runpy.run_path(str(DIRECTORY / "pin-preview-build-inputs.py"))
INPUTS = MODULE["INPUTS"]
PIN = MODULE["pin_inputs"]


class PreviewInputsTest(unittest.TestCase):
    def test_all_four_preview_recipes_pin_exact_inputs_and_keep_other_lines(self):
        for service in ("auth", "e2ee", "id", "rng"):
            with self.subTest(service=service):
                source = (DIRECTORY / f"Dockerfile.{service}").read_bytes().decode("utf-8")
                with tempfile.TemporaryDirectory() as temp:
                    dockerfile = Path(temp) / "Dockerfile"
                    dockerfile.write_bytes(source.encode("utf-8"))
                    subprocess.run([sys.executable, MODULE["__file__"], str(dockerfile)], check=True)
                    pinned = dockerfile.read_bytes().decode("utf-8")
                reconstructed = pinned
                for original, replacement in INPUTS:
                    self.assertEqual(pinned.splitlines().count(replacement), 1)
                    reconstructed = reconstructed.replace(replacement, original)
                self.assertEqual(reconstructed, source)

    def test_accepts_both_final_newline_forms_without_normalizing(self):
        original = (DIRECTORY / "Dockerfile.auth").read_bytes().decode("utf-8").rstrip("\n")
        for ending in ("", "\n"):
            with self.subTest(ending=repr(ending)), tempfile.TemporaryDirectory() as temp:
                dockerfile = Path(temp) / "Dockerfile"
                dockerfile.write_bytes((original + ending).encode("utf-8"))
                subprocess.run([sys.executable, MODULE["__file__"], str(dockerfile)], check=True)
                self.assertEqual(dockerfile.read_bytes().endswith(b"\n"), bool(ending))

    def test_changed_or_added_input_requires_review(self):
        source = (DIRECTORY / "Dockerfile.auth").read_text(encoding="utf-8")
        for modified in (
            source.replace("rustlang/rust:nightly", "rustlang/rust:latest"),
            source + "\nFROM busybox AS extra\n",
            "\n" + source,
        ):
            with self.subTest(modified=modified[:90]):
                with self.assertRaisesRegex(ValueError, "inputs changed"):
                    PIN(modified)


if __name__ == "__main__":
    unittest.main()
