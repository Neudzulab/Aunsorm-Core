"""The CI preview uses the last verified manifests and changes no Docker steps."""
from pathlib import Path
import runpy
import unittest


DIRECTORY = Path(__file__).resolve().parent
MODULE = runpy.run_path(str(DIRECTORY / "pin-preview-build-inputs.py"))
INPUTS = MODULE["INPUTS"]
PIN = MODULE["pin_inputs"]


class PreviewInputsTest(unittest.TestCase):
    def test_all_four_preview_recipes_pin_exact_inputs_and_keep_other_lines(self):
        for service in ("auth", "e2ee", "id", "rng"):
            with self.subTest(service=service):
                source = (DIRECTORY / f"Dockerfile.{service}").read_text(encoding="utf-8")
                pinned = PIN(source)
                reconstructed = pinned
                for original, replacement in INPUTS:
                    self.assertEqual(pinned.splitlines().count(replacement), 1)
                    reconstructed = reconstructed.replace(replacement, original)
                self.assertEqual(reconstructed, source)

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
