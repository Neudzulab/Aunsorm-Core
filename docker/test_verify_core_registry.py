import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location("verify_core_registry",
    Path(__file__).with_name("verify-core-registry.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RegistryTest(unittest.TestCase):
    def setUp(self):
        self.options = dict(registry_prefix="ghcr.io/example/aunsorm-core", expected_version="1.0.0",
                            expected_revision="1" * 40, public_key_file="/trusted/release.pub")
        self.manifest = dict(schema=1, version="1.0.0", revision="1" * 40, platform="linux/amd64",
                             images={service: "2" * 64 for service in module.SERVICES})
        self.run = Mock()

    def verify(self):
        return module.verify_manifest(json.dumps(self.manifest).encode(), run=self.run, **self.options)

    def test_every_exact_reference_requires_signature_and_release_annotations(self):
        images = self.verify()
        self.assertEqual(set(images), module.SERVICES)
        for service, call in zip(images, self.run.call_args_list, strict=True):
            self.assertEqual(call.args[0], ["cosign", "verify", "--key", "/trusted/release.pub",
                "-a", "version=1.0.0", "-a", "revision=" + "1" * 40,
                "-a", "platform=linux/amd64", "-a", "service=" + service, images[service]])
            self.assertTrue(call.kwargs["check"])

    def test_reject_unpinned_or_injected_values_before_any_registry_call(self):
        for key, value in (("version", "2.0.0"), ("revision", "3" * 40), ("platform", "linux/arm64"),
                           ("schema", True), ("images", {})):
            old, self.manifest[key] = self.manifest[key], value
            with self.assertRaises(ValueError):
                self.verify()
            self.manifest[key] = old
        self.manifest["images"]["auth"] = "latest"
        with self.assertRaises(ValueError):
            self.verify()
        self.run.assert_not_called()

    def test_reject_duplicate_field_and_cosign_error(self):
        with self.assertRaises(ValueError):
            module.verify_manifest(b'{"schema":1,"schema":1}', run=self.run, **self.options)
        self.run.side_effect = subprocess.CalledProcessError(1, ["cosign"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
