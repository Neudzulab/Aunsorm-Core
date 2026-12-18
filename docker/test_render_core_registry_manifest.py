import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = load("render-core-registry-manifest")
verifier = load("verify-core-registry")


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.prefix = "ghcr.io/example/aunsorm-core"
        self.options = dict(registry_prefix=self.prefix, version="1.0.0", revision="1" * 40,
                            platform="linux/amd64")
        self.refs = [f"{service}={self.prefix}-{service}@sha256:{index:064x}"
                     for index, service in enumerate(generator.SERVICES, 1)]

    def test_deterministic_output_consumed_by_public_verifier(self):
        rendered = generator.render_manifest(**self.options, references=self.refs)
        self.assertEqual(rendered, generator.render_manifest(**self.options, references=self.refs[::-1]))
        run = Mock()
        images = verifier.verify_manifest(rendered.encode(), registry_prefix=self.prefix,
            expected_version="1.0.0", expected_revision="1" * 40, public_key_file="/trusted/key.pub", run=run)
        self.assertEqual(images, dict(ref.split("=", 1) for ref in self.refs))
        self.assertEqual(run.call_count, 5)
        self.assertEqual(json.loads(rendered)["schema"], 1)

    def test_reject_wrong_registry_service_tags_duplicates_and_missing(self):
        auth, *rest = self.refs
        for refs in ([auth, auth, *rest[:-1]], rest, [auth.replace("example", "other"), *rest],
                     [auth.replace("@sha256:", ":latest-"), *rest],
                     [auth.replace("-auth@", "-clock@"), *rest],
                     [auth.replace("@sha256:", "@sha512:"), *rest]):
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                generator.render_manifest(**self.options, references=refs)
        with self.assertRaises(ValueError):
            generator.render_manifest(**{**self.options, "platform": "linux/arm64"}, references=self.refs)
