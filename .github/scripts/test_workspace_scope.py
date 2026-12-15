import unittest

from workspace_scope import offline_only, requires_workspace


class WorkspaceScopeTests(unittest.TestCase):
    def test_allowlisted_pr(self):
        self.assertFalse(requires_workspace("pull_request", [
            "README.md", "docs/src/guide.md",
            "research/spectral-analyzer/analyzer.py",
            "research/sasrl/results.json",
        ]))

    def test_build_and_unknown_changes(self):
        for path in (
            "Cargo.toml", "Cargo.lock", "crates/core/src/lib.rs",
            "crates/core/tests/calibration_v2_research.rs",
            "crates/core/README.md", "fuzz/Cargo.lock",
            ".github/workflows/pqc-validation.yml", ".github/scripts/workspace_scope.py",
            ".cargo/config.toml", "rust-toolchain.toml", "docker/Dockerfile.pqc",
            "research/spectral-analyzer/Cargo.toml", "research/new/script.py",
            "scripts/build.py", "AGENTS.md", "docs/../Cargo.toml",
        ):
            with self.subTest(path=path):
                self.assertTrue(requires_workspace("pull_request", ["README.md", path]))

    def test_fail_closed_and_non_pr(self):
        self.assertTrue(requires_workspace("pull_request", []))
        self.assertTrue(requires_workspace("pull_request", None))
        for event in ("push", "schedule", "workflow_dispatch", ""):
            self.assertTrue(requires_workspace(event, ["README.md"]))
        self.assertFalse(offline_only("/docs/guide.md"))

    def test_rename_old_path_requires_build(self):
        self.assertTrue(requires_workspace("pull_request", [
            "crates/core/src/lib.rs", "docs/old.md",
        ]))


if __name__ == "__main__":
    unittest.main()
