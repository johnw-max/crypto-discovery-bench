"""Portable profile source binding checks without a compiler or Docker."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import profile_source


class ProfileSourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "repository" / "environments"
        self.root.mkdir(parents=True)
        portable = self.root.parent / "portable"
        portable.mkdir()
        (portable / "prepare.py").write_text("# test replacement")
        self.observed = self.base / "observed"
        self.scratch = self.base / "scratch"
        self.scratch.mkdir()
        self.profile = {"profile_id": "test-linux", "overlay_lock_sha256": "a" * 64}
        self.source = {"unchanged.c": "a" * 64, "patched.c": "b" * 64}
        self.effective = {"unchanged.c": "a" * 64, "patched.c": "c" * 64}

    def add_case(self, tag, profile=None, bad_digest=False):
        case = self.observed / tag
        case.mkdir(parents=True)
        sealed = {}
        if profile is not None:
            raw = json.dumps(profile).encode()
            (case / "capability.json").write_bytes(raw)
            sealed["capability.json"] = "0" * 64 if bad_digest else hashlib.sha256(raw).hexdigest()
        (case / "files.json").write_text(json.dumps(sealed))

    def derive(self, repository, target):
        self.assertEqual(repository, self.root.parent)
        target.mkdir()
        (target / "portable-profile.json").write_text(json.dumps(self.profile))
        (target / "manifest.json").write_text(json.dumps(self.effective))
        return target

    def test_legacy_original_and_portable_only_effective_pins_derive_once(self):
        self.add_case("P01")
        self.add_case("P02", self.profile)
        self.add_case("P03", self.profile)
        with patch.object(profile_source.runpy, "run_path", return_value={"derive": self.derive}) as load:
            got = profile_source.for_cases(self.root, self.observed, ["P01", "P02", "P03"], self.source, self.scratch)
        self.assertEqual(got["P01"], set(self.source.values()))
        self.assertEqual(got["P02"], set(self.effective.values()))
        self.assertEqual(got["P03"], got["P02"])
        self.assertNotIn(self.source["patched.c"], got["P02"])
        load.assert_called_once_with(str(Path(profile_source.__file__).resolve().parents[1] / "portable" / "prepare.py"))

    def test_invalid_observed_profile_fails_closed(self):
        self.add_case("P02", {**self.profile, "overlay_lock_sha256": "0" * 64})
        with patch.object(profile_source.runpy, "run_path", return_value={"derive": self.derive}):
            with self.assertRaisesRegex(ValueError, "differs from verified"):
                profile_source.for_cases(self.root, self.observed, ["P02"], self.source, self.scratch)

    def test_changed_capability_digest_fails_before_derivation(self):
        self.add_case("P02", self.profile, bad_digest=True)
        with patch.object(profile_source.runpy, "run_path") as load:
            with self.assertRaisesRegex(ValueError, "source digest mismatch"):
                profile_source.for_cases(self.root, self.observed, ["P02"], self.source, self.scratch)
        load.assert_not_called()

    def test_unsealed_capability_rejected(self):
        self.add_case("P02")
        (self.observed / "P02" / "capability.json").write_text(json.dumps(self.profile))
        with self.assertRaisesRegex(ValueError, "source digest mismatch"):
            profile_source.for_cases(self.root, self.observed, ["P02"], self.source, self.scratch)

    def test_portable_derivation_failure_propagates_without_fallback(self):
        self.add_case("P02", self.profile)
        with patch.object(profile_source.runpy, "run_path", return_value={"derive": lambda *_: (_ for _ in ()).throw(ValueError("overlay inventory mismatch"))}):
            with self.assertRaisesRegex(ValueError, "overlay inventory mismatch"):
                profile_source.for_cases(self.root, self.observed, ["P02"], self.source, self.scratch)

if __name__ == "__main__":
    unittest.main()
