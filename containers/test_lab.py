"""Focused preparation subprocess contract checks (no compiler or engine needed)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import lab


class BuildTests(unittest.TestCase):
    def test_cold_build_has_no_fixed_deadline_and_keeps_offline_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            source, out = scratch / "role.go", scratch / "role"
            out.write_bytes(b"compiled")
            with patch.dict(os.environ, {"GOOS": "windows", "GOARCH": "386", "GOFLAGS": "other"}), \
                    patch.object(lab.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b'', b'')) as run:
                self.assertEqual(lab.go_build("trusted-go", source, out, scratch, target="amd64"), b"compiled")
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["trusted-go", "build", "-trimpath", "-buildvcs=false", "-p=2",
                                       "-ldflags=-s -w", "-o", out, source])
            self.assertIsNone(kwargs.get("timeout"))
            self.assertEqual(kwargs["input"], b"")
            self.assertTrue(kwargs["capture_output"])
            self.assertFalse(kwargs["check"])
            for key, value in {"GOENV": "off", "GOWORK": "off", "GOPROXY": "off", "GOSUMDB": "off",
                               "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "",
                               "GOCACHE": str(scratch / "cache"), "GOTMPDIR": str(scratch),
                               "GOPATH": str(scratch / "gopath"), "GOMODCACHE": str(scratch / "mod"),
                               "GOMAXPROCS": "2", "GOOS": "linux", "GOARCH": "amd64"}.items():
                self.assertEqual(kwargs["env"][key], value)

    def test_compiler_failure_is_not_success(self):
        with patch.object(lab.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, b"", b"error")):
            with self.assertRaisesRegex(ValueError, "local build failed for role.go: error"):
                lab.go_build("go", Path("role.go"), Path("role"), Path("scratch"))

    def test_interrupt_propagates_without_retry(self):
        with patch.object(lab.subprocess, "run", side_effect=KeyboardInterrupt) as run:
            with self.assertRaises(KeyboardInterrupt):
                lab.go_build("go", Path("role.go"), Path("role"), Path("scratch"))
            run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
