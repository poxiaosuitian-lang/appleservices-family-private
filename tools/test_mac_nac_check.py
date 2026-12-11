"""Offline regression tests for tools/mac-nac-check.py."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("mac-nac-check.py")
REPO_ROOT = SCRIPT.parents[1]

spec = importlib.util.spec_from_file_location("mac_nac_check", SCRIPT)
mac_nac_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mac_nac_check)


class MacNacCheckTests(unittest.TestCase):
    def test_build_apple_ca_bundle_reads_utf8_go_source_in_non_utf8_mode(self):
        # gsa/apple_root_ca.go contains UTF-8 Chinese error messages, which fail
        # to decode under Windows legacy code pages (e.g. cp936) unless explicit
        # UTF-8 encoding is passed.
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["PYTHONUTF8"] = "0"
            code = (
                "import importlib.util, pathlib; "
                f"script = pathlib.Path({str(SCRIPT)!r}); "
                "spec = importlib.util.spec_from_file_location('mac_nac_check', script); "
                "mod = importlib.util.module_from_spec(spec); "
                "spec.loader.exec_module(mod); "
                f"bundle = mod.build_apple_ca_bundle(pathlib.Path({str(REPO_ROOT)!r}), pathlib.Path({tmp!r})); "
                "text = bundle.read_text(encoding='utf-8'); "
                "assert text.count('-----BEGIN CERTIFICATE-----') >= 2, 'missing Apple roots'"
            )
            result = subprocess.run(
                [sys.executable, "-X", "utf8=0", "-c", code],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                f"non-UTF-8 Python failed to build Apple CA bundle: {result.stderr}",
            )

    def test_build_apple_ca_bundle_includes_legacy_and_g3_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = mac_nac_check.build_apple_ca_bundle(REPO_ROOT, Path(tmp))
            text = bundle.read_text(encoding="utf-8")
            g3 = (REPO_ROOT / "gsa" / "apple_root_ca_g3.pem").read_text(encoding="utf-8").strip()
            self.assertIn(g3, text)
            self.assertIn("-----BEGIN CERTIFICATE-----", text)


if __name__ == "__main__":
    unittest.main()
