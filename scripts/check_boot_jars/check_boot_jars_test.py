# SPDX-License-Identifier: Apache-2.0
"""Check the package policy using dexdump XML test doubles."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import check_boot_jars as checker


class BootJarPackageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "platform.txt"
        self.base.write_text(r"android\..*" + "\n")
        self.board = self.root / "device.txt"
        self.board.write_text("device.jar org.example.extension\n")

    def check(self, jars, board=True):
        inputs = ["dexdump", str(self.base)]
        if board:
            inputs.extend(["--device-packages", str(self.board)])

        def dump(args, **kwargs):
            self.assertEqual(["dexdump", "-l", "xml"], args[:3])
            self.assertNotIn("shell", kwargs)
            package = jars[args[3]]
            xml = f'<api><package name="{package}"><class name="Example"/></package></api>'
            return checker.subprocess.CompletedProcess(args, 0, stdout=xml.encode())

        with patch.object(checker.subprocess, "run", side_effect=dump), \
                contextlib.redirect_stderr(io.StringIO()):
            return checker.main(inputs + list(jars))

    def test_default_platform_list(self):
        self.assertEqual(0, self.check({"core.jar": "android.os"}, board=False))
        self.assertEqual(1, self.check({"device.jar": "org.example.extension"}, board=False))

    def test_exact_package_only_for_selected_jar(self):
        self.assertEqual(0, self.check({"with space/device.jar": "org.example.extension",
                                        "other.jar": "android.os"}))
        self.assertEqual(1, self.check({"device.jar": "org.example.extension.internal"}))
        self.assertEqual(1, self.check({"device.jar": "android.os",
                                        "other.jar": "org.example.extension"}))

    def test_reject_unknown_or_ambiguous_jar(self):
        self.assertEqual(1, self.check({"other.jar": "android.os"}))
        self.assertEqual(1, self.check({"a/device.jar": "android.os",
                                        "b/device.jar": "android.os"}))

    def test_reject_bad_rows(self):
        for row in ("device.jar .*", "../device.jar org.example", "device.jar a.b extra",
                    "device.jar a.b\ndevice.jar a.b"):
            with self.subTest(row=row):
                self.board.write_text(row)
                self.assertEqual(1, self.check({"device.jar": "android.os"}))


if __name__ == "__main__":
    unittest.main()
