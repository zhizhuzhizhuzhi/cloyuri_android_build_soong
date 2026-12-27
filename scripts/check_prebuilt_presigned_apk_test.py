#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ensure a pinned preprocessed input only permits its own compressed DEX."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

import check_prebuilt_presigned_apk as checker


class CompressedDexPinTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.apk = Path(directory.name) / 'system.apk'
        self.stamp = Path(directory.name) / 'check.stamp'
        self.policy = ['--privileged', '--preprocessed', '--uncompress-priv-app-dex']
        self.write_apk()

    def write_apk(self, compressed=True, bad_jni=False):
        with zipfile.ZipFile(self.apk, 'w') as z:
            method = zipfile.ZIP_DEFLATED if compressed else zipfile.ZIP_STORED
            z.writestr('classes.dex', b'dex', compress_type=method)
            z.writestr('lib/arm64-v8a/libjni.so', b'lib',
                       compress_type=zipfile.ZIP_DEFLATED if bad_jni else zipfile.ZIP_STORED)
        self.pin = hashlib.sha256(self.apk.read_bytes()).hexdigest()

    def check(self, pin=None, align=0):
        args = ['check', '--zipalign', 'zipalign', *self.policy]
        if pin is not None:
            args.extend(['--compressed-dex-apk-sha256', pin])
        args.extend([str(self.apk), str(self.stamp)])
        with mock.patch.object(sys, 'argv', args), mock.patch.object(checker.subprocess, 'run') as run:
            run.return_value.returncode = align
            checker.main()
            run.assert_called_once_with(['zipalign', '-c', '-p', '4', str(self.apk)],
                                        stdout=checker.subprocess.DEVNULL)

    def test_matching_pin(self):
        self.check(self.pin)
        self.assertTrue(self.stamp.exists())

    def test_default_still_rejects_compressed_dex(self):
        with self.assertRaisesRegex(SystemExit, 'compressed dex files'):
            self.check()

    def test_changed_apk(self):
        old_pin = self.pin
        with zipfile.ZipFile(self.apk, 'a') as z:
            z.writestr('res/raw/other', b'test')
        with self.assertRaisesRegex(SystemExit, 'differs from pinned'):
            self.check(old_pin)

    def test_alignment_still_required(self):
        with self.assertRaisesRegex(SystemExit, 'alignment'):
            self.check(self.pin, align=1)

    def test_stored_jni_still_required(self):
        self.write_apk(bad_jni=True)
        with self.assertRaisesRegex(SystemExit, 'compressed JNI'):
            self.check(self.pin)

    def test_obsolete_pin(self):
        self.write_apk(compressed=False)
        with self.assertRaisesRegex(SystemExit, 'no longer needs'):
            self.check(self.pin)

    def test_policy_must_be_explicit(self):
        flags = self.policy.copy()
        for omit in flags + [None]:
            self.policy = ([f for f in flags if f != omit] if omit
                           else flags + ['--skip-preprocessed-apk-checks'])
            with self.subTest(omit=omit), self.assertRaisesRegex(SystemExit, 'Invalid compressed'):
                self.check(self.pin)
        self.assertFalse(self.stamp.exists())


if __name__ == '__main__':
    unittest.main()
