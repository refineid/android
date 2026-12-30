#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/push-scope.py."""

import importlib.util
import pathlib
import runpy
import unittest

SPEC = importlib.util.spec_from_file_location(
    "push_scope",
    pathlib.Path(__file__).with_name("push-scope.py"),
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class NumericFixtureTest(unittest.TestCase):
    def test_hex_decoder_in_test_source(self):
        check = runpy.run_path(str(pathlib.Path(__file__).with_name(
            "check-numbers.py")))["check_kotlin_numbers"]
        for source in ("test", "androidTest", "testFixtures", "testDebug"):
            path = pathlib.Path("app", "src", source, "Fixture.kt")
            for data in (b'"9000".hexToByteArray()', b'fixture\n .decodeHex ()',
                         b'HexFormat.of().parseHex("9000")', b'x.hexToByteArray /*why*/ ()',
                         b'import kotlin.text.hexToByteArray as x', b'"${x.decodeHex()}"'):
                with self.subTest(path=path, data=data), self.assertRaises(SystemExit):
                    check(path, data)
            check(path, b'// decodeHex()\n /* nested /*1*/ parseHex() */ "decodeHex()"')
            check(path, b'"""hexToByteArray()"""')
            check(path, b'byteArrayOf(SUCCESS, NO_INFORMATION)')
        check(pathlib.Path("app/src/main/Decoder.kt"), b'input.hexToByteArray()')

    def test_no_handwritten_rsa_or_card_hex_tables(self):
        check = runpy.run_path(str(pathlib.Path(__file__).with_name(
            "check-numbers.py")))["check_kotlin_numbers"]
        core = pathlib.Path("app/src/main/java/fi/refineid/android/core/Verifier.kt")
        for data in (b"value.modPow(e, n)", b"key::modPow", b"key.`modPow`(e, n)",
                     b"prefix.hexToByteArray()", b"import kotlin.text.hexToByteArray as bytes"):
            with self.subTest(data=data), self.assertRaises(SystemExit):
                check(core, data)
        check(core, b'/* modPow */ verifyCardRsaPrehash(spki, profile, digest, signature)')
        check(core.parent.parent / "rapp/Pairing.kt", b'key.hexToByteArray()')


class PushScopeTest(unittest.TestCase):
    def test_meta_only_stays_in_meta_lane(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            ["git/hook/pre-push", "Scripts/DocumentationGate.py"]
        )
        self.assertEqual(lane, "meta")
        self.assertEqual(crates, [])
        self.assertFalse(dss)
        self.assertTrue(py_scripts)
        self.assertTrue(shell)

    def test_policy_changes_run_the_full_gate(self):
        for path in ["config/detekt/numbers.yml", "config/detekt/detekt.yml",
                     "tools/check-numbers.py", "tools/push-scope.py",
                     "tools/verify-commit.sh", "tools/verify-push.sh"]:
            with self.subTest(path=path):
                self.assertEqual(MOD.classify([path])[0], "full")

    def test_dss_script_triggers_dss_gate(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(["tools/dss-gate.sh"])
        self.assertEqual(lane, "meta")
        self.assertEqual(crates, [])
        self.assertTrue(dss)
        self.assertTrue(py_scripts)
        self.assertTrue(shell)

    def test_single_rust_crate_is_scoped(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            ["native/refineid-android-core/src/contactless.rs"]
        )
        self.assertEqual(lane, "rust")
        self.assertEqual(crates, ["native/refineid-android-core"])
        self.assertFalse(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_signature_bindings_run_host_jvm_and_dss(self):
        lane, _, dss, *_ = MOD.classify(["native/refineid-doc-sign-android/src/lib.rs"])
        self.assertEqual(lane, "full")
        self.assertTrue(dss)

    def test_retry_policy_requires_kotlin_checks(self):
        for file in ("examples/pin_retry_policy.rs", "src/pin_status.rs", "src/card_management.rs"):
            with self.subTest(file=file):
                lane, *_ = MOD.classify([f"native/refineid-android-core/{file}"])
                self.assertEqual(lane, "full")

    def test_portrait_bridge_requires_host_jvm_checks(self):
        for file in ("portrait.rs", "travel.rs"):
            lane, *_ = MOD.classify([f"native/refineid-android-core/src/{file}"])
            self.assertEqual(lane, "full")

    def test_doc_sign_rust_crate_enables_dss(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            ["native/refineid-doc-sign-android/src/sign.rs"]
        )
        self.assertEqual(lane, "rust")
        self.assertEqual(crates, ["native/refineid-doc-sign-android"])
        self.assertTrue(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_core_submodule_triggers_full_and_dss(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(["core"])
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertTrue(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_kotlin_source_uses_kotlin_lane(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            ["app/src/main/java/fi/refineid/android/ui/MainScreen.kt"]
        )
        self.assertEqual(lane, "kotlin")
        self.assertEqual(crates, [])
        self.assertFalse(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_docsign_kotlin_source_uses_kotlin_lane_with_dss(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            ["app/src/main/java/fi/refineid/android/docsign/Signer.kt"]
        )
        self.assertEqual(lane, "kotlin")
        self.assertEqual(crates, [])
        self.assertTrue(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_gradle_build_file_triggers_full(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(["app/build.gradle.kts"])
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertFalse(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_mixed_kotlin_and_rust_triggers_full(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(
            [
                "app/src/main/java/fi/refineid/android/ui/MainScreen.kt",
                "native/refineid-rapp-android/src/lib.rs",
            ]
        )
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertFalse(dss)
        self.assertFalse(py_scripts)
        self.assertFalse(shell)

    def test_unknown_scope_falls_back_to_full_and_dss(self):
        lane, crates, dss, py_scripts, shell = MOD.classify(None)
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertTrue(dss)
        self.assertTrue(py_scripts)
        self.assertTrue(shell)


if __name__ == "__main__":
    unittest.main()
