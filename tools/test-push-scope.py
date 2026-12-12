#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/push-scope.py."""

import importlib.util
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location(
    "push_scope",
    pathlib.Path(__file__).with_name("push-scope.py"),
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class PushScopeTest(unittest.TestCase):
    def test_meta_only_stays_in_meta_lane(self):
        lane, crates, dss = MOD.classify(["git/hook/pre-push", "Scripts/DocumentationGate.py"])
        self.assertEqual(lane, "meta")
        self.assertEqual(crates, [])
        self.assertFalse(dss)

    def test_dss_script_triggers_dss_gate(self):
        lane, crates, dss = MOD.classify(["tools/dss-gate.sh"])
        self.assertEqual(lane, "meta")
        self.assertEqual(crates, [])
        self.assertTrue(dss)

    def test_single_rust_crate_is_scoped(self):
        lane, crates, dss = MOD.classify(["native/refineid-android-core/src/contactless.rs"])
        self.assertEqual(lane, "rust")
        self.assertEqual(crates, ["native/refineid-android-core"])
        self.assertFalse(dss)

    def test_doc_sign_rust_crate_enables_dss(self):
        lane, crates, dss = MOD.classify(["native/refineid-doc-sign-android/src/sign.rs"])
        self.assertEqual(lane, "rust")
        self.assertEqual(crates, ["native/refineid-doc-sign-android"])
        self.assertTrue(dss)

    def test_core_submodule_triggers_full_and_dss(self):
        lane, crates, dss = MOD.classify(["core"])
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertTrue(dss)

    def test_kotlin_source_triggers_full(self):
        lane, crates, dss = MOD.classify(["app/src/main/java/fi/refineid/android/ui/MainScreen.kt"])
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertFalse(dss)

    def test_unknown_scope_falls_back_to_full_and_dss(self):
        lane, crates, dss = MOD.classify(None)
        self.assertEqual(lane, "full")
        self.assertEqual(crates, MOD.ALL_CRATES)
        self.assertTrue(dss)


if __name__ == "__main__":
    unittest.main()
