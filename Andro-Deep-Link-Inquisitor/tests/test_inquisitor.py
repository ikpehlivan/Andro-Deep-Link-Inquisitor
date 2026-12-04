#!/usr/bin/env python3
"""
Test suite for Android Deep Link Inquisitor.

Runs only against the synthetic sample manifest (fictitious example.com data) -
no real application is referenced. Standard-library unittest, no dependencies:

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import axml  # noqa: E402
import inquisitor as inq  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "AndroidManifest.sample.xml")


def load():
    root, source = inq.load_manifest_root(SAMPLE)
    model = inq.parse_manifest(root)
    findings = inq.analyze(model, collab=[])
    return model, findings, source


def by_component(findings):
    out = {}
    for f in findings:
        out.setdefault(f.component, []).append(f)
    return out


class TestModel(unittest.TestCase):
    def setUp(self):
        self.model, self.findings, self.source = load()

    def test_package_and_source(self):
        self.assertEqual(self.model["package"], "com.example.deeplinkdemo")
        self.assertEqual(self.source, "text-manifest")

    def test_component_count(self):
        self.assertEqual(len(self.model["components"]), 10)
        exported = [c for c in self.model["components"] if c.exported and c.enabled]
        self.assertEqual(len(exported), 9)  # everything except PrivateActivity

    def test_weak_custom_permission_detected(self):
        self.assertIn("com.example.deeplinkdemo.permission.NORMAL",
                      self.model["weak_custom_permissions"])
        self.assertNotIn("com.example.deeplinkdemo.permission.SIGNED",
                         self.model["weak_custom_permissions"])


class TestClassification(unittest.TestCase):
    def setUp(self):
        self.model, self.findings, _ = load()
        self.fc = by_component(self.findings)

    def _sev(self, component, title_contains):
        for f in self.fc.get(component, []):
            if title_contains.lower() in f.title.lower():
                return f.severity
        return None

    def test_private_activity_never_reported(self):
        self.assertNotIn("com.example.deeplinkdemo.ui.PrivateActivity", self.fc)

    def test_unverified_https_is_high(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.ui.WebDeepLinkActivity", "deep link"),
            "HIGH")

    def test_verified_applink_is_low(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.ui.AppLinkActivity", "deep link"),
            "LOW")

    def test_custom_scheme_is_medium(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.ui.OpenActivity", "deep link"),
            "MEDIUM")

    def test_signature_guarded_is_low(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.ui.GuardedActivity", "deep link"),
            "LOW")

    def test_redirect_path_flags_intent_redirection(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.ui.RedirectActivity", "intent-redirection"),
            "HIGH")

    def test_open_activity_not_flagged_redirect(self):
        # exampleapp://open must NOT be flagged as a redirect candidate
        self.assertIsNone(
            self._sev("com.example.deeplinkdemo.ui.OpenActivity", "intent-redirection"))

    def test_exported_provider_is_high(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.data.ExportedProvider", "contentprovider"),
            "HIGH")

    def test_exported_service_is_medium(self):
        self.assertEqual(
            self._sev("com.example.deeplinkdemo.svc.ExportedService", "service"),
            "MEDIUM")

    def test_implicit_export_noted(self):
        legacy = self.fc["com.example.deeplinkdemo.ui.LegacyActivity"]
        self.assertTrue(any("implicit" in f.detail.lower() for f in legacy))


class TestHelpers(unittest.TestCase):
    def test_qualify(self):
        self.assertEqual(inq._qualify(".ui.A", "com.x"), "com.x.ui.A")
        self.assertEqual(inq._qualify("Bare", "com.x"), "com.x.Bare")
        self.assertEqual(inq._qualify("com.y.Full", "com.x"), "com.y.Full")

    def test_redirect_regex_word_boundary(self):
        # "delivery" contains 'r' but is not a redirect token
        self.assertFalse(inq.REDIRECT_RE.search("myapp://delivery"))
        self.assertTrue(inq.REDIRECT_RE.search("myapp://auth/redirect"))
        self.assertTrue(inq.REDIRECT_RE.search("https://x.example/go?return_to=y"))

    def test_build_uris_scheme_host_path(self):
        f = inq.IntentFilter(datas=[inq.DataSpec(scheme="https", host="x.example",
                                                 pathPrefix="/p")])
        self.assertEqual(inq.build_uris(f), ["https://x.example/p"])

    def test_build_uris_scheme_only(self):
        f = inq.IntentFilter(datas=[inq.DataSpec(scheme="myapp")])
        self.assertEqual(inq.build_uris(f), ["myapp://"])

    def test_adb_poc_shape(self):
        poc = inq.adb_poc("myapp://x", "com.example.app")
        self.assertIn("am start -W -a android.intent.action.VIEW", poc)
        self.assertTrue(poc.endswith("com.example.app"))


class TestAXMLHeaderGuard(unittest.TestCase):
    def test_rejects_non_axml(self):
        with self.assertRaises(axml.AXMLError):
            axml.parse(b"not a binary manifest at all")


# --------------------------------------------------------------------------- #
# Minimal AXML *encoder* (test scaffolding only) so the binary decode path is
# exercised on bytes we fully control - no real APK involved. Attribute names
# are stored as plain strings, so the resource-map path is not required here.
# --------------------------------------------------------------------------- #
import struct  # noqa: E402


def _encode_string_pool(strings):
    blob = b""
    offsets = []
    for s in strings:
        offsets.append(len(blob))
        b = s.encode("utf-8")
        blob += bytes([len(s), len(b)]) + b + b"\x00"
    while len(blob) % 4:
        blob += b"\x00"
    count = len(strings)
    strings_start = 28 + count * 4
    chunk_size = strings_start + len(blob)
    out = struct.pack("<HHI", 0x0001, 28, chunk_size)
    out += struct.pack("<IIIII", count, 0, 0x0100, strings_start, 0)  # UTF8 flag
    out += b"".join(struct.pack("<I", o) for o in offsets)
    return out + blob


def _encode_start(name_idx, attrs):
    # attrs: list of (name_idx, raw_value_idx)
    body = struct.pack("<II", 0xFFFFFFFF, name_idx)
    body += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
    for nm, raw in attrs:
        body += struct.pack("<IIIHBBI", 0xFFFFFFFF, nm, raw, 8, 0, 0x03, 0)
    return struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body


def _encode_end(name_idx):
    return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx)


def _build_mini_axml():
    # <manifest package="com.example.mini"><application>
    #   <activity name=".A" exported="true"><intent-filter>
    #     <action name="android.intent.action.VIEW"/><data scheme="miniapp"/>
    strings = [
        "manifest", "application", "activity", "intent-filter", "action", "data",
        "package", "name", "exported", "scheme",
        "com.example.mini", ".A", "true",
        "android.intent.action.VIEW", "miniapp",
    ]
    idx = {s: i for i, s in enumerate(strings)}
    body = b""
    body += _encode_start(idx["manifest"], [(idx["package"], idx["com.example.mini"])])
    body += _encode_start(idx["application"], [])
    body += _encode_start(idx["activity"],
                          [(idx["name"], idx[".A"]), (idx["exported"], idx["true"])])
    body += _encode_start(idx["intent-filter"], [])
    body += _encode_start(idx["action"], [(idx["name"], idx["android.intent.action.VIEW"])])
    body += _encode_end(idx["action"])
    body += _encode_start(idx["data"], [(idx["scheme"], idx["miniapp"])])
    body += _encode_end(idx["data"])
    body += _encode_end(idx["intent-filter"])
    body += _encode_end(idx["activity"])
    body += _encode_end(idx["application"])
    body += _encode_end(idx["manifest"])

    pool = _encode_string_pool(strings)
    payload = pool + body
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


class TestBinaryAXML(unittest.TestCase):
    def setUp(self):
        self.root = axml.parse(_build_mini_axml())
        self.model = inq.parse_manifest(self.root)

    def test_binary_package(self):
        self.assertEqual(self.model["package"], "com.example.mini")

    def test_binary_component_and_scheme(self):
        comps = self.model["components"]
        self.assertEqual(len(comps), 1)
        act = comps[0]
        self.assertEqual(act.name, "com.example.mini.A")
        self.assertTrue(act.exported)
        schemes = [d.scheme for f in act.filters for d in f.datas]
        self.assertIn("miniapp", schemes)

    def test_binary_findings(self):
        findings = inq.analyze(self.model, collab=[])
        self.assertTrue(any("miniapp://" == (f.uri or "") for f in findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
