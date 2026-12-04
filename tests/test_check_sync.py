#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for lab/check_sync.py — the dataset sync comparator (chantier 46).

Run from the repository root:
    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "lab"))

import check_sync  # noqa: E402


class TestWalkNoise(unittest.TestCase):
    """The deep comparator ignores per-run noise, enforces everything else."""

    def test_noise_fields_ignored(self):
        a = dict(generated_at="2026-12-05T10:00:00+00:00",
                 expires="2036-12-05T10:00:00+00:00",
                 spki_sha256="ab" * 32, score=81)
        b = dict(generated_at="2026-12-04T09:00:00+00:00",
                 expires="2036-11-30T10:50:38+00:00",
                 spki_sha256="cd" * 32, score=81)
        diffs = []
        check_sync.walk(a, b, "x", diffs)
        self.assertEqual(diffs, [])

    def test_noise_key_presence_is_enforced(self):
        # if the engine stops emitting a field, that is a real change
        a = dict(expires="2036-01-01", score=81)
        b = dict(score=81)
        diffs = []
        check_sync.walk(a, b, "x", diffs)
        self.assertEqual(len(diffs), 1)
        self.assertIn("expires", diffs[0])
        self.assertIn("fresh-export-only", diffs[0])  # present only in fresh
        # … and a field the dataset hand-added that the engine never emits
        diffs = []
        check_sync.walk(dict(score=81), b, "x", diffs)
        self.assertEqual(diffs, [])
        diffs = []
        check_sync.walk(dict(score=81), dict(score=81, expires="t"), "x", diffs)
        self.assertEqual(len(diffs), 1)
        self.assertIn("committed-dataset-only", diffs[0])

    def test_real_divergence_reported_with_path(self):
        a = dict(priorities=[dict(rank=1, score=81)])
        b = dict(priorities=[dict(rank=1, score=80)])
        diffs = []
        check_sync.walk(a, b, "report.json", diffs)
        self.assertEqual(diffs, ["report.json.priorities[0].score: "
                                 "81 (fresh) vs 80 (committed)"])

    def test_spki_evidence_normalized_everywhere(self):
        a = dict(evidence="spki-sha256:76cc3ba8f008", type="serves")
        b = dict(evidence="spki-sha256:528f845ca953", type="serves")
        diffs = []
        check_sync.walk(a, b, "edge", diffs)
        self.assertEqual(diffs, [])

    def test_evidence_substring_inside_larger_string_normalized(self):
        a = dict(note="link spki-sha256:0123456789ab end")
        b = dict(note="link spki-sha256:fedcba987654 end")
        diffs = []
        check_sync.walk(a, b, "edge", diffs)
        self.assertEqual(diffs, [])

    def test_list_length_divergence(self):
        diffs = []
        check_sync.walk([1, 2], [1, 2, 3], "assets", diffs)
        self.assertEqual(diffs, ["assets: length 2 (fresh) vs 3 (committed)"])

    def test_type_divergence(self):
        diffs = []
        check_sync.walk("1024", 1024, "key_size", diffs)
        self.assertEqual(len(diffs), 1)
        self.assertIn("type", diffs[0])


class TestMarkdownNormalize(unittest.TestCase):
    def test_generated_line_is_noise(self):
        a = "**Generated:** 2026-12-05 19:58 UTC  \nScope: lab://"
        b = "**Generated:** 2026-11-30 10:50 UTC  \nScope: lab://"
        self.assertEqual(check_sync.normalize_md(a), check_sync.normalize_md(b))

    def test_report_rows_are_not_noise(self):
        a = "| 9 | private-key | ec | 256 | lab://a.key |"
        b = "| 9 | private-key | rsa | 3072 | lab://a.key |"
        self.assertNotEqual(check_sync.normalize_md(a),
                            check_sync.normalize_md(b))

    def test_inline_spki_hex_is_noise(self):
        a = "edge evidence spki-sha256:0123456789ab here"
        b = "edge evidence spki-sha256:ffffffffffff here"
        self.assertEqual(check_sync.normalize_md(a), check_sync.normalize_md(b))


def write_dataset(root, engine="harch-crypto-engine/0.2.0", key_size=2048,
                  score=81):
    """Write a minimal but complete dataset (all six engine files)."""
    os.makedirs(root, exist_ok=True)
    asset = dict(kind="certificate", location="lab://certs/a.pem",
                 algorithm="rsa", key_size=key_size,
                 expires="2036-12-05T10:00:00+00:00",
                 spki_sha256="ab" * 32)
    json.dump(dict(engine=engine, scope="lab://", assets=[asset]),
              open(os.path.join(root, "inventory.json"), "w"))
    json.dump(dict(engine=engine, scope="lab://", generated_at="t1",
                   summary=dict(total=1), priorities=[
                       dict(rank=1, score=score, deadline=2030,
                            asset=asset, reasons=["r"])]),
              open(os.path.join(root, "report.json"), "w"))
    json.dump(dict(schema="harch-crypto-dependency-graph/1.0",
                   engine=engine, generated_at="t1", nodes=[],
                   edges=[dict(id="e1", type="serves",
                               evidence="spki-sha256:0123456789ab")],
                   chains=[]),
              open(os.path.join(root, "graph.json"), "w"))
    json.dump(dict(generated_at="t1", assets=[dict(expires="t2")]),
              open(os.path.join(root, "cbom.json"), "w"))
    json.dump({"lab://certs/a.pem": dict(sensitivity=3)},
              open(os.path.join(root, "register.json"), "w"))
    with open(os.path.join(root, "report.md"), "w") as f:
        f.write("**Generated:** 2026-12-05 19:58 UTC  \n"
                "| 1 | certificate | rsa | %d | lab://certs/a.pem |\n"
                % key_size)


class TestMainExitCodes(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="check_sync_")
        self.fresh = os.path.join(self._tmp, "fresh")
        write_dataset(self.fresh)

    def _committed(self, **kw):
        d = os.path.join(self._tmp, "dataset")
        import shutil
        if os.path.exists(d):
            shutil.rmtree(d)
        write_dataset(d, **kw)
        return d

    def test_in_sync_returns_0(self):
        self.assertEqual(check_sync.main([self.fresh, self._committed()]), 0)

    def test_provenance_md_next_to_dataset_is_allowed(self):
        d = self._committed()
        with open(os.path.join(d, "PROVENANCE.md"), "w") as f:
            f.write("# demo dataset provenance\n")
        self.assertEqual(check_sync.main([self.fresh, d]), 0)

    def test_divergence_returns_1(self):
        d = self._committed(score=80)
        self.assertEqual(check_sync.main([self.fresh, d]), 1)

    def test_hand_edit_returns_1(self):
        d = self._committed(key_size=1024)   # key size is NOT per-run noise
        self.assertEqual(check_sync.main([self.fresh, d]), 1)

    def test_engine_version_pin_mismatch_returns_3(self):
        d = self._committed(engine="harch-crypto-engine/0.1.0")
        self.assertEqual(check_sync.main([self.fresh, d]), 3)

    def test_missing_directory_returns_2(self):
        rc = check_sync.main([self.fresh, os.path.join(self._tmp, "nope")])
        self.assertEqual(rc, 2)

    def test_unexpected_file_in_dataset_is_divergence(self):
        d = self._committed()
        with open(os.path.join(d, "hand-edited.txt"), "w") as f:
            f.write("notes")
        self.assertEqual(check_sync.main([self.fresh, d]), 1)

    def test_missing_engine_file_fails_loud(self):
        d = self._committed()
        os.remove(os.path.join(d, "graph.json"))
        rc = check_sync.main([self.fresh, d])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
