"""Tests for the retention-controlled archival drill and sealed segment store."""
from __future__ import annotations

import json
import secrets
import tempfile
import unittest
from pathlib import Path

from collab_editor.archive import (
    ArchiveAccessDenied,
    open_seal,
    seal_text,
    scan_plaintext,
)
from collab_editor.archive_drill import run_drill


class ArchiveRetentionTests(unittest.TestCase):
    def test_seal_is_authenticated_and_bound_to_session_anchor(self) -> None:
        key = secrets.token_bytes(32)
        aad = {
            "session_id": "SCN-A",
            "segment_id": "SEG-A1",
            "version_id": "VER-A1",
            "anchor_id": "A1",
            "kind": "initial",
        }
        envelope = seal_text(json.dumps({"text": "虚构短句。"}, ensure_ascii=False), key, aad)
        payload = json.loads(open_seal(envelope, key))
        self.assertEqual(payload["text"], "虚构短句。")

        wrong_aad = dict(envelope)
        wrong_aad["aad"] = dict(aad, session_id="SCN-B")
        # The MAC covers AAD, so changing the binding invalidates the seal.
        with self.assertRaises(ArchiveAccessDenied):
            open_seal(wrong_aad, key)

        tampered = json.loads(json.dumps(envelope))
        tampered["ciphertext"] = tampered["ciphertext"][:-2] + (
            "AA" if not tampered["ciphertext"].endswith("AA") else "BB"
        )
        with self.assertRaises(ArchiveAccessDenied):
            open_seal(tampered, key)

        with self.assertRaises(ArchiveAccessDenied):
            open_seal(envelope, secrets.token_bytes(32))

    def test_scan_finds_plaintext_needle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "old-copy.txt").write_text("过期词句示例。\n", encoding="utf-8")
            findings = scan_plaintext(root, ["过期词句示例。"])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["needle"], "过期词句示例。")

    def test_full_early_termination_and_restore_drill(self) -> None:
        with tempfile.TemporaryDirectory(prefix="archive-retention-test-") as tmp:
            report = run_drill(Path(tmp) / "archive-drill")
            self.assertTrue(report["ok"])
            self.assertEqual(report["final_scan_findings"], [])

            names = [check["name"] for check in report["checks"]]
            self.assertIn(
                "beat 3: expired signed version returns only named session and completion",
                names,
            )
            self.assertIn(
                "early termination destroys initial and signed segment keys",
                names,
            )
            self.assertTrue(
                any(
                    name.startswith(
                        "restored archive: same expired early ticket cannot read original"
                    )
                    for name in names
                )
            )
            self.assertTrue(
                any(
                    name.startswith(
                        "restored archive: still-valid normal grant was not restored"
                    )
                    for name in names
                )
            )
            self.assertIn(
                "no expired body, signed body or plaintext ticket remains in drill root",
                names,
            )

            report_path = Path(report["artifacts"]["archive_root"]).parent / "reports" / "drill-report.json"
            stored = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(stored["ok"])
            self.assertEqual(stored["decryption_chain_inventory"]["recovery_volume_key_files"], 0)
            self.assertEqual(stored["decryption_chain_inventory"]["restored_key_files"], 0)


if __name__ == "__main__":
    unittest.main()
