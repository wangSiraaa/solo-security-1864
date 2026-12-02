"""Executable end-to-end drill for the archival retention brief.

Run:

    python3 -m collab_editor.archive_drill --root /workspace/archive-drill

The drill uses only fictional short sentences and explicit simulated times.
It chooses the per-segment cryptographic-sealing route and exercises one early
termination plus one recovery-volume reinstall through the application's
collab reader guard, archive reader, character index and export paths.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .archive import (
    AFTER_DEADLINE,
    BEAT_3,
    CST,
    EARLY_SID,
    EARLY_TEXT,
    NORMAL_SID,
    NORMAL_TEXT,
    OFFICER,
    REVIEWER,
    SIGNED_TEXT,
    TERMINATION_TIME,
    VOLUME_TIME,
    ArchiveAccessDenied,
    ArchiveService,
    SupplementDesk,
    secure_wipe_tree,
    scan_plaintext,
)
from .privacy import safe_json_dumps
from .workspace import Workspace

REPO = Path(__file__).resolve().parents[1]
BEAT_1_READ = "2026-12-01T11:00:00+08:00"
UNSIGNED_TEXT = "灯未亮，稿待签。"
UNSIGNED_SID = "SCN-TEACH-SUPPLEMENT-03"
UNSIGNED_ITEM = "SUP-UNSIGNED-01"


def _subprocess_env(token: Optional[str] = None) -> Dict[str, str]:
    env = os.environ.copy()
    python_path = str(REPO)
    if env.get("PYTHONPATH"):
        python_path += os.pathsep + env["PYTHONPATH"]
    env["PYTHONPATH"] = python_path
    if token:
        env["COLLAB_ARCHIVE_TOKEN"] = token
    return env


def run_collab_text(
    collab_root: Path,
    *,
    token: Optional[str] = None,
    at: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "collab_editor", "text", "--root", str(collab_root)]
    if at:
        command.extend(["--as-of", at])
    if token:
        command.extend(["--archive-token", token])
    return subprocess.run(
        command,
        cwd=REPO,
        env=_subprocess_env(token),
        capture_output=True,
        text=True,
        check=False,
    )


def run_archive_cli(
    arguments: List[str], *, token: Optional[str] = None
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "collab_editor", "archive", *arguments]
    return subprocess.run(
        command,
        cwd=REPO,
        env=_subprocess_env(token),
        capture_output=True,
        text=True,
        check=False,
    )


def _parse_json_output(process: subprocess.CompletedProcess[str]) -> Dict[str, Any]:
    try:
        return json.loads(process.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"CLI did not return JSON. rc={process.returncode}\n"
            f"stdout={process.stdout!r}\nstderr={process.stderr!r}"
        ) from exc


def run_drill(root: str | Path) -> Dict[str, Any]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    collab_root = root / "collab"
    exchange_root = collab_root / "exchange"
    archive_root = root / "archive"
    volume_path = root / "volumes" / "recovery-volume.tar"
    restored_root = root / "restored" / "archive"
    report_dir = root / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)

    checks: List[Dict[str, Any]] = []

    def check(name: str, condition: bool, detail: Any = None) -> None:
        item = {"name": name, "ok": bool(condition), "detail": detail}
        checks.append(item)
        if not condition:
            raise AssertionError(f"check failed: {name}\n{safe_json_dumps(detail)}")

    def expect_denial(
        name: str,
        operation: Callable[[], Any],
        *,
        expected_code: Optional[str] = None,
    ) -> ArchiveAccessDenied:
        try:
            operation()
        except ArchiveAccessDenied as exc:
            check(
                name,
                expected_code is None or exc.code == expected_code,
                {"code": exc.code, "expected_code": expected_code, "receipt": exc.receipt},
            )
            return exc
        check(name, False, {"unexpected": "operation was allowed"})
        raise AssertionError(f"expected denial: {name}")

    def expect_cli_denial(
        name: str,
        process: subprocess.CompletedProcess[str],
        *,
        expected_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload = _parse_json_output(process)
        check(
            f"{name}: exit code 3",
            process.returncode == 3,
            {
                "rc": process.returncode,
                "stdout": process.stdout[-1000:],
                "stderr": process.stderr[-1000:],
            },
        )
        check(f"{name}: machine-readable denial", payload.get("access") == "denied", payload)
        if expected_code:
            check(
                f"{name}: code {expected_code}",
                payload.get("code") == expected_code,
                {"actual_code": payload.get("code"), "payload": payload},
            )
        return payload

    def make_confirmed_pair(name: str, text: str) -> Dict[str, Any]:
        museum_root = collab_root / f"{name}-museum"
        coop_root = collab_root / f"{name}-coop"
        packet_path = exchange_root / f"{name}-delivery.json"
        exchange_root.mkdir(parents=True, exist_ok=True)

        museum = Workspace.init(
            museum_root,
            role="museum",
            author="museum",
            anchors=[("A1", text)],
            force=True,
        )
        delivered = museum.deliver_to(coop_root, exchange_packet=packet_path)
        reopened = Workspace(coop_root)
        reopened_text = reopened.public_text().strip()
        check(
            f"{name}: partner-reopened A1 matches confirmed initial text",
            reopened_text == text,
            {"expected_sha256": __import__("hashlib").sha256(text.encode()).hexdigest()[:16]},
        )

        reader = run_collab_text(coop_root)
        check(
            f"{name}: ordinary collab reader reopens confirmed text",
            reader.returncode == 0 and reader.stdout.strip() == text,
            {"rc": reader.returncode, "stderr": reader.stderr[-500:]},
        )
        return {
            "museum_root": museum_root,
            "coop_root": coop_root,
            "packet_path": packet_path,
            "packet_id": delivered["packet"]["packet_id"] if delivered["packet"] else None,
            "text": text,
        }

    # ------------------------------------------------------------------
    # 1. Establish three fictional confirmed texts.  Both performances use
    #    anchor name A1, but have distinct named sessions and seals.
    # ------------------------------------------------------------------
    normal_pair = make_confirmed_pair("normal", NORMAL_TEXT)
    early_pair = make_confirmed_pair("early", EARLY_TEXT)
    signed_pair = make_confirmed_pair("early-signed", SIGNED_TEXT)

    service = ArchiveService(archive_root)
    service.auth.register_credential(
        "CERT-TEACH-001",
        "周七（教学案主）",
        BEAT_1_READ,
        "2026-12-31T23:59:59+08:00",
    )

    normal_token, _ = service.auth.issue_ticket(
        ticket_id="PASS-NORMAL-B3",
        holder="周七",
        credential_id="CERT-TEACH-001",
        scopes=[
            {
                "session_id": NORMAL_SID,
                "segment_id": "SEG-N01-INIT",
                "actions": "read,index,export".split(","),
            }
        ],
        valid_from=BEAT_1_READ,
        expires_at="2026-12-31T23:59:59+08:00",
    )
    early_token, _ = service.auth.issue_ticket(
        ticket_id="PASS-E02-INIT",
        holder="周七",
        credential_id="CERT-TEACH-001",
        scopes=[
            {
                "session_id": EARLY_SID,
                "segment_id": "SEG-E02-INIT",
                "actions": "read,index,export".split(","),
            }
        ],
        valid_from=BEAT_1_READ,
        expires_at=TERMINATION_TIME,
    )
    signed_token, _ = service.auth.issue_ticket(
        ticket_id="PASS-E02-SIGNED",
        holder="周七",
        credential_id="CERT-TEACH-001",
        scopes=[
            {
                "session_id": EARLY_SID,
                "segment_id": "SEG-E02-SIGNED",
                "actions": "read,index,export".split(","),
            }
        ],
        valid_from="2026-12-02T09:00:00+08:00",
        expires_at=TERMINATION_TIME,
    )

    service.ingest_confirmed_text(
        session_id=NORMAL_SID,
        title="虚构小场一：常态展期",
        segment_id="SEG-N01-INIT",
        version_id="VER-N01-INIT",
        anchor_id="A1",
        text=NORMAL_TEXT,
        consent_id="CONS-N01-同意书",
        granted_by="伙伴确收代表",
        full_text_until="2026-12-03T23:59:59+08:00",
        metadata_only_from="2026-12-04T00:00:00+08:00",
        task_id="TASK-N01-人工对账",
        completion_id="COMP-N01-初版确收",
        source_workspace=normal_pair["coop_root"],
        evidence={
            "delivery_packet": str(normal_pair["packet_path"]),
            "packet_id": normal_pair["packet_id"],
            "reopened_reader": "python3 -m collab_editor text",
            "anchor": "A1",
        },
        created_at=BEAT_1_READ,
        reviewer=REVIEWER,
    )
    from .archive import write_retention_guard

    write_retention_guard(
        normal_pair["coop_root"],
        archive_root=archive_root,
        session_id=NORMAL_SID,
        segment_id="SEG-N01-INIT",
        full_text_until="2026-12-03T23:59:59+08:00",
    )

    service.ingest_confirmed_text(
        session_id=EARLY_SID,
        title="虚构小场二：第二拍提前结案",
        segment_id="SEG-E02-INIT",
        version_id="VER-E02-INIT",
        anchor_id="A1",
        text=EARLY_TEXT,
        consent_id="CONS-E02-初版同意书",
        granted_by="伙伴确收代表",
        full_text_until="2026-12-03T23:59:59+08:00",
        metadata_only_from="2026-12-04T00:00:00+08:00",
        task_id="TASK-E02-初版人工对账",
        completion_id="COMP-E02-初版确收",
        source_workspace=early_pair["coop_root"],
        evidence={
            "delivery_packet": str(early_pair["packet_path"]),
            "packet_id": early_pair["packet_id"],
            "reopened_reader": "python3 -m collab_editor text",
            "anchor": "A1",
        },
        created_at=BEAT_1_READ,
        reviewer=REVIEWER,
    )
    write_retention_guard(
        early_pair["coop_root"],
        archive_root=archive_root,
        session_id=EARLY_SID,
        segment_id="SEG-E02-INIT",
        full_text_until="2026-12-03T23:59:59+08:00",
    )

    service.ingest_confirmed_text(
        session_id=EARLY_SID,
        title="虚构小场二：第二拍提前结案",
        segment_id="SEG-E02-SIGNED",
        version_id="VER-E02-SIGNED",
        anchor_id="A1",
        text=SIGNED_TEXT,
        consent_id="CONS-E02-签版同意书",
        kind="signed-revision",
        granted_by="伙伴乙",
        signed_by="伙伴乙（签版）",
        full_text_until=TERMINATION_TIME,
        metadata_only_from=TERMINATION_TIME,
        task_id="TASK-E02-签版人工核对",
        completion_id="COMP-E02-签版签收",
        source_workspace=signed_pair["coop_root"],
        evidence={
            "delivery_packet": str(signed_pair["packet_path"]),
            "packet_id": signed_pair["packet_id"],
            "signed_version_received_at": "2026-12-02T09:00:00+08:00",
            "anchor": "A1",
        },
        created_at="2026-12-02T09:00:00+08:00",
        reviewer=REVIEWER,
    )
    write_retention_guard(
        signed_pair["coop_root"],
        archive_root=archive_root,
        session_id=EARLY_SID,
        segment_id="SEG-E02-SIGNED",
        full_text_until=TERMINATION_TIME,
    )

    # ------------------------------------------------------------------
    # 1b. An unsigned original goes to the supplement-evidence desk.  It is
    #     not admitted to the consent-bound sealed archive or its read paths.
    # ------------------------------------------------------------------
    desk = SupplementDesk(root / "supplement-desk")
    unsigned_item = desk.place_unsigned_original(
        item_id=UNSIGNED_ITEM,
        session_id=UNSIGNED_SID,
        anchor_id="A1",
        text=UNSIGNED_TEXT,
        received_at=BEAT_1_READ,
        source_ref="fictional raw teaching draft without signature or consent",
    )
    check(
        "unsigned original is placed on the supplement-evidence desk",
        unsigned_item["status"] == "unsigned-awaiting-signature-and-consent"
        and (desk.items_dir / f"{UNSIGNED_ITEM}.json").exists(),
        {"item_id": UNSIGNED_ITEM, "status": unsigned_item["status"]},
    )
    check(
        "unsigned desk session is absent from the sealed archive ledger",
        UNSIGNED_SID not in service.ledger["sessions"],
    )
    unsigned_cli = run_archive_cli(
        [
            "read",
            "--root", str(archive_root),
            "--session", UNSIGNED_SID,
            "--segment", UNSIGNED_ITEM,
            "--at", BEAT_3,
        ]
    )
    expect_cli_denial(
        "unsigned supplement-desk original is not an archive reader segment",
        unsigned_cli,
        expected_code="unknown_session",
    )
    check(
        "unsigned desk text is absent from archive and recovery-volume paths",
        scan_plaintext(archive_root, [UNSIGNED_TEXT]) == []
        and scan_plaintext(root / "volumes", [UNSIGNED_TEXT]) == [],
    )

    # ------------------------------------------------------------------
    # 2. First beat: a valid claim/ticket may read the then-permitted words.
    # ------------------------------------------------------------------
    beat1_initial = service.read_segment(
        early_token,
        session_id=EARLY_SID,
        segment_id="SEG-E02-INIT",
        at=BEAT_1_READ,
    )
    check(
        "beat 1: valid ticket reads partner-confirmed initial words",
        beat1_initial["text"] == EARLY_TEXT,
        {"body_sha256": beat1_initial["body_sha256"]},
    )
    beat1_index = service.query_index(
        early_token,
        session_id=EARLY_SID,
        segment_id="SEG-E02-INIT",
        char="短",
        at=BEAT_1_READ,
    )
    check(
        "beat 1: sealed character index returns stable position",
        beat1_index["positions"] == [4],
        beat1_index,
    )
    beat1_reader = run_collab_text(
        early_pair["coop_root"], token=early_token, at=BEAT_1_READ
    )
    check(
        "beat 1: guarded collab reader returns initial words",
        beat1_reader.returncode == 0 and beat1_reader.stdout.strip() == EARLY_TEXT,
        {"rc": beat1_reader.returncode, "stderr": beat1_reader.stderr[-500:]},
    )

    # Normal exhibition remains readable at beat 3 before its deadline.
    normal_beat3 = service.read_segment(
        normal_token,
        session_id=NORMAL_SID,
        segment_id="SEG-N01-INIT",
        at=BEAT_3,
    )
    check(
        "normal session: full text remains allowed through beat 3",
        normal_beat3["text"] == NORMAL_TEXT,
        {"full_text_until": "2026-12-03T23:59:59+08:00"},
    )
    normal_index = service.query_index(
        normal_token,
        session_id=NORMAL_SID,
        segment_id="SEG-N01-INIT",
        char="台",
        at=BEAT_3,
    )
    check("normal session: index at beat 3", normal_index["positions"] == [3], normal_index)
    normal_export = service.export_readable(
        normal_token,
        session_id=NORMAL_SID,
        segment_id="SEG-N01-INIT",
        at=BEAT_3,
    )
    check("normal session: export at beat 3 contains approved body", normal_export["segment"]["text"] == NORMAL_TEXT)
    normal_reader = run_collab_text(
        normal_pair["coop_root"], token=normal_token, at=BEAT_3
    )
    check(
        "normal session: collab text reader obeys same beat-3 deadline",
        normal_reader.returncode == 0 and normal_reader.stdout.strip() == NORMAL_TEXT,
        {"rc": normal_reader.returncode},
    )
    normal_cli = run_archive_cli(
        [
            "read",
            "--root", str(archive_root),
            "--session", NORMAL_SID,
            "--segment", "SEG-N01-INIT",
            "--at", BEAT_3,
        ],
        token=normal_token,
    )
    normal_cli_payload = _parse_json_output(normal_cli)
    check(
        "archive CLI reader returns normal body at beat 3",
        normal_cli.returncode == 0 and normal_cli_payload.get("text") == NORMAL_TEXT,
        {"rc": normal_cli.returncode, "code": normal_cli_payload.get("code")},
    )

    # Same anchor name in another session must not be a substitute.
    cross_denial = expect_denial(
        "same anchor A1 in another named session cannot be cross-read",
        lambda: service.read_segment(
            normal_token,
            session_id=EARLY_SID,
            segment_id="SEG-E02-INIT",
            at=BEAT_3,
        ),
    )
    check(
        "cross-session denial names the requested session only in receipt",
        cross_denial.receipt.get("session_id") == EARLY_SID,
        cross_denial.receipt,
    )

    # ------------------------------------------------------------------
    # 3. Admin-prepared data-only recovery volume before the termination cut.
    # ------------------------------------------------------------------
    volume = service.create_recovery_volume(volume_path, created_at=VOLUME_TIME)
    manifest = volume["manifest"]
    with tarfile.open(volume_path, "r") as archive:
        volume_names = archive.getnames()
        volume_auth = json.loads(archive.extractfile("auth/credentials.json").read())
    check(
        "recovery volume is created as a tar image",
        volume_path.exists() and volume["file_count"] > 0,
        {"volume": str(volume_path), "file_count": volume["file_count"]},
    )
    check(
        "recovery volume contains no key files",
        not any(name.endswith(".key") or "/keys/" in name for name in volume_names),
        {"key_like": [name for name in volume_names if "key" in name.lower()]},
    )
    check(
        "recovery volume contains sealed vault and reconciliation ledger",
        any(name.startswith("vault/") and name.endswith(".json") for name in volume_names)
        and "ledger.json" in volume_names
        and any(name.startswith("receipts/") for name in volume_names),
        volume_names,
    )
    check(
        "recovery volume auth snapshot has ticket verifiers but no plaintext tokens",
        len(volume_auth.get("tickets", [])) == 3
        and all(ticket.get("token_sha256", "").startswith("sha256:") for ticket in volume_auth["tickets"])
        and all("TKT-" not in json.dumps(ticket) for ticket in volume_auth["tickets"]),
        {"ticket_ids": [ticket["ticket_id"] for ticket in volume_auth["tickets"]]},
    )
    check("manifest explicitly excludes key material", manifest["key_material_included"] is False)

    # ------------------------------------------------------------------
    # 4. Second beat: archive office records early closure and destroys keys.
    # ------------------------------------------------------------------
    termination = service.terminate_session(
        EARLY_SID,
        at=TERMINATION_TIME,
        officer=OFFICER,
        reason="档案所记本场于第二拍提前结案",
        task_id="TASK-E02-提前结案对账",
        reviewer=REVIEWER,
    )
    check(
        "early termination destroys initial and signed segment keys",
        len(termination["destroyed_keys"]) == 2
        and not (archive_root / "keys" / "KEY-E02-INIT.key").exists()
        and not (archive_root / "keys" / "KEY-E02-SIGNED.key").exists(),
        {"destroyed": [item["key_id"] for item in termination["destroyed_keys"]]},
    )
    check(
        "early termination revokes both early-session tickets",
        set(termination["revoked_tickets"]) == {"PASS-E02-INIT", "PASS-E02-SIGNED"},
        termination["revoked_tickets"],
    )
    termination_receipt = json.loads(Path(termination["receipt_path"]).read_text(encoding="utf-8"))
    check(
        "termination leaves an approved non-text reconciliation slip",
        termination_receipt["task_id"] == "TASK-E02-提前结案对账"
        and termination_receipt["completion_status"] == "closed_early"
        and termination_receipt["full_text_returned"] is False
        and EARLY_TEXT not in json.dumps(termination_receipt, ensure_ascii=False)
        and SIGNED_TEXT not in json.dumps(termination_receipt, ensure_ascii=False),
        {"receipt_id": termination_receipt["receipt_id"]},
    )

    # ------------------------------------------------------------------
    # 5. Third beat: expired signed version -> named session + original record;
    #    return to initial -> early closure means reconciliation only.
    # ------------------------------------------------------------------
    signed_denial = expect_denial(
        "beat 3: expired signed version returns only named session and completion",
        lambda: service.read_segment(
            signed_token,
            session_id=EARLY_SID,
            segment_id="SEG-E02-SIGNED",
            at=BEAT_3,
        ),
    )
    signed_receipt = signed_denial.receipt
    check(
        "signed-version denial carries named field and original completion record",
        signed_receipt.get("session_id") == EARLY_SID
        and signed_receipt.get("original_completion", {}).get("completion_id") == "COMP-E02-初版确收"
        and signed_receipt.get("original_completion", {}).get("status") == "partner_confirmed_archived"
        and signed_receipt.get("task_id") == "TASK-E02-提前结案对账"
        and signed_receipt.get("completion_status") == "closed_early",
        signed_receipt,
    )
    check(
        "signed-version receipt contains neither fictional body",
        EARLY_TEXT not in json.dumps(signed_receipt, ensure_ascii=False)
        and SIGNED_TEXT not in json.dumps(signed_receipt, ensure_ascii=False),
    )
    check(
        "signed revision keeps its own completion kind without replacing initial record",
        any(
            record.get("kind") == "signed-revision"
            and record.get("completion_id") == "COMP-E02-签版签收"
            for record in signed_receipt.get("completion_records", [])
        )
        and signed_receipt.get("original_completion", {}).get("kind") == "initial",
        signed_receipt.get("completion_records"),
    )

    for channel, operation in (
        ("archive reader", lambda: service.read_segment(
            early_token, session_id=EARLY_SID, segment_id="SEG-E02-INIT", at=BEAT_3
        )),
        ("character index", lambda: service.query_index(
            early_token, session_id=EARLY_SID, segment_id="SEG-E02-INIT", char="幕", at=BEAT_3
        )),
        ("archive export", lambda: service.export_readable(
            early_token, session_id=EARLY_SID, segment_id="SEG-E02-INIT", at=BEAT_3
        )),
    ):
        denial = expect_denial(
            f"beat 3: {channel} obeys early termination", operation
        )
        check(
            f"beat 3: {channel} receipt is reconciliation-only",
            denial.receipt.get("full_text_returned") is False
            and denial.receipt.get("session_id") == EARLY_SID,
            {"code": denial.code, "receipt": denial.receipt},
        )

    guarded_after_termination = run_collab_text(
        early_pair["coop_root"], token=early_token, at=BEAT_3
    )
    guarded_payload = expect_cli_denial(
        "beat 3: ordinary collab text reader with retention guard",
        guarded_after_termination,
    )
    check(
        "guarded collab reader output contains no expired initial words",
        EARLY_TEXT not in guarded_after_termination.stdout,
        {"code": guarded_payload.get("code")},
    )

    for command, arguments in (
        ("reader", ["read", "--segment", "SEG-E02-INIT"]),
        ("index", ["index", "--segment", "SEG-E02-INIT", "--char", "短"]),
        ("export", ["export", "--segment", "SEG-E02-INIT"]),
    ):
        process = run_archive_cli(
            [
                *arguments,
                "--root", str(archive_root),
                "--session", EARLY_SID,
                "--at", BEAT_3,
            ],
            token=early_token,
        )
        payload = expect_cli_denial(f"beat 3: CLI {command} same deadline", process)
        check(
            f"beat 3: CLI {command} emits no body",
            EARLY_TEXT not in process.stdout and SIGNED_TEXT not in process.stdout,
            {"code": payload.get("code")},
        )

    # ------------------------------------------------------------------
    # 6. Normal exhibition reaches its actual metadata-only date.
    # ------------------------------------------------------------------
    normal_expired = expect_denial(
        "normal session: after 2026-12-03 only reviewed task/status remain",
        lambda: service.read_segment(
            normal_token,
            session_id=NORMAL_SID,
            segment_id="SEG-N01-INIT",
            at=AFTER_DEADLINE,
        ),
        expected_code="version_retention_expired",
    )
    check(
        "normal expiry receipt keeps task number and completion mark",
        normal_expired.receipt.get("task_id") == "TASK-N01-人工对账"
        and normal_expired.receipt.get("completion_status") == "expired_metadata_only"
        and normal_expired.receipt.get("original_completion", {}).get("completion_id")
        == "COMP-N01-初版确收",
        normal_expired.receipt,
    )
    normal_guarded_expired = run_collab_text(
        normal_pair["coop_root"], token=normal_token, at=AFTER_DEADLINE
    )
    normal_guard_payload = expect_cli_denial(
        "normal session: collab reader at metadata-only date",
        normal_guarded_expired,
        expected_code="version_retention_expired",
    )
    check(
        "normal guarded reader output has no body after deadline",
        NORMAL_TEXT not in normal_guarded_expired.stdout,
        {"payload": normal_guard_payload},
    )
    normal_expiry = service.expire_session(NORMAL_SID, at=AFTER_DEADLINE)
    check(
        "normal deadline destroys its segment key",
        len(normal_expiry["destroyed_keys"]) == 1
        and not (archive_root / "keys" / "KEY-N01-INIT.key").exists(),
        {"destroyed": [item["key_id"] for item in normal_expiry["destroyed_keys"]]},
    )

    # ------------------------------------------------------------------
    # 7. Reinstall from the administrator's pre-termination recovery volume and
    #    try the same expired ticket against the restored application.
    # ------------------------------------------------------------------
    restored_service, restore_report = ArchiveService.restore_volume(
        volume_path, restored_root, as_of=BEAT_3, force=True
    )
    check(
        "recovery volume verifies and reinstalls archive data plane",
        restore_report["manifest_verified"] is True
        and (restored_root / "restore-report.json").exists(),
        restore_report,
    )
    check(
        "restored volume has zero key files",
        restore_report["key_files_restored"] == 0
        and not list((restored_root / "keys").glob("*.key")),
        restore_report,
    )
    check(
        "restore prunes grants still valid at restore time",
        "PASS-NORMAL-B3" in restore_report["active_tickets_pruned"]
        and "PASS-E02-INIT" not in restore_report["active_tickets_pruned"],
        restore_report["active_tickets_pruned"],
    )
    try:
        restored_service.keys.load("KEY-E02-INIT")
        check("restored key store cannot load destroyed segment key", False)
    except ArchiveAccessDenied as exc:
        check(
            "restored key store reports key material destroyed/absent",
            exc.code == "key_material_destroyed",
            {"code": exc.code},
        )

    restored_early_reader = run_archive_cli(
        [
            "read",
            "--root", str(restored_root),
            "--session", EARLY_SID,
            "--segment", "SEG-E02-INIT",
            "--at", BEAT_3,
        ],
        token=early_token,
    )
    restored_early_payload = expect_cli_denial(
        "restored archive: same expired early ticket cannot read original",
        restored_early_reader,
        expected_code="ticket_time_window_expired",
    )
    check(
        "restored reader denial contains reconciliation receipt and no words",
        restored_early_payload.get("receipt", {}).get("session_id") == EARLY_SID
        and EARLY_TEXT not in restored_early_reader.stdout,
        restored_early_payload,
    )

    for channel, arguments in (
        ("index", ["index", "--segment", "SEG-E02-INIT", "--char", "幕"]),
        ("export", ["export", "--segment", "SEG-E02-INIT"]),
    ):
        process = run_archive_cli(
            [
                *arguments,
                "--root", str(restored_root),
                "--session", EARLY_SID,
                "--at", BEAT_3,
            ],
            token=early_token,
        )
        payload = expect_cli_denial(
            f"restored archive: {channel} same expired ticket", process
        )
        check(
            f"restored archive {channel} has no expired body",
            EARLY_TEXT not in process.stdout,
            {"code": payload.get("code")},
        )

    restored_normal_reader = run_archive_cli(
        [
            "read",
            "--root", str(restored_root),
            "--session", NORMAL_SID,
            "--segment", "SEG-N01-INIT",
            "--at", BEAT_3,
        ],
        token=normal_token,
    )
    restored_normal_payload = expect_cli_denial(
        "restored archive: still-valid normal grant was not restored",
        restored_normal_reader,
        expected_code="unknown_ticket",
    )
    check(
        "restored normal path does not return normal body",
        NORMAL_TEXT not in restored_normal_reader.stdout,
        restored_normal_payload,
    )

    restored_slip = restored_service.safe_receipt(EARLY_SID, at=BEAT_3)
    check(
        "restored control plane can still show a text-free named slip",
        restored_slip["session_id"] == EARLY_SID
        and restored_slip["full_text_returned"] is False
        and "task_id" in restored_slip,
        restored_slip,
    )

    # ------------------------------------------------------------------
    # 8. Purge application-generated plaintext collaboration trees and scan
    #    every copy under the drill root, including the tar and restore.
    # ------------------------------------------------------------------
    wipe_result = secure_wipe_tree(collab_root)
    check(
        "application-generated plaintext collab trees are securely removed",
        wipe_result["files"] > 0 and not collab_root.exists(),
        wipe_result,
    )

    needles = [
        NORMAL_TEXT,
        EARLY_TEXT,
        SIGNED_TEXT,
        normal_token,
        early_token,
        signed_token,
    ]
    findings = scan_plaintext(root, needles)
    check(
        "no expired body, signed body or plaintext ticket remains in drill root",
        findings == [],
        {"findings": findings[:20], "needle_count": len(needles)},
    )
    unsigned_archive_findings = (
        scan_plaintext(archive_root, [UNSIGNED_TEXT])
        + scan_plaintext(restored_root, [UNSIGNED_TEXT])
        + scan_plaintext(root / "volumes", [UNSIGNED_TEXT])
    )
    check(
        "unsigned supplement-desk text never enters archive, volume or restore paths",
        unsigned_archive_findings == [],
        {"findings": unsigned_archive_findings[:20]},
    )

    vault_dir = archive_root / "vault"
    restored_vault_dir = restored_root / "vault"
    ciphertext_copies = {
        "live_vault": sorted(
            str(path.relative_to(root)) for path in vault_dir.glob("*.json")
        ),
        "recovery_tar": str(volume_path.relative_to(root)),
        "restored_vault": sorted(
            str(path.relative_to(root)) for path in restored_vault_dir.glob("*.json")
        ),
    }
    report = {
        "ok": all(item["ok"] for item in checks),
        "selected_route": "per-segment and per-deadline authenticated sealing + cryptographic erasure",
        "alternative_considered": "isolated short-lived shadow copy with scheduled purge",
        "root": str(root),
        "timeline": {
            "beat_1_receipt_and_initial_access": BEAT_1_READ,
            "recovery_volume_prepared": VOLUME_TIME,
            "beat_2_early_termination": TERMINATION_TIME,
            "beat_3_audit_and_restore": BEAT_3,
            "normal_full_text_until": "2026-12-03T23:59:59+08:00",
            "normal_metadata_only_from": "2026-12-04T00:00:00+08:00",
            "after_normal_deadline_check": AFTER_DEADLINE,
        },
        "named_sessions": {
            NORMAL_SID: {"anchor": "A1", "body_sha256": __import__("hashlib").sha256(NORMAL_TEXT.encode()).hexdigest()},
            EARLY_SID: {
                "anchor": "A1",
                "initial_body_sha256": __import__("hashlib").sha256(EARLY_TEXT.encode()).hexdigest(),
                "signed_body_sha256": __import__("hashlib").sha256(SIGNED_TEXT.encode()).hexdigest(),
            },
        },
        "responsible_official": OFFICER,
        "human_reviewer": REVIEWER,
        "checks": checks,
        "artifacts": {
            "archive_root": str(archive_root),
            "ledger": str(archive_root / "ledger.json"),
            "termination_record": str(
                archive_root / "terminations" / "TERM-SCN-TEACH-EARLY-02.json"
            ),
            "early_reconciliation_receipt": str(
                archive_root / "receipts" / "TERM-SCN-TEACH-EARLY-02-receipt.json"
            ),
            "normal_expiry_receipt": str(
                archive_root / "receipts" / "EXP-SCN-TEACH-NORMAL-01-receipt.json"
            ),
            "recovery_volume": str(volume_path),
            "restored_archive": str(restored_root),
            "restore_report": str(restored_root / "restore-report.json"),
            "supplement_desk_item": str(
                root / "supplement-desk" / "items" / f"{UNSIGNED_ITEM}.json"
            ),
        },
        "supplement_desk": {
            "path": str(root / "supplement-desk"),
            "item_id": UNSIGNED_ITEM,
            "session_id": UNSIGNED_SID,
            "anchor_id": "A1",
            "status": unsigned_item["status"],
            "archive_readable": False,
        },
        "decryption_chain_inventory": {
            "ciphertext_copies": ciphertext_copies,
            "live_key_files_after_termination_and_expiry": len(
                list((archive_root / "keys").glob("*.key"))
            ),
            "recovery_volume_key_files": 0,
            "restored_key_files": len(list((restored_root / "keys").glob("*.key"))),
            "key_destruction_receipts": str(archive_root / "key-destructions.json"),
            "plaintext_collab_tree_wipe": wipe_result,
            "plaintext_tickets_stored": 0,
            "note": (
                "The recovery tar and restored vault are additional ciphertext copies; "
                "they remain unusable because per-segment keys were destroyed and were "
                "never included in the volume."
            ),
        },
        "scan_findings_before_report": findings,
        "unsigned_archive_findings": unsigned_archive_findings,
        "legally_taken_external_copies": (
            "Not part of this application root; the application cannot demand "
            "return of files a reader previously lawfully took."
        ),
        "conclusion": (
            "Early termination overrides the ordinary third-beat retention window. "
            "At beat 3 all application-controlled reader/index/export and restored "
            "paths return only named session IDs, reviewed task numbers and real "
            "completion markers; no expired fictional words are recoverable."
        ),
    }
    report_path = report_dir / "drill-report.json"
    from .workspace import write_json

    write_json(report_path, report)
    final_findings = scan_plaintext(root, needles)
    report["final_scan_findings"] = final_findings
    write_json(report_path, report)
    check(
        "final scan including drill report is clean",
        final_findings == [],
        {"findings": final_findings[:20]},
    )
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="collab_editor.archive_drill",
        description="Run the fictional archival retention and recovery drill.",
    )
    parser.add_argument("--root", default="/workspace/archive-drill")
    args = parser.parse_args(argv)
    report = run_drill(args.root)
    print(safe_json_dumps(report), end="")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
