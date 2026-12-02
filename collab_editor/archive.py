"""Retention-controlled archive drill for the subtitle collaboration台.

This module implements the first retention route from the archival brief:

* every confirmed segment is sealed with its own random key and deadline;
* the seal AAD binds the named session, anchor, version and segment so two
  performances that reuse ``A1`` can never be substituted for one another;
* early termination destroys every segment key the application can reach and
  revokes ticket records;
* recovery volumes contain ciphertext, safe reconciliation receipts and expired
  ticket verifiers only.  They never contain key material or a still-valid grant.

The cryptography is intentionally dependency-free and small enough for the
fictional teaching scenario.  It is an authenticated teaching seal, not a
production-grade key-management system.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .privacy import safe_json_dumps
from .workspace import Workspace, read_json, write_json

ARCHIVE_SCHEMA = "collab-retention-archive/v1"
SEAL_SCHEMA = "collab-sealed-segment/v1"
RECEIPT_SCHEMA = "collab-reconciliation-slip/v1"
VOLUME_SCHEMA = "collab-recovery-volume/v1"
GUARD_SCHEMA = "collab-retention-guard/v1"

CST = timezone(timedelta(hours=8))
OFFICER = "林九（档案所展期、提前终止与旧账组负责人）"
REVIEWER = "沈一（人工先审）"

BEAT_1 = "2026-12-01T10:00:00+08:00"
VOLUME_TIME = "2026-12-02T11:30:00+08:00"
TERMINATION_TIME = "2026-12-02T12:00:00+08:00"
BEAT_3 = "2026-12-03T10:00:00+08:00"
AFTER_DEADLINE = "2026-12-04T09:00:00+08:00"
NORMAL_FULL_UNTIL = "2026-12-03T23:59:59+08:00"
NORMAL_METADATA_FROM = "2026-12-04T00:00:00+08:00"
SIGNED_UNTIL = TERMINATION_TIME

NORMAL_SID = "SCN-TEACH-NORMAL-01"
EARLY_SID = "SCN-TEACH-EARLY-02"
CERT_ID = "CERT-TEACH-001"

NORMAL_TEXT = "风翻过台本。"
EARLY_TEXT = "幕布开，短句起。"
SIGNED_TEXT = "幕布开，短句落。"


class ArchiveError(Exception):
    """Base class for archive control-plane errors."""


class ArchiveAccessDenied(ArchiveError):
    """A read path is closed by ticket, deadline, termination or missing key."""

    def __init__(
        self,
        code: str,
        message: str,
        receipt: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.receipt = receipt or {}


def to_datetime(value: str | datetime) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are treated as UTC+8."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=CST)
    return dt


def iso_cst(value: str | datetime) -> str:
    return to_datetime(value).astimezone(CST).isoformat(timespec="seconds")


def now_iso() -> str:
    return datetime.now(CST).isoformat(timespec="seconds")


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _derive_keys(key: bytes) -> Tuple[bytes, bytes]:
    prk = hmac.new(
        b"collab-retention-v1/hkdf-salt", key, hashlib.sha256
    ).digest()
    enc_key = hmac.new(prk, b"enc-key-v1\x01", hashlib.sha256).digest()
    mac_key = hmac.new(prk, b"mac-key-v1\x01", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hmac.new(
            key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def seal_text(plaintext: str, key: bytes, aad: Dict[str, Any]) -> Dict[str, Any]:
    """Authenticated, segment-bound seal using HMAC counter stream + EtM."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ArchiveError("segment key must be 32 random bytes")
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(key)
    data = plaintext.encode("utf-8")
    keystream = _keystream(enc_key, nonce, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, keystream))
    aad_bytes = json.dumps(
        aad, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    mac = hmac.new(
        mac_key,
        aad_bytes + b"\x00" + nonce + b"\x00" + ciphertext,
        hashlib.sha256,
    ).digest()
    return {
        "schema": SEAL_SCHEMA,
        "alg": "HMAC-SHA256-CTR-ETM/v1",
        "nonce": b64_encode(nonce),
        "ciphertext": b64_encode(ciphertext),
        "mac": b64_encode(mac),
        "aad": aad,
    }


def open_seal(envelope: Dict[str, Any], key: bytes) -> str:
    """Verify AAD/MAC and decrypt a segment envelope."""
    try:
        nonce = b64_decode(envelope["nonce"])
        ciphertext = b64_decode(envelope["ciphertext"])
        mac = b64_decode(envelope["mac"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ArchiveError("malformed sealed segment") from exc

    _, mac_key = _derive_keys(key)
    aad_bytes = json.dumps(
        envelope.get("aad", {}),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    expected_mac = hmac.new(
        mac_key,
        aad_bytes + b"\x00" + nonce + b"\x00" + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ArchiveAccessDenied(
            "seal_integrity_failed",
            "segment seal or session/anchor binding does not verify",
        )

    enc_key, _ = _derive_keys(key)
    keystream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(
        left ^ right for left, right in zip(ciphertext, keystream)
    )
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArchiveError("decrypted segment is not UTF-8") from exc


def build_char_index(text: str) -> Dict[str, Any]:
    """Build a character-position index.  It is sealed with the segment."""
    positions: Dict[str, List[int]] = {}
    for index, char in enumerate(text):
        positions.setdefault(char, []).append(index)
    return {"char_count": len(text), "positions": positions}


def secure_unlink(path: Path, passes: int = 3) -> bool:
    """Overwrite a small file, fsync it, then unlink it."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return False
    try:
        size = path.stat().st_size
        with open(path, "r+b", buffering=0) as handle:
            for _ in range(passes):
                handle.seek(0)
                handle.write(secrets.token_bytes(size))
                handle.flush()
                os.fsync(handle.fileno())
        os.unlink(path)
    except FileNotFoundError:
        return False
    return True


def secure_wipe_tree(path: str | Path) -> Dict[str, int | str]:
    """Securely remove every file in an app-generated plaintext tree."""
    root = Path(path)
    count = 0
    if not root.exists():
        return {"files": 0, "removed": str(root)}
    for candidate in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if candidate.is_file() or candidate.is_symlink():
            if secure_unlink(candidate):
                count += 1
    shutil.rmtree(root, ignore_errors=True)
    return {"files": count, "removed": str(root)}


def scan_plaintext(root: str | Path, needles: Sequence[str]) -> List[Dict[str, str]]:
    """Best-effort byte scan for retained fictional bodies or bearer tokens."""
    root = Path(root)
    findings: List[Dict[str, str]] = []
    if not root.exists():
        return findings
    encoded = [needle.encode("utf-8") for needle in needles if needle]
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for needle, raw in zip(needles, encoded):
            if raw and raw in data:
                findings.append({"path": str(path), "needle": needle})
    return findings


class SupplementDesk:
    """Isolated holding table for originals whose consent/signature is missing.

    The desk is intentionally outside ``ArchiveService``'s sealed ledger.  A
    desk item may contain the teaching original for补证 work, but archive
    reader/index/export/restore paths have no session or segment for it.
    """

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.items_dir = self.root / "items"
        self.items_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
            os.chmod(self.items_dir, 0o700)
        except OSError:
            pass

    def place_unsigned_original(
        self,
        *,
        item_id: str,
        session_id: str,
        anchor_id: str,
        text: str,
        received_at: str,
        source_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        path = self.items_dir / f"{item_id}.json"
        if path.exists():
            raise FileExistsError(f"supplement desk item already exists: {item_id}")
        item = {
            "schema": "collab-supplement-desk-item/v1",
            "item_id": item_id,
            "session_id": session_id,
            "anchor_id": anchor_id,
            "status": "unsigned-awaiting-signature-and-consent",
            "received_at": iso_cst(received_at),
            "text": text,
            "body_sha256": sha256_text(text),
            "source_ref": source_ref,
            "handling": (
                "held on the supplement-evidence desk only; not sealed into the "
                "archive ledger and not readable through archive reader/index/export"
            ),
        }
        write_json(path, item, mode=0o600)
        os.chmod(path, 0o600)
        return item

    def safe_list(self) -> List[Dict[str, Any]]:
        items = []
        for path in sorted(self.items_dir.glob("*.json")):
            item = read_json(path)
            items.append({key: value for key, value in item.items() if key != "text"})
        return items


class KeyStore:
    """Per-segment random keys with destruction receipts."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.dir = self.root / "keys"
        self.registry_path = self.dir / "registry.json"
        self.destructions_path = self.root / "key-destructions.json"

    def _load_registry(self) -> Dict[str, Any]:
        if self.registry_path.exists():
            return read_json(self.registry_path)
        return {"schema": "collab-key-registry/v1", "keys": {}}

    def _save_registry(self, data: Dict[str, Any]) -> None:
        write_json(self.registry_path, data, mode=0o600)
        os.chmod(self.registry_path, 0o600)

    def create(self, key_id: str) -> Tuple[str, bytes]:
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        key = secrets.token_bytes(32)
        path = self.dir / f"{key_id}.key"
        if path.exists():
            raise FileExistsError(f"key already exists: {key_id}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)

        registry = self._load_registry()
        registry["keys"][key_id] = {
            "status": "active",
            "created_at": now_iso(),
            "fingerprint": sha256_bytes(key)[:16],
        }
        self._save_registry(registry)
        return key_id, key

    def load(self, key_id: str) -> bytes:
        path = self.dir / f"{key_id}.key"
        if not path.exists():
            raise ArchiveAccessDenied(
                "key_material_destroyed",
                f"decryption material for {key_id} has been destroyed or was not restored",
            )
        return path.read_bytes()

    def destroy(
        self, key_id: str, *, reason: str, officer: str
    ) -> Dict[str, Any]:
        path = self.dir / f"{key_id}.key"
        registry = self._load_registry()
        metadata = registry["keys"].setdefault(key_id, {})
        fingerprint = metadata.get("fingerprint")
        if path.exists():
            fingerprint = sha256_bytes(path.read_bytes())[:16]
            secure_unlink(path)

        metadata.update(
            {
                "status": "destroyed",
                "destroyed_at": now_iso(),
                "destroy_reason": reason,
                "destroyed_by": officer,
                "fingerprint": fingerprint,
            }
        )
        registry["keys"][key_id] = metadata
        self._save_registry(registry)

        if self.destructions_path.exists():
            records = read_json(self.destructions_path)
        else:
            records = {"schema": "collab-key-destructions/v1", "records": []}
        record = {
            "key_id": key_id,
            "fingerprint": fingerprint,
            "destroyed_at": now_iso(),
            "method": "three-pass overwrite, fsync and unlink",
            "reason": reason,
            "officer": officer,
        }
        records["records"].append(record)
        write_json(self.destructions_path, records, mode=0o600)
        os.chmod(self.destructions_path, 0o600)
        return record


class AuthStore:
    """Credential and opaque ticket-verifier store.

    Only SHA-256 hashes of bearer tokens are stored.  The plaintext token is
    returned once by ``issue_ticket`` and is never written to the archive.
    """

    def __init__(self, root: str | Path) -> None:
        self.path = Path(root) / "auth" / "credentials.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load(self) -> Dict[str, Any]:
        if self.path.exists():
            return read_json(self.path)
        return {"schema": "collab-archive-auth/v1", "credentials": [], "tickets": []}

    def save(self, data: Dict[str, Any]) -> None:
        write_json(self.path, data, mode=0o600)
        os.chmod(self.path, 0o600)

    def register_credential(
        self,
        credential_id: str,
        holder: str,
        valid_from: str,
        expires_at: str,
        *,
        status: str = "valid",
    ) -> Dict[str, Any]:
        data = self.load()
        if any(item.get("credential_id") == credential_id for item in data["credentials"]):
            return next(
                item
                for item in data["credentials"]
                if item["credential_id"] == credential_id
            )
        credential = {
            "credential_id": credential_id,
            "holder": holder,
            "status": status,
            "valid_from": iso_cst(valid_from),
            "expires_at": iso_cst(expires_at),
            "registered_at": now_iso(),
        }
        data["credentials"].append(credential)
        self.save(data)
        return credential

    def issue_ticket(
        self,
        *,
        ticket_id: str,
        holder: str,
        credential_id: str,
        scopes: Sequence[Dict[str, str]],
        valid_from: str,
        expires_at: str,
        token: Optional[str] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        data = self.load()
        if any(item.get("ticket_id") == ticket_id for item in data["tickets"]):
            raise FileExistsError(f"ticket already exists: {ticket_id}")
        token = token or "TKT-" + secrets.token_urlsafe(24)
        record = {
            "ticket_id": ticket_id,
            "token_sha256": "sha256:" + sha256_bytes(token.encode("utf-8")),
            "holder": holder,
            "credential_id": credential_id,
            "scopes": list(scopes),
            "valid_from": iso_cst(valid_from),
            "expires_at": iso_cst(expires_at),
            "status": "active",
            "issued_at": now_iso(),
        }
        data["tickets"].append(record)
        self.save(data)
        return token, record

    def authenticate(self, token: Optional[str]) -> Dict[str, Any]:
        if not token:
            raise ArchiveAccessDenied(
                "missing_ticket", "no archive ticket token was supplied"
            )
        token_hash = "sha256:" + sha256_bytes(token.encode("utf-8"))
        ticket = next(
            (
                item
                for item in self.load()["tickets"]
                if item.get("token_sha256") == token_hash
            ),
            None,
        )
        if ticket is None:
            raise ArchiveAccessDenied(
                "unknown_ticket",
                "ticket verifier is absent from this control plane; "
                "recovery volumes do not restore authorization",
            )
        return ticket

    def revoke_session(self, session_id: str, *, at: str, reason: str) -> List[str]:
        data = self.load()
        revoked: List[str] = []
        for ticket in data["tickets"]:
            in_session = any(
                scope.get("session_id") == session_id
                for scope in ticket.get("scopes", [])
            )
            if in_session and ticket.get("status") == "active":
                ticket["status"] = "revoked"
                ticket["revoked_at"] = iso_cst(at)
                ticket["revocation_reason"] = reason
                revoked.append(ticket["ticket_id"])
        self.save(data)
        return revoked

    def volume_snapshot(self) -> Dict[str, Any]:
        """Return ticket verifiers for a volume; never include identity certs."""
        data = self.load()
        return {
            "schema": "collab-archive-auth-snapshot/v1",
            "credentials": [],
            "tickets": json.loads(json.dumps(data.get("tickets", []))),
            "note": "token hashes and scopes only; plaintext tokens are not stored",
        }


class ArchiveService:
    """Application-controlled reader, index, export, termination and restore."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.ledger_path = self.root / "ledger.json"
        self.vault_dir = self.root / "vault"
        self.receipts_dir = self.root / "receipts"
        self.terminations_dir = self.root / "terminations"
        for directory in (
            self.vault_dir,
            self.receipts_dir,
            self.terminations_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self.keys = KeyStore(self.root)
        self.auth = AuthStore(self.root)
        if self.ledger_path.exists():
            self.ledger = read_json(self.ledger_path)
        else:
            self.ledger = {
                "schema": ARCHIVE_SCHEMA,
                "created_at": now_iso(),
                "sessions": {},
            }
        self.save_ledger()

    def save_ledger(self) -> None:
        write_json(self.ledger_path, self.ledger)

    # ---------- ingestion and verification ----------

    def ingest_confirmed_text(
        self,
        *,
        session_id: str,
        title: str,
        segment_id: str,
        version_id: str,
        anchor_id: str,
        text: str,
        consent_id: str,
        full_text_until: str,
        task_id: str,
        completion_id: str,
        source_workspace: Optional[str | Path] = None,
        evidence: Optional[Dict[str, Any]] = None,
        kind: str = "initial",
        granted_by: Optional[str] = None,
        signed_by: Optional[str] = None,
        created_at: Optional[str] = None,
        metadata_only_from: Optional[str] = None,
        reviewer: str = REVIEWER,
    ) -> Dict[str, Any]:
        if not text:
            raise ArchiveError("cannot seal an empty teaching segment")

        if source_workspace is not None:
            workspace = Workspace(source_workspace)
            anchor = next(
                (
                    item
                    for item in workspace.doc.get("anchors", [])
                    if item.get("id") == anchor_id
                ),
                None,
            )
            if anchor is None:
                raise ArchiveError(
                    f"original anchor {anchor_id!r} is missing from {source_workspace}"
                )
            if anchor.get("text") != text:
                raise ArchiveError(
                    "archived text does not match the partner-reopened original anchor"
                )

        created = iso_cst(created_at or now_iso())
        session = self.ledger["sessions"].setdefault(
            session_id,
            {
                "session_id": session_id,
                "title": title,
                "anchor_ids": [],
                "status": "active",
                "created_at": created,
                "policy_owner": "档案所展期、提前终止日与旧账组",
                "responsible_officer": OFFICER,
                "versions": {},
                "completion_records": [],
                "consents": {},
                "reconciliation_task": {},
                "termination": None,
                "expiration": None,
            },
        )
        if anchor_id not in session["anchor_ids"]:
            session["anchor_ids"].append(anchor_id)
        if version_id in session["versions"]:
            raise ArchiveError(f"version already archived: {version_id}")

        key_id = f"KEY-{segment_id.removeprefix('SEG-')}"
        _, key = self.keys.create(key_id)
        payload = json.dumps(
            {"text": text, "char_index": build_char_index(text)},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        aad = {
            "schema": SEAL_SCHEMA,
            "session_id": session_id,
            "segment_id": segment_id,
            "version_id": version_id,
            "anchor_id": anchor_id,
            "kind": kind,
        }
        envelope = seal_text(payload, key, aad)
        envelope.update(
            {
                "key_id": key_id,
                "session_id": session_id,
                "segment_id": segment_id,
                "version_id": version_id,
            }
        )
        write_json(self.vault_dir / f"{segment_id}.json", envelope, mode=0o600)
        os.chmod(self.vault_dir / f"{segment_id}.json", 0o600)

        version_record = {
            "segment_id": segment_id,
            "version_id": version_id,
            "kind": kind,
            "anchor_id": anchor_id,
            "consent_id": consent_id,
            "granted_by": granted_by,
            "signed_by": signed_by,
            "created_at": created,
            "full_text_until": iso_cst(full_text_until),
            "metadata_only_from": iso_cst(
                metadata_only_from
                or to_datetime(full_text_until) + timedelta(seconds=1)
            ),
            "char_count": len(text),
            "body_sha256": sha256_text(text),
            "sealed_path": str(self.vault_dir / f"{segment_id}.json"),
            "key_id": key_id,
            "key_status": "active",
            "source_evidence": evidence or {},
        }
        session["versions"][version_id] = version_record
        session["consents"][consent_id] = {
            "consent_id": consent_id,
            "version_id": version_id,
            "anchor_id": anchor_id,
            "granted_by": granted_by or signed_by,
            "full_text_until": version_record["full_text_until"],
            "metadata_only_from": version_record["metadata_only_from"],
            "verified_against": "partner-confirmed reopenable collab anchor",
        }

        completion = {
            "completion_id": completion_id,
            "kind": kind,
            "status": "partner_confirmed_archived",
            "session_id": session_id,
            "version_id": version_id,
            "segment_id": segment_id,
            "anchor_id": anchor_id,
            "recorded_at": created,
            "body_sha256": version_record["body_sha256"],
        }
        session["completion_records"].append(completion)

        if not session.get("reconciliation_task"):
            session["reconciliation_task"] = {
                "task_id": task_id,
                "kind": "human_reviewed_non_text_reconciliation",
                "reviewer": reviewer,
                "reviewed_at": created,
                "contains_body": False,
                "status": "approved",
            }
        else:
            session["reconciliation_task"].setdefault("related_task_ids", []).append(
                task_id
            )

        receipt = {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": f"REC-INGEST-{segment_id}",
            "generated_at": now_iso(),
            "session_id": session_id,
            "segment_id": segment_id,
            "version_id": version_id,
            "anchor_id": anchor_id,
            "kind": "ingest-sealed",
            "task_id": task_id,
            "completion_id": completion_id,
            "body_sha256": version_record["body_sha256"],
            "full_text_returned": False,
        }
        write_json(
            self.receipts_dir / f"REC-INGEST-{segment_id}.json", receipt
        )
        self.save_ledger()
        return {
            "session_id": session_id,
            "segment_id": segment_id,
            "version_id": version_id,
            "body_sha256": version_record["body_sha256"],
            "receipt": receipt,
        }

    # ---------- policy and read paths ----------

    def _get_session(self, session_id: str) -> Dict[str, Any]:
        session = self.ledger["sessions"].get(session_id)
        if session is None:
            raise ArchiveAccessDenied(
                "unknown_session",
                f"named performance is not in this archive: {session_id}",
            )
        return session

    def _get_version(
        self, session: Dict[str, Any], segment_id: Optional[str], version_id: Optional[str]
    ) -> Dict[str, Any]:
        if version_id is not None:
            version = session["versions"].get(version_id)
            if version is None:
                raise ArchiveAccessDenied("unknown_version", "version not found")
            return version
        if segment_id is None:
            raise ArchiveAccessDenied("missing_segment", "segment_id or version_id required")
        version = next(
            (
                item
                for item in session["versions"].values()
                if item.get("segment_id") == segment_id
            ),
            None,
        )
        if version is None:
            raise ArchiveAccessDenied("unknown_segment", "segment not found")
        return version

    @staticmethod
    def _scope_matches(
        scope: Dict[str, str], session_id: str, segment_id: str, action: str
    ) -> bool:
        return (
            scope.get("session_id") == session_id
            and scope.get("segment_id", "ALL") in ("ALL", segment_id)
            and action in scope.get("actions", ["read"])
        )

    def safe_receipt(
        self, session_id: str, *, at: Optional[str] = None, reason: Optional[str] = None
    ) -> Dict[str, Any]:
        session = self.ledger["sessions"].get(session_id)
        if session is None:
            return {
                "schema": RECEIPT_SCHEMA,
                "access": "denied",
                "reason": reason or "unknown_session",
                "session_id": session_id,
                "full_text_returned": False,
            }

        task = session.get("reconciliation_task") or {}
        completions = session.get("completion_records", [])
        original = next(
            (item for item in completions if item.get("kind") == "initial"),
            completions[0] if completions else None,
        )

        def safe_completion(item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
            if not item:
                return None
            return {
                key: item[key]
                for key in (
                    "completion_id",
                    "kind",
                    "status",
                    "session_id",
                    "version_id",
                    "segment_id",
                    "anchor_id",
                    "recorded_at",
                    "body_sha256",
                )
                if key in item
            }

        termination = session.get("termination")
        expiration = session.get("expiration")
        if termination:
            completion_status = "closed_early"
        elif expiration:
            completion_status = "expired_metadata_only"
        elif at and any(
            to_datetime(version.get("full_text_until", "9999")) <= to_datetime(at)
            for version in session.get("versions", {}).values()
        ):
            completion_status = "expired_metadata_only"
        else:
            completion_status = session.get("status", "active")

        return {
            "schema": RECEIPT_SCHEMA,
            "receipt_id": f"REC-SAFE-{session_id}",
            "generated_at": now_iso(),
            "access": "denied" if reason else "reconciliation",
            "checked_at": iso_cst(at) if at else now_iso(),
            "reason": reason,
            "session_id": session_id,
            "named_performance": session.get("title"),
            "anchor_ids": session.get("anchor_ids", []),
            "task_id": task.get("task_id"),
            "human_reviewed": bool(task.get("reviewer")),
            "reviewer": task.get("reviewer"),
            "completion_status": completion_status,
            "original_completion": safe_completion(original),
            "completion_records": [safe_completion(item) for item in completions],
            "termination": termination,
            "expiration": expiration,
            "full_text_returned": False,
            "retained_non_text_fields": [
                "session_id",
                "named_performance",
                "anchor_id",
                "task_id",
                "completion_id",
                "completion_status",
                "termination_id",
                "effective_at",
                "responsible_officer",
            ],
        }

    def authorize(
        self,
        token: Optional[str],
        *,
        action: str,
        session_id: str,
        segment_id: str,
        at: str,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        ticket = self.auth.authenticate(token)
        at_dt = to_datetime(at)
        session = self._get_session(session_id)
        version = self._get_version(session, segment_id, None)
        reasons: List[str] = []

        if not (to_datetime(ticket["valid_from"]) <= at_dt < to_datetime(ticket["expires_at"])):
            reasons.append("ticket_time_window_expired")
        if ticket.get("status") != "active":
            reasons.append(f"ticket_{ticket.get('status', 'unknown')}")
        if not any(
            self._scope_matches(scope, session_id, segment_id, action)
            for scope in ticket.get("scopes", [])
        ):
            reasons.append("scope_mismatch")

        credential = next(
            (
                item
                for item in self.auth.load().get("credentials", [])
                if item.get("credential_id") == ticket.get("credential_id")
            ),
            None,
        )
        if credential is not None:
            if credential.get("status") != "valid":
                reasons.append("claim_credential_invalid")
            if not (
                to_datetime(credential["valid_from"])
                <= at_dt
                < to_datetime(credential["expires_at"])
            ):
                reasons.append("claim_credential_expired")

        termination = session.get("termination")
        if termination and to_datetime(termination["effective_at"]) <= at_dt:
            reasons.append("session_terminated_early")
        expiration = session.get("expiration")
        if expiration and to_datetime(expiration["expired_at"]) <= at_dt:
            reasons.append("session_retention_expired")
        if at_dt >= to_datetime(version["full_text_until"]):
            reasons.append("version_retention_expired")

        if reasons:
            receipt = self.safe_receipt(
                session_id, at=at, reason=";".join(reasons)
            )
            raise ArchiveAccessDenied(
                reasons[0],
                "retention policy denied this application read path",
                receipt,
            )
        return ticket, session, version

    def _decrypt_segment(
        self, version: Dict[str, Any]
    ) -> Dict[str, Any]:
        envelope_path = Path(version["sealed_path"])
        if not envelope_path.exists():
            # The archived path may be relative to another restored root.
            envelope_path = self.vault_dir / f"{version['segment_id']}.json"
        envelope = read_json(envelope_path)
        if envelope.get("session_id") != self._current_session_id(version):
            raise ArchiveAccessDenied(
                "session_binding_mismatch", "seal belongs to another named session"
            )
        key = self.keys.load(version["key_id"])
        plaintext = open_seal(envelope, key)
        payload = json.loads(plaintext)
        if not isinstance(payload, dict) or "text" not in payload:
            raise ArchiveError("sealed payload has unexpected shape")
        return payload

    def _current_session_id(self, version: Dict[str, Any]) -> str:
        for session_id, session in self.ledger["sessions"].items():
            if version.get("version_id") in session.get("versions", {}):
                return session_id
        return ""

    def read_segment(
        self,
        token: Optional[str],
        *,
        session_id: str,
        segment_id: Optional[str] = None,
        version_id: Optional[str] = None,
        at: str,
    ) -> Dict[str, Any]:
        session = self._get_session(session_id)
        version = self._get_version(session, segment_id, version_id)
        segment_id = version["segment_id"]
        self.authorize(
            token,
            action="read",
            session_id=session_id,
            segment_id=segment_id,
            at=at,
        )
        payload = self._decrypt_segment(version)
        return {
            "access": "ok",
            "read_path": "archive.reader",
            "session_id": session_id,
            "segment_id": segment_id,
            "version_id": version["version_id"],
            "anchor_id": version["anchor_id"],
            "at": iso_cst(at),
            "text": payload["text"],
            "char_count": payload["char_index"]["char_count"],
            "body_sha256": version["body_sha256"],
        }

    def query_index(
        self,
        token: Optional[str],
        *,
        session_id: str,
        segment_id: str,
        char: str,
        at: str,
    ) -> Dict[str, Any]:
        if len(char) != 1:
            raise ArchiveError("index query expects exactly one character")
        session = self._get_session(session_id)
        version = self._get_version(session, segment_id, None)
        self.authorize(
            token,
            action="index",
            session_id=session_id,
            segment_id=segment_id,
            at=at,
        )
        payload = self._decrypt_segment(version)
        positions = payload["char_index"]["positions"].get(char, [])
        return {
            "access": "ok",
            "read_path": "archive.char_index",
            "session_id": session_id,
            "segment_id": segment_id,
            "char": char,
            "positions": positions,
            "match_count": len(positions),
            "does_not_return_context": True,
        }

    def export_readable(
        self,
        token: Optional[str],
        *,
        session_id: str,
        segment_id: str,
        at: str,
    ) -> Dict[str, Any]:
        result = self.read_segment(
            token,
            session_id=session_id,
            segment_id=segment_id,
            at=at,
        )
        return {
            "access": "ok",
            "read_path": "archive.export",
            "exported_at": now_iso(),
            "session_id": session_id,
            "segment": {
                key: result[key]
                for key in (
                    "session_id",
                    "segment_id",
                    "version_id",
                    "anchor_id",
                    "at",
                    "text",
                    "char_count",
                    "body_sha256",
                )
            },
        }

    # ---------- termination and expiry ----------

    def terminate_session(
        self,
        session_id: str,
        *,
        at: str,
        officer: str = OFFICER,
        reason: str = "second-beat early closure",
        task_id: Optional[str] = None,
        reviewer: str = REVIEWER,
    ) -> Dict[str, Any]:
        session = self._get_session(session_id)
        if session.get("termination"):
            raise ArchiveError(f"session already terminated: {session_id}")
        term_id = f"TERM-{session_id.removeprefix('SCN-')}"
        effective_at = iso_cst(at)
        session["status"] = "closed_early"
        session["termination"] = {
            "termination_id": term_id,
            "effective_at": effective_at,
            "officer": officer,
            "reason": reason,
            "recorded_at": now_iso(),
        }
        if task_id:
            session["reconciliation_task"].update(
                {
                    "task_id": task_id,
                    "kind": "human_reviewed_non_text_reconciliation",
                    "reviewer": reviewer,
                    "reviewed_at": effective_at,
                    "contains_body": False,
                    "status": "approved",
                    "termination_id": term_id,
                }
            )

        revoked = self.auth.revoke_session(
            session_id, at=effective_at, reason=term_id
        )
        destroyed: List[Dict[str, Any]] = []
        for version in session["versions"].values():
            destruction = self.keys.destroy(
                version["key_id"], reason=term_id, officer=officer
            )
            version["key_status"] = "destroyed"
            destroyed.append(destruction)

        receipt = self.safe_receipt(
            session_id, at=effective_at, reason="session_terminated_early"
        )
        receipt["receipt_id"] = f"{term_id}-RECEIPT"
        receipt_path = self.receipts_dir / f"{term_id}-receipt.json"
        write_json(receipt_path, receipt)

        record = {
            "schema": "collab-termination/v1",
            "termination": session["termination"],
            "revoked_tickets": revoked,
            "key_destructions": destroyed,
            "reconciliation_receipt": str(receipt_path),
            "safe_fields_only": True,
        }
        termination_path = self.terminations_dir / f"{term_id}.json"
        write_json(termination_path, record)
        self.save_ledger()
        return {
            "termination_id": term_id,
            "effective_at": effective_at,
            "revoked_tickets": revoked,
            "destroyed_keys": destroyed,
            "receipt_path": str(receipt_path),
            "termination_path": str(termination_path),
            "receipt": receipt,
        }

    def expire_session(
        self,
        session_id: str,
        *,
        at: str,
        officer: str = OFFICER,
        reason: str = "normal full-text retention deadline reached",
    ) -> Dict[str, Any]:
        session = self._get_session(session_id)
        if session.get("termination"):
            raise ArchiveError("terminated sessions use termination flow")
        if session.get("expiration"):
            return {"expiration": session["expiration"], "destroyed_keys": []}
        expired_at = iso_cst(at)
        exp_id = f"EXP-{session_id.removeprefix('SCN-')}"
        session["status"] = "expired"
        session["expiration"] = {
            "expiration_id": exp_id,
            "expired_at": expired_at,
            "officer": officer,
            "reason": reason,
            "recorded_at": now_iso(),
        }
        destroyed = []
        for version in session["versions"].values():
            destruction = self.keys.destroy(
                version["key_id"], reason=exp_id, officer=officer
            )
            version["key_status"] = "destroyed"
            destroyed.append(destruction)
        receipt = self.safe_receipt(
            session_id, at=expired_at, reason="version_retention_expired"
        )
        receipt["receipt_id"] = f"{exp_id}-RECEIPT"
        receipt_path = self.receipts_dir / f"{exp_id}-receipt.json"
        write_json(receipt_path, receipt)
        write_json(
            self.terminations_dir / f"{exp_id}.json",
            {
                "schema": "collab-retention-expiry/v1",
                "expiration": session["expiration"],
                "key_destructions": destroyed,
                "reconciliation_receipt": str(receipt_path),
            },
        )
        self.save_ledger()
        return {
            "expiration_id": exp_id,
            "expired_at": expired_at,
            "destroyed_keys": destroyed,
            "receipt_path": str(receipt_path),
            "receipt": receipt,
        }

    # ---------- recovery volume ----------

    def create_recovery_volume(
        self, volume_path: str | Path, *, created_at: Optional[str] = None
    ) -> Dict[str, Any]:
        volume_path = Path(volume_path)
        volume_path.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix="recovery-staging-", dir=str(self.root))
        )
        try:
            (staging / "vault").mkdir()
            (staging / "receipts").mkdir()
            (staging / "auth").mkdir()
            shutil.copy2(self.ledger_path, staging / "ledger.json")
            for path in self.vault_dir.glob("*.json"):
                shutil.copy2(path, staging / "vault" / path.name)
            for path in self.receipts_dir.glob("*.json"):
                shutil.copy2(path, staging / "receipts" / path.name)
            write_json(
                staging / "auth" / "credentials.json", self.auth.volume_snapshot()
            )

            files: List[Dict[str, Any]] = []
            for path in sorted(staging.rglob("*")):
                if path.is_file():
                    files.append(
                        {
                            "path": path.relative_to(staging).as_posix(),
                            "size": path.stat().st_size,
                            "sha256": sha256_bytes(path.read_bytes()),
                        }
                    )
            manifest = {
                "schema": VOLUME_SCHEMA,
                "volume_id": f"VOL-{secrets.token_hex(6).upper()}",
                "created_at": iso_cst(created_at or now_iso()),
                "source_archive": str(self.root),
                "files": files,
                "included": {
                    "ledger": "ledger.json",
                    "sealed_segments": "vault/*.json",
                    "reconciliation_receipts": "receipts/*.json",
                    "ticket_verifiers": "auth/credentials.json",
                },
                "excluded": [
                    "keys/*.key",
                    "active key registry material",
                    "plaintext collab workspaces",
                    "plaintext bearer tokens",
                    "claim credentials",
                ],
                "key_material_included": False,
                "bearer_token_plaintext_included": False,
                "claim_credentials_included": False,
                "restore_policy": (
                    "restore ciphertext and reconciliation only; prune grants "
                    "that are still valid at restore time"
                ),
            }
            write_json(staging / "manifest.json", manifest)
            manifest_hash = sha256_bytes((staging / "manifest.json").read_bytes())
            manifest["manifest_sha256"] = manifest_hash

            if volume_path.suffix == ".tar":
                if volume_path.exists():
                    volume_path.unlink()
                with tarfile.open(volume_path, "w") as archive:
                    for path in sorted(staging.rglob("*")):
                        if path.is_file():
                            archive.add(
                                path,
                                arcname=path.relative_to(staging).as_posix(),
                            )
            else:
                if volume_path.exists():
                    shutil.rmtree(volume_path)
                shutil.copytree(staging, volume_path)

            return {
                "volume": str(volume_path),
                "volume_id": manifest["volume_id"],
                "manifest": manifest,
                "file_count": len(files) + 1,
            }
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    @staticmethod
    def restore_volume(
        volume_path: str | Path,
        target_root: str | Path,
        *,
        as_of: str,
        force: bool = True,
    ) -> Tuple["ArchiveService", Dict[str, Any]]:
        volume_path = Path(volume_path)
        target = Path(target_root)
        if target.exists() and any(target.iterdir()) and not force:
            raise FileExistsError(f"restore target is not empty: {target}")
        target.mkdir(parents=True, exist_ok=True)

        with tarfile.open(volume_path, "r") as archive:
            for member in archive.getmembers():
                parts = Path(member.name).parts
                if (
                    member.name.startswith("/")
                    or member.name.startswith("..")
                    or Path(member.name).is_absolute()
                    or ".." in parts
                    or member.issym()
                    or member.islnk()
                ):
                    raise ArchiveError(f"unsafe recovery volume member: {member.name}")
            archive.extractall(target)

        manifest = read_json(target / "manifest.json")
        for item in manifest.get("files", []):
            path = target / item["path"]
            if not path.exists() or sha256_bytes(path.read_bytes()) != item["sha256"]:
                raise ArchiveError(f"recovery volume hash verification failed: {item['path']}")

        pruned: List[str] = []
        auth_path = target / "auth" / "credentials.json"
        if auth_path.exists():
            auth_data = read_json(auth_path)
            kept: List[Dict[str, Any]] = []
            as_of_dt = to_datetime(as_of)
            for ticket in auth_data.get("tickets", []):
                still_valid = (
                    ticket.get("status") == "active"
                    and to_datetime(ticket["valid_from"]) <= as_of_dt
                    < to_datetime(ticket["expires_at"])
                )
                if still_valid:
                    pruned.append(ticket["ticket_id"])
                else:
                    kept.append(ticket)
            auth_data["tickets"] = kept
            auth_data["credentials"] = []
            auth_data["restored_at"] = now_iso()
            auth_data["restore_as_of"] = iso_cst(as_of)
            auth_data["active_tickets_pruned"] = pruned
            write_json(auth_path, auth_data, mode=0o600)
            os.chmod(auth_path, 0o600)

        (target / "keys").mkdir(exist_ok=True)
        report = {
            "schema": "collab-restore-report/v1",
            "volume": str(volume_path),
            "target": str(target),
            "restored_at": now_iso(),
            "manifest_verified": True,
            "key_files_restored": len(list((target / "keys").glob("*.key"))),
            "active_tickets_pruned": pruned,
            "plaintext_tokens_restored": 0,
            "note": "Ciphertext, index payloads and reconciliation slips restored; "
            "key material and still-valid authorization were not restored.",
        }
        write_json(target / "restore-report.json", report)
        return ArchiveService(target), report


def write_retention_guard(
    collab_root: str | Path,
    *,
    archive_root: str | Path,
    session_id: str,
    segment_id: str,
    full_text_until: str,
) -> Dict[str, Any]:
    """Place a policy sidecar that makes the ordinary collab text reader gated."""
    guard = {
        "schema": GUARD_SCHEMA,
        "collab_root": str(Path(collab_root).resolve()),
        "archive_root": str(Path(archive_root).resolve()),
        "session_id": session_id,
        "segment_id": segment_id,
        "full_text_until": iso_cst(full_text_until),
        "enforcement": "archive-ledger-policy-and-per-segment-key",
    }
    write_json(Path(collab_root) / "retention-guard.json", guard)
    return guard


def guarded_text(
    collab_root: str | Path, token: Optional[str], at: Optional[str]
) -> int:
    """Serve ``collab text`` through the same retention policy as archive paths."""
    root = Path(collab_root)
    guard = read_json(root / "retention-guard.json")
    service = ArchiveService(guard["archive_root"])
    try:
        result = service.read_segment(
            token,
            session_id=guard["session_id"],
            segment_id=guard["segment_id"],
            at=at or now_iso(),
        )
    except ArchiveAccessDenied as exc:
        print(
            safe_json_dumps(
                {
                    "access": "denied",
                    "reader": "collab.text+retention-guard",
                    "code": exc.code,
                    "error": str(exc),
                    "receipt": exc.receipt,
                }
            ),
            end="",
        )
        return 3
    sys.stdout.write(result["text"] + "\n")
    return 0


def build_archive_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="collab-editor archive")
    sub = parser.add_subparsers(dest="archive_command", required=True)

    def add_policy_args(child: argparse.ArgumentParser) -> None:
        child.add_argument("--root", required=True)
        child.add_argument("--token", help="bearer ticket; defaults to COLLAB_ARCHIVE_TOKEN")
        child.add_argument("--session", required=True)
        child.add_argument("--segment")
        child.add_argument("--version")
        child.add_argument("--at", required=True)

    read = sub.add_parser("read", help="policy-gated segment reader")
    add_policy_args(read)

    index = sub.add_parser("index", help="policy-gated character index lookup")
    add_policy_args(index)
    index.add_argument("--char", required=True)

    export = sub.add_parser("export", help="policy-gated archive export")
    add_policy_args(export)

    receipt = sub.add_parser("receipt", help="show the non-text reconciliation slip")
    receipt.add_argument("--root", required=True)
    receipt.add_argument("--session", required=True)
    receipt.add_argument("--at")

    restore = sub.add_parser("restore", help="restore a data-only recovery volume")
    restore.add_argument("--volume", required=True)
    restore.add_argument("--target", required=True)
    restore.add_argument("--at", required=True)

    scan = sub.add_parser("scan", help="scan an application root for retained needles")
    scan.add_argument("--root", required=True)
    scan.add_argument("--needle", action="append", default=[])

    return parser


def archive_main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_archive_parser().parse_args(argv)
    token = getattr(args, "token", None) or os.environ.get("COLLAB_ARCHIVE_TOKEN")

    try:
        if args.archive_command in {"read", "index", "export"}:
            service = ArchiveService(args.root)
            if args.archive_command == "read":
                result = service.read_segment(
                    token,
                    session_id=args.session,
                    segment_id=args.segment,
                    version_id=args.version,
                    at=args.at,
                )
            elif args.archive_command == "index":
                if not args.segment:
                    raise ArchiveError("--segment is required for index")
                result = service.query_index(
                    token,
                    session_id=args.session,
                    segment_id=args.segment,
                    char=args.char,
                    at=args.at,
                )
            else:
                if not args.segment:
                    raise ArchiveError("--segment is required for export")
                result = service.export_readable(
                    token,
                    session_id=args.session,
                    segment_id=args.segment,
                    at=args.at,
                )
            print(safe_json_dumps(result), end="")
            return 0

        if args.archive_command == "receipt":
            service = ArchiveService(args.root)
            receipt = service.safe_receipt(
                args.session, at=args.at, reason="reconciliation-query"
            )
            print(safe_json_dumps(receipt), end="")
            return 0

        if args.archive_command == "restore":
            _, report = ArchiveService.restore_volume(
                args.volume, args.target, as_of=args.at
            )
            print(safe_json_dumps(report), end="")
            return 0

        if args.archive_command == "scan":
            findings = scan_plaintext(args.root, args.needle)
            print(safe_json_dumps({"clean": not findings, "findings": findings}), end="")
            return 1 if findings else 0

    except ArchiveAccessDenied as exc:
        print(
            safe_json_dumps(
                {
                    "access": "denied",
                    "code": exc.code,
                    "error": str(exc),
                    "receipt": exc.receipt,
                }
            ),
            end="",
        )
        return 3
    except Exception as exc:  # CLI boundary: keep machine-readable failure.
        print(
            safe_json_dumps(
                {"access": "error", "error": f"{type(exc).__name__}: {exc}"}
            ),
            end="",
        )
        return 2

    parser.error(f"unhandled archive command: {args.archive_command}")
    return 2
