"""Quarantine storage and SHA-256 integrity verification for SentinelX Model 2.

Moves blocked/quarantined PDFs into a restricted vault using a neutral `.qtn`
extension (preventing accidental opening), tracks metadata and SHA-256 hashes
in a manifest, enforces explicit authorization for restoration, and verifies
SHA-256 integrity before restoring any file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MODEL2_DIR = Path(__file__).resolve().parent
DEFAULT_VAULT_DIR = MODEL2_DIR / "quarantine_vault"


class QuarantineError(Exception):
    """Base exception for quarantine operations."""


class IntegrityVerificationError(QuarantineError):
    """Raised when a quarantined file fails SHA-256 verification before restore."""


class AuthorizationRequiredError(QuarantineError):
    """Raised when restoration is attempted without explicit authorization."""


def compute_sha256(file_path: str | Path) -> str:
    """Compute the hex SHA-256 digest of a file in streaming chunks."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found for hashing: {path}")

    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


class QuarantineManager:
    """Manages restricted PDF quarantine storage, manifests, and safe restoration."""

    def __init__(self, vault_dir: str | Path = DEFAULT_VAULT_DIR) -> None:
        self.vault_dir = Path(vault_dir)
        self.items_dir = self.vault_dir / "items"
        self.manifest_path = self.vault_dir / "quarantine_manifest.json"
        self.audit_log_path = self.vault_dir / "action_audit_log.jsonl"
        self._ensure_vault_structure()

    def _ensure_vault_structure(self) -> None:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.items_dir.mkdir(parents=True, exist_ok=True)
        if not self.manifest_path.is_file():
            self.manifest_path.write_text(json.dumps({"items": {}}, indent=2), encoding="utf-8")

    def _load_manifest(self) -> Dict[str, Any]:
        self._ensure_vault_structure()
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def _save_manifest(self, manifest: Dict[str, Any]) -> None:
        self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    def record_audit_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Append a timestamped action record to the JSONL audit log."""
        self._ensure_vault_structure()
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            **event,
        }
        with self.audit_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def quarantine_file(
        self,
        file_path: str | Path,
        reason: str = "User selected Quarantine",
        prediction_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Move a PDF into restricted quarantine storage and record its SHA-256.

        Never executes or deletes the file. The file is renamed with a neutral
        `.qtn` extension and marked read-only inside the quarantine vault.
        """
        src = Path(file_path).resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Cannot quarantine missing file: {src}")

        sha256_hash = compute_sha256(src)
        file_size = src.stat().st_size
        quarantine_id = f"qtn_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
        vault_file = self.items_dir / f"{quarantine_id}.qtn"

        shutil.move(str(src), str(vault_file))

        # Restrict permissions (read-only) to prevent accidental modification/opening
        try:
            os.chmod(vault_file, stat.S_IREAD)
        except OSError:
            pass

        timestamp = datetime.now(timezone.utc).isoformat()
        record: Dict[str, Any] = {
            "quarantine_id": quarantine_id,
            "status": "QUARANTINED",
            "original_path": str(src),
            "original_filename": src.name,
            "vault_path": str(vault_file),
            "sha256": sha256_hash,
            "file_size_bytes": file_size,
            "reason": reason,
            "quarantined_at_utc": timestamp,
            "restored_at_utc": None,
            "restored_by": None,
            "prediction": (prediction_result or {}).get("prediction"),
            "confidence": (prediction_result or {}).get("confidence"),
            "risk_level": (prediction_result or {}).get("risk_level"),
        }

        manifest = self._load_manifest()
        manifest["items"][quarantine_id] = record
        self._save_manifest(manifest)

        self.record_audit_event(
            {
                "action": "QUARANTINE",
                "quarantine_id": quarantine_id,
                "original_path": str(src),
                "vault_path": str(vault_file),
                "sha256": sha256_hash,
                "reason": reason,
                "prediction": record["prediction"],
                "confidence": record["confidence"],
            }
        )
        return record

    def verify_quarantined_integrity(self, quarantine_id: str) -> Dict[str, Any]:
        """Verify that a quarantined file's current SHA-256 matches its recorded hash."""
        manifest = self._load_manifest()
        record = manifest["items"].get(quarantine_id)
        if not record:
            raise QuarantineError(f"Unknown quarantine ID: {quarantine_id}")
        if record["status"] != "QUARANTINED":
            raise QuarantineError(
                f"Item {quarantine_id} is not currently quarantined (status={record['status']})."
            )

        vault_file = Path(record["vault_path"])
        if not vault_file.is_file():
            raise FileNotFoundError(
                f"Quarantined file missing from vault: {vault_file}"
            )

        expected_hash = record["sha256"]
        actual_hash = compute_sha256(vault_file)
        verified = hmac.compare_digest(expected_hash.lower(), actual_hash.lower())

        return {
            "quarantine_id": quarantine_id,
            "verified": verified,
            "expected_sha256": expected_hash,
            "actual_sha256": actual_hash,
        }

    def restore_file(
        self,
        quarantine_id: str,
        authorized: bool = False,
        authorized_by: str = "",
        restore_dir: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        """Restore a quarantined PDF only after explicit authorization and SHA-256 check.

        Never opens or executes the restored file.
        """
        if not authorized or not authorized_by.strip():
            raise AuthorizationRequiredError(
                "Explicit authorization (`authorized=True` and non-empty `authorized_by`) "
                "is required to restore a quarantined file."
            )

        integrity = self.verify_quarantined_integrity(quarantine_id)
        if not integrity["verified"]:
            self.record_audit_event(
                {
                    "action": "RESTORE_FAILED_INTEGRITY",
                    "quarantine_id": quarantine_id,
                    "authorized_by": authorized_by.strip(),
                    "expected_sha256": integrity["expected_sha256"],
                    "actual_sha256": integrity["actual_sha256"],
                }
            )
            raise IntegrityVerificationError(
                f"SHA-256 mismatch for {quarantine_id}! "
                f"Expected {integrity['expected_sha256']}, got {integrity['actual_sha256']}. "
                "Restoration aborted."
            )

        manifest = self._load_manifest()
        record = manifest["items"][quarantine_id]
        vault_file = Path(record["vault_path"])

        if restore_dir is not None:
            dest_dir = Path(restore_dir).resolve()
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / record["original_filename"]
        else:
            dest = Path(record["original_path"])
            dest.parent.mkdir(parents=True, exist_ok=True)

        if dest.exists():
            # Avoid silently overwriting an existing file
            stem = dest.stem
            suffix = dest.suffix
            dest = dest.with_name(f"{stem}_restored_{quarantine_id[-8:]}{suffix}")

        # Make writable before moving out of quarantine
        try:
            os.chmod(vault_file, stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass

        shutil.move(str(vault_file), str(dest))

        timestamp = datetime.now(timezone.utc).isoformat()
        record["status"] = "RESTORED"
        record["restored_at_utc"] = timestamp
        record["restored_by"] = authorized_by.strip()
        record["restored_path"] = str(dest)
        self._save_manifest(manifest)

        self.record_audit_event(
            {
                "action": "RESTORE_AUTHORIZED",
                "quarantine_id": quarantine_id,
                "restored_path": str(dest),
                "sha256": record["sha256"],
                "sha256_verified": True,
                "authorized_by": authorized_by.strip(),
            }
        )
        return record

    def list_items(self, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        """List quarantined (and optionally restored) items."""
        manifest = self._load_manifest()
        items = list(manifest["items"].values())
        if status_filter:
            items = [i for i in items if i.get("status") == status_filter]
        return items

    def get_item(self, quarantine_id: str) -> Optional[Dict[str, Any]]:
        """Return a single manifest record by quarantine ID."""
        manifest = self._load_manifest()
        return manifest["items"].get(quarantine_id)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="SentinelX Model 2 Quarantine Manager")
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list", help="List quarantined files")
    list_cmd.add_argument("--all", action="store_true", help="Include restored items")

    verify_cmd = sub.add_parser("verify", help="Verify SHA-256 of a quarantined file")
    verify_cmd.add_argument("quarantine_id")

    restore_cmd = sub.add_parser("restore", help="Restore a quarantined file with authorization")
    restore_cmd.add_argument("quarantine_id")
    restore_cmd.add_argument("--authorized-by", required=True, help="Authorizing user/analyst ID")
    restore_cmd.add_argument("--restore-dir", default=None, help="Optional target directory")

    args = parser.parse_args()
    qm = QuarantineManager()

    if args.command == "list":
        items = qm.list_items(None if args.all else "QUARANTINED")
        print(json.dumps(items, indent=2))
    elif args.command == "verify":
        print(json.dumps(qm.verify_quarantined_integrity(args.quarantine_id), indent=2))
    elif args.command == "restore":
        confirm = input(
            f"Confirm authorized restoration of {args.quarantine_id} by '{args.authorized_by}'? "
            "(type YES to confirm): "
        ).strip()
        if confirm != "YES":
            print("Restoration cancelled by user.")
        else:
            rec = qm.restore_file(
                quarantine_id=args.quarantine_id,
                authorized=True,
                authorized_by=args.authorized_by,
                restore_dir=args.restore_dir,
            )
            print(json.dumps(rec, indent=2))
