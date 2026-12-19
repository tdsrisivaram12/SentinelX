"""User-confirmation-based PDF blocking and decision workflow for SentinelX Model 2.

Provides:
  - FileBlocker: allow, block, block-and-quarantine, cancel, and authorized
    SHA-256-verified restoration with persistent block registry and audit logs.
  - run_decision_workflow: interactive post-ML confirmation workflow implementing
    BENIGN, SUSPICIOUS, MALICIOUS, and UNVERIFIED safety flows.

Safety invariants:
  - Never executes embedded JavaScript.
  - Never automatically opens or launches any PDF.
  - Never automatically deletes any PDF.
  - Requires explicit confirmation before executing actions, and an additional
    explicit risk confirmation phrase before allowing a MALICIOUS/UNVERIFIED PDF.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from model2.quarantine import (
    DEFAULT_VAULT_DIR,
    QuarantineManager,
    compute_sha256,
)

EXPLICIT_RISK_CONFIRMATION_PHRASE = "I ACCEPT THE RISK"


class FileBlockedError(Exception):
    """Raised when an attempt is made to release a file that is actively blocked."""


class FileBlocker:
    """Enforces Allow / Block / Quarantine decisions and records audit logs."""

    def __init__(self, vault_dir: str | Path = DEFAULT_VAULT_DIR) -> None:
        self.vault_dir = Path(vault_dir)
        self.quarantine_manager = QuarantineManager(vault_dir=self.vault_dir)
        self.registry_path = self.vault_dir / "blocked_registry.json"
        self._ensure_registry()

    def _ensure_registry(self) -> None:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        if not self.registry_path.is_file():
            self.registry_path.write_text(
                json.dumps({"blocked_hashes": {}}, indent=2), encoding="utf-8"
            )

    def _load_registry(self) -> Dict[str, Any]:
        self._ensure_registry()
        return json.loads(self.registry_path.read_text(encoding="utf-8"))

    def _save_registry(self, registry: Dict[str, Any]) -> None:
        self.registry_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")

    def is_blocked(self, file_path: str | Path) -> bool:
        """Return True if the file's SHA-256 is actively blocked by SentinelX."""
        path = Path(file_path)
        if not path.is_file():
            return False
        sha256 = compute_sha256(path)
        registry = self._load_registry()
        entry = registry["blocked_hashes"].get(sha256)
        return bool(entry and entry.get("status") == "BLOCKED")

    def _extract_audit_context(
        self, prediction_result: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        pred = prediction_result or {}
        summary = pred.get("security_summary") or {}
        return {
            "prediction": pred.get("prediction", "UNVERIFIED"),
            "confidence": pred.get("confidence"),
            "risk_level": pred.get("risk_level", "UNKNOWN"),
            "detected_indicators": summary.get("suspicious_indicators", []),
            "metadata_inconsistencies": summary.get("metadata_inconsistencies", []),
        }

    def allow_file(
        self,
        file_path: str | Path,
        prediction_result: Optional[Dict[str, Any]] = None,
        action_label: str = "ALLOW_FILE",
        explicit_risk_accepted: bool = False,
    ) -> Dict[str, Any]:
        """Mark a file as user-allowed without automatically opening or executing it."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"PDF file not found: {path}")

        sha256 = compute_sha256(path)
        registry = self._load_registry()
        existing = registry["blocked_hashes"].get(sha256)
        if existing and existing.get("status") == "BLOCKED" and not explicit_risk_accepted:
            raise FileBlockedError(
                f"File '{path.name}' (SHA-256: {sha256[:12]}...) is blocked by SentinelX. "
                "Explicit risk acceptance or authorized restoration is required."
            )

        ctx = self._extract_audit_context(prediction_result)
        event = self.quarantine_manager.record_audit_event(
            {
                "action": action_label,
                "file_path": str(path),
                "file_name": path.name,
                "sha256": sha256,
                "explicit_risk_accepted": explicit_risk_accepted,
                "auto_opened": False,
                **ctx,
            }
        )
        return {
            "status": "ALLOWED",
            "action": action_label,
            "file_path": str(path),
            "sha256": sha256,
            "auto_opened": False,
            "timestamp_utc": event["timestamp_utc"],
            "message": (
                "File has been marked as allowed by user decision. "
                "SentinelX does not automatically open PDFs."
            ),
        }

    def block_file(
        self,
        file_path: str | Path,
        reason: str = "Blocked by user decision",
        prediction_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Block a file from being released through SentinelX without deleting it."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"PDF file not found: {path}")

        sha256 = compute_sha256(path)
        timestamp = datetime.now(timezone.utc).isoformat()
        ctx = self._extract_audit_context(prediction_result)

        registry = self._load_registry()
        registry["blocked_hashes"][sha256] = {
            "status": "BLOCKED",
            "file_path": str(path),
            "file_name": path.name,
            "sha256": sha256,
            "reason": reason,
            "blocked_at_utc": timestamp,
            "quarantine_id": None,
            **ctx,
        }
        self._save_registry(registry)

        self.quarantine_manager.record_audit_event(
            {
                "action": "BLOCK_FILE",
                "file_path": str(path),
                "file_name": path.name,
                "sha256": sha256,
                "reason": reason,
                "deleted": False,
                **ctx,
            }
        )
        return {
            "status": "BLOCKED",
            "action": "BLOCK_FILE",
            "file_path": str(path),
            "sha256": sha256,
            "deleted": False,
            "timestamp_utc": timestamp,
            "message": "File is blocked from release through SentinelX.",
        }

    def block_and_quarantine(
        self,
        file_path: str | Path,
        reason: str = "Blocked and quarantined by user decision",
        prediction_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Block a file and move it into restricted quarantine storage."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"PDF file not found: {path}")

        sha256 = compute_sha256(path)
        ctx = self._extract_audit_context(prediction_result)

        qtn_record = self.quarantine_manager.quarantine_file(
            file_path=path,
            reason=reason,
            prediction_result=prediction_result,
        )

        registry = self._load_registry()
        registry["blocked_hashes"][sha256] = {
            "status": "BLOCKED",
            "file_path": str(path),
            "file_name": path.name,
            "sha256": sha256,
            "reason": reason,
            "blocked_at_utc": qtn_record["quarantined_at_utc"],
            "quarantine_id": qtn_record["quarantine_id"],
            "vault_path": qtn_record["vault_path"],
            **ctx,
        }
        self._save_registry(registry)

        return {
            "status": "BLOCKED_AND_QUARANTINED",
            "action": "BLOCK_AND_QUARANTINE",
            "quarantine_id": qtn_record["quarantine_id"],
            "original_path": qtn_record["original_path"],
            "vault_path": qtn_record["vault_path"],
            "sha256": sha256,
            "deleted": False,
            "timestamp_utc": qtn_record["quarantined_at_utc"],
            "message": (
                f"File blocked and moved to restricted quarantine "
                f"(ID: {qtn_record['quarantine_id']})."
            ),
        }

    def restore_quarantined_file(
        self,
        quarantine_id: str,
        authorized: bool = False,
        authorized_by: str = "",
        restore_dir: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        """Restore a quarantined file with authorization after SHA-256 verification."""
        restored = self.quarantine_manager.restore_file(
            quarantine_id=quarantine_id,
            authorized=authorized,
            authorized_by=authorized_by,
            restore_dir=restore_dir,
        )
        sha256 = restored["sha256"]
        registry = self._load_registry()
        if sha256 in registry["blocked_hashes"]:
            registry["blocked_hashes"][sha256]["status"] = "RESTORED_WITH_AUTHORIZATION"
            registry["blocked_hashes"][sha256]["restored_at_utc"] = restored["restored_at_utc"]
            registry["blocked_hashes"][sha256]["restored_by"] = restored["restored_by"]
            self._save_registry(registry)

        return {
            "status": "RESTORED",
            "action": "RESTORE_QUARANTINED",
            "quarantine_id": quarantine_id,
            "restored_path": restored["restored_path"],
            "sha256": sha256,
            "sha256_verified": True,
            "authorized_by": restored["restored_by"],
            "timestamp_utc": restored["restored_at_utc"],
        }

    def cancel_action(
        self,
        file_path: str | Path,
        prediction_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Cancel without opening, moving, or deleting the file, and log the event."""
        path = Path(file_path).resolve()
        sha256 = compute_sha256(path) if path.is_file() else None
        ctx = self._extract_audit_context(prediction_result)
        event = self.quarantine_manager.record_audit_event(
            {
                "action": "CANCEL",
                "file_path": str(path),
                "file_name": path.name,
                "sha256": sha256,
                "auto_opened": False,
                "deleted": False,
                **ctx,
            }
        )
        return {
            "status": "CANCELLED",
            "action": "CANCEL",
            "file_path": str(path),
            "sha256": sha256,
            "auto_opened": False,
            "deleted": False,
            "timestamp_utc": event["timestamp_utc"],
            "message": "Action cancelled. File was not opened, moved, or deleted.",
        }


def _format_analysis_banner(
    doc_path: Path, prediction_result: Dict[str, Any]
) -> List[str]:
    """Build the human-readable analysis summary displayed before user confirmation."""
    prediction = prediction_result.get("prediction", "UNVERIFIED")
    file_type = prediction_result.get("file_type", doc_path.suffix.lstrip(".").upper() or "UNKNOWN")
    confidence = prediction_result.get("confidence")
    risk_level = prediction_result.get("risk_level", "UNKNOWN")
    summary = prediction_result.get("security_summary") or {}
    indicators = (
        prediction_result.get("detected_indicators")
        or summary.get("suspicious_indicators")
        or []
    )
    inconsistencies = summary.get("metadata_inconsistencies") or []

    conf_display = f"{confidence:.2%}" if isinstance(confidence, (int, float)) else "N/A"

    lines = [
        "=" * 70,
        "SentinelX Model 2 — Multi-Format Document Threat Analysis",
        "=" * 70,
        f"File           : {doc_path.name}",
        f"File Type      : {file_type}",
        f"Path           : {doc_path}",
        f"ML Prediction  : {prediction}",
        f"Confidence     : {conf_display} (estimated class probability)",
        f"Risk Level     : {risk_level}",
        f"Indicators     : {', '.join(indicators) if indicators else 'None'}",
    ]
    if inconsistencies:
        lines.append(f"Metadata Issues: {', '.join(inconsistencies)}")
    if prediction == "UNVERIFIED":
        reason = prediction_result.get("reason") or prediction_result.get("error")
        if reason:
            lines.append(f"Reason         : {reason}")
    lines.append("-" * 70)
    return lines


def run_decision_workflow(
    pdf_path: str | Path,
    predictor: Any = None,
    blocker: Optional[FileBlocker] = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> Dict[str, Any]:
    """Run ML analysis followed by the interactive user-confirmation decision workflow.

    Safety rules:
      - Never executes embedded JavaScript.
      - Never automatically opens or deletes any PDF.
      - If ML prediction fails, classifies as UNVERIFIED and asks the user to decide.
      - Requires explicit confirmation before executing an action, plus an extra
        explicit risk confirmation phrase to allow a MALICIOUS or UNVERIFIED PDF.
    """
    path = Path(pdf_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"PDF file not found: {path}")

    active_blocker = blocker or FileBlocker()

    # 1. Run ML prediction via unified DocumentThreatPredictor (catch failures -> UNVERIFIED)
    try:
        if predictor is None:
            from model2.predict_document import DocumentThreatPredictor

            predictor = DocumentThreatPredictor()
        prediction_result = predictor.predict(path, include_details=True)
    except Exception as exc:
        prediction_result = {
            "filename": path.name,
            "file": path.name,
            "file_type": path.suffix.lstrip(".").upper() or "UNKNOWN",
            "prediction": "UNVERIFIED",
            "confidence": None,
            "risk_level": "UNKNOWN",
            "error": str(exc),
            "detected_indicators": [],
            "security_summary": {},
        }

    prediction = prediction_result.get("prediction", "UNVERIFIED")

    # 2. Display prediction, confidence, and detected indicators
    for line in _format_analysis_banner(path, prediction_result):
        output_fn(line)

    # 3. Present prediction-specific guidance and action menu
    if prediction == "BENIGN":
        output_fn("No significant threats detected.")
        options = {
            "1": ("ALLOW_FILE", "Allow File"),
            "2": ("CANCEL", "Cancel"),
        }
    elif prediction == "SUSPICIOUS":
        output_fn("This PDF contains suspicious characteristics.")
        options = {
            "1": ("OPEN_ANYWAY", "Open Anyway"),
            "2": ("QUARANTINE", "Quarantine"),
            "3": ("CANCEL", "Cancel"),
        }
    elif prediction == "MALICIOUS":
        output_fn(
            "DANGER! This PDF is classified as potentially malicious. "
            "Opening it may put your system at risk."
        )
        options = {
            "1": ("BLOCK_AND_QUARANTINE", "Block and Quarantine"),
            "2": ("CANCEL", "Cancel"),
            "3": (
                "OPEN_ANYWAY",
                "Open Anyway (requires additional explicit risk confirmation)",
            ),
        }
    else:  # UNVERIFIED fallback
        output_fn(
            "UNVERIFIED: ML prediction failed. SentinelX could not verify whether "
            "this PDF is safe. Please decide how to proceed."
        )
        options = {
            "1": ("BLOCK_AND_QUARANTINE", "Block and Quarantine"),
            "2": ("CANCEL", "Cancel"),
            "3": (
                "OPEN_ANYWAY",
                "Open Anyway (requires additional explicit risk confirmation)",
            ),
        }

    output_fn("\nChoose an action:")
    for key, (_, label) in options.items():
        output_fn(f"  {key}. {label}")

    choice = input_fn("Enter option number: ").strip()
    if choice not in options:
        output_fn("Invalid selection. Cancelling safely without modifying or opening the file.")
        outcome = active_blocker.cancel_action(path, prediction_result)
        return {"prediction_result": prediction_result, "decision": outcome}

    action_code, action_label = options[choice]

    # 4. Ask user to confirm before executing action
    confirm = input_fn(f"Confirm action '{action_label}'? [y/N]: ").strip().lower()
    if confirm not in {"y", "yes"}:
        output_fn("Confirmation declined. Action cancelled safely.")
        outcome = active_blocker.cancel_action(path, prediction_result)
        return {"prediction_result": prediction_result, "decision": outcome}

    # 5. Additional explicit risk confirmation for opening MALICIOUS or UNVERIFIED PDFs
    explicit_risk_accepted = False
    if action_code == "OPEN_ANYWAY" and prediction in {"MALICIOUS", "UNVERIFIED"}:
        output_fn(
            f"\nFINAL WARNING: This PDF is classified as {prediction}. "
            "SentinelX strongly recommends blocking and quarantining it."
        )
        typed = input_fn(
            f"Type '{EXPLICIT_RISK_CONFIRMATION_PHRASE}' to confirm you accept the risk: "
        ).strip()
        if typed != EXPLICIT_RISK_CONFIRMATION_PHRASE:
            output_fn("Explicit risk confirmation not provided. Action cancelled safely.")
            outcome = active_blocker.cancel_action(path, prediction_result)
            return {"prediction_result": prediction_result, "decision": outcome}
        explicit_risk_accepted = True

    # 6. Execute confirmed action (never auto-opens or deletes)
    if action_code == "ALLOW_FILE":
        outcome = active_blocker.allow_file(
            path,
            prediction_result=prediction_result,
            action_label="ALLOW_FILE",
            explicit_risk_accepted=False,
        )
    elif action_code == "OPEN_ANYWAY":
        outcome = active_blocker.allow_file(
            path,
            prediction_result=prediction_result,
            action_label="OPEN_ANYWAY_CONFIRMED",
            explicit_risk_accepted=True if explicit_risk_accepted or prediction == "SUSPICIOUS" else False,
        )
    elif action_code in {"QUARANTINE", "BLOCK_AND_QUARANTINE"}:
        outcome = active_blocker.block_and_quarantine(
            path,
            reason=f"User confirmed {action_code} for {prediction} PDF",
            prediction_result=prediction_result,
        )
    else:
        outcome = active_blocker.cancel_action(path, prediction_result)

    output_fn(f"\nAction recorded ({outcome['timestamp_utc']}): {outcome['status']}")
    output_fn(outcome["message"])
    return {"prediction_result": prediction_result, "decision": outcome}


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m model2.file_blocker <path_to_pdf>")
        sys.exit(1)

    result = run_decision_workflow(sys.argv[1])
    print("\n--- Recorded Decision JSON ---")
    print(json.dumps(result["decision"], indent=2))
