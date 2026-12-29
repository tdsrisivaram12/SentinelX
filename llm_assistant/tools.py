"""Controlled, strictly read-only LLM Tool Suite for SentinelX (Phase 7).

Security controls:
  - Explicit allowlist of 6 read-only tools — NO OS shell, NO filesystem writes,
    NO database mutations, NO access to user password/session tables.
  - Strict Pydantic v2 argument validation with bounded limits & safe string checks.
  - All tool outputs pass through PII & secret redaction before reaching the LLM.
  - Standard OpenAI/OpenRouter JSON Schema `tools` definitions for native tool calling.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable, Literal, Optional

from pydantic import BaseModel, Field, ValidationError, field_validator

from evidence.evidence_book import EvidenceBook

from .rag.retriever import CybersecurityRAGRetriever
from .redactor import redact_payload
from .schemas import ToolExecutionTrace

_DISALLOWED_SQL_OR_PATH_RE = re.compile(
    r"(?i)(;\s*(drop|delete|update|insert|alter)\b|\.\.[/\\]|/etc/passwd|cmd\.exe|powershell\s+-)"
)


def _check_safe_query_str(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if _DISALLOWED_SQL_OR_PATH_RE.search(cleaned):
        raise ValueError("Input contains disallowed control or path traversal patterns.")
    return cleaned


# ------------------------------------------------------------------ Tool Argument Schemas
class GetRecentScansArgs(BaseModel):
    limit: int = Field(default=10, ge=1, le=50)
    status_filter: Optional[Literal["MALICIOUS", "SUSPICIOUS", "NO_THREAT_DETECTED", "UNKNOWN"]] = None
    target_query: Optional[str] = Field(default=None, max_length=200)

    @field_validator("target_query")
    @classmethod
    def _validate_target_query(cls, v: Optional[str]) -> Optional[str]:
        return _check_safe_query_str(v)


class GetTargetRiskProfileArgs(BaseModel):
    target: str = Field(..., min_length=2, max_length=512)

    @field_validator("target")
    @classmethod
    def _validate_target(cls, v: str) -> str:
        res = _check_safe_query_str(v)
        if not res:
            raise ValueError("Target must not be empty.")
        return res


class GetAuthorizedThreatHistoryArgs(BaseModel):
    severity: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None
    limit: int = Field(default=10, ge=1, le=50)
    include_evidence_book: bool = True


class GetCybersecurityRecommendationsArgs(BaseModel):
    threat_type: Literal[
        "PHISHING",
        "MALWARE",
        "DOCUMENT_THREAT",
        "QR_SCAM",
        "HOMOGLYPH",
        "DELAYED_THREAT",
        "APK_THREAT",
        "UNKNOWN",
        "GENERAL",
    ] = "GENERAL"
    audience: Literal["non_technical", "technical"] = "non_technical"


class GenerateThreatSummaryArgs(BaseModel):
    limit: int = Field(default=25, ge=1, le=100)


class SearchSecurityKnowledgeArgs(BaseModel):
    query: str = Field(..., min_length=2, max_length=300)
    top_k: int = Field(default=3, ge=1, le=6)
    category: Optional[str] = Field(default=None, max_length=64)

    @field_validator("query")
    @classmethod
    def _validate_query(cls, v: str) -> str:
        res = _check_safe_query_str(v)
        if not res:
            raise ValueError("Search query must not be empty.")
        return res


_STATIC_RECOMMENDATIONS: dict[str, dict[str, list[str]]] = {
    "PHISHING": {
        "non_technical": [
            "Do not enter passwords, OTPs, card details, or personal IDs on the flagged page.",
            "Close the link and visit the real website by typing its official address yourself.",
            "If you already typed a password, change it immediately on the real site and enable MFA.",
        ],
        "technical": [
            "Block/contain the phishing URL and check whether any session tokens or credentials were submitted.",
            "Inspect registrable domain, DNS/RDAP age, and subdomain spoofing indicators.",
            "Force password reset, revoke active sessions, and enforce phishing-resistant MFA if compromised.",
        ],
    },
    "MALWARE": {
        "non_technical": [
            "Do not run the downloaded file, installer, or external protocol prompt.",
            "Delete the unexecuted file from your Downloads folder immediately.",
            "If you already ran it, disconnect from Wi-Fi/internet, run a full antivirus scan, and change passwords from a clean device.",
        ],
        "technical": [
            "Quarantine the binary/payload without executing it and retain SHA-256 hash for Evidence Book correlation.",
            "Block command-and-control or payload-delivery hosts and audit recently spawned child processes.",
            "Isolate the host if execution occurred and perform endpoint remediation before credential rotation.",
        ],
    },
    "DOCUMENT_THREAT": {
        "non_technical": [
            "Do not open the flagged PDF or Office document, and never click 'Enable Editing' or 'Enable Macros'.",
            "Do not click any links embedded inside the suspicious attachment.",
            "Verify unexpected invoices or official notices directly with the organization using a trusted phone number.",
        ],
        "technical": [
            "Inspect static PDF/Office indicators (/JS, /OpenAction, /Launch, /EmbeddedFile, VBA macros) in isolation.",
            "Evaluate all extracted embedded URLs and keep them enrolled in Periodic Mode for delayed weaponization checks.",
            "Disable PDF JavaScript and Office macros from internet-originated files via policy.",
        ],
    },
    "QR_SCAM": {
        "non_technical": [
            "Remember: you NEVER need to scan a QR code or enter a PIN to RECEIVE money.",
            "Inspect the decoded link carefully before opening any website from a QR code.",
            "Check physical QR posters for pasted stickers covering the original code.",
        ],
        "technical": [
            "Decode QR payloads offline (without following HTTP redirects) and inspect the final unwrapped URL.",
            "Flag shortened URLs and brand-impersonating hosts embedded in QR codes before rendering.",
        ],
    },
    "HOMOGLYPH": {
        "non_technical": [
            "Be cautious of links whose web address starts with 'xn--' or swaps letters with numbers like '1' for 'l'.",
            "Use a trusted bookmark or password manager — password managers will not autofill on fake lookalike domains.",
        ],
        "technical": [
            "Normalize Punycode/IDN labels and check Unicode confusable skeletons against protected brand domains.",
            "Verify the registrable domain via PSL parsing rather than trusting visually similar glyphs.",
        ],
    },
    "DELAYED_THREAT": {
        "non_technical": [
            "Keep Periodic Mode or 24/7 Live Protection enabled so previously saved links and PDFs are rechecked.",
            "If an older link or file later triggers a delayed escalation alert, stop using it immediately.",
        ],
        "technical": [
            "Review PeriodicRescanner escalations (`NO_THREAT_DETECTED` -> `MALICIOUS`) and correlate with source documents.",
            "Verify SHA-256 scan history chain integrity via `/api/history/verify` during incident review.",
        ],
    },
    "APK_THREAT": {
        "non_technical": [
            "Do not install APK files sent through messaging apps, SMS, or unknown websites.",
            "Keep 'Install unknown apps' turned OFF in Android settings and install apps only from official stores.",
        ],
        "technical": [
            "Audit static APK permissions (SMS, Accessibility, Install Packages, Overlay) and signing metadata.",
            "Quarantine suspicious APKs before installation; never execute untrusted packages on production devices.",
        ],
    },
    "UNKNOWN": {
        "non_technical": [
            "Because SentinelX could not confirm this item is safe, treat it cautiously until verified.",
            "Confirm the sender or website independently before entering information or opening attachments.",
        ],
        "technical": [
            "Treat UNKNOWN verdicts as unverified (fail-cautious, never auto-allow).",
            "Corroborate manually via secondary static inspection or trusted threat intelligence feeds.",
        ],
    },
    "GENERAL": {
        "non_technical": [
            "Keep SentinelX protection active and never share passwords, OTPs, or banking PINs.",
            "Keep your operating system, web browser, and PDF reader updated.",
            "Verify urgent messages independently through official channels.",
        ],
        "technical": [
            "Maintain defense-in-depth: URL/document static+ML inspection, MFA, least privilege, and tamper-evident audit logs.",
            "Periodically verify scan history integrity and review unverified candidate threat reports.",
        ],
    },
}


class SentinelToolRegistry:
    """Strict allowlist dispatcher for read-only SentinelX LLM tools."""

    def __init__(
        self,
        evidence_book: Optional[EvidenceBook] = None,
        retriever: Optional[CybersecurityRAGRetriever] = None,
    ) -> None:
        self.eb = evidence_book or EvidenceBook.get()
        self.retriever = retriever or CybersecurityRAGRetriever.get()
        self._specs: dict[str, dict[str, Any]] = {
            "get_recent_scan_results": {
                "description": (
                    "Read-only: Retrieve recent SentinelX scan results (URLs, documents, QR, APKs) "
                    "optionally filtered by threat status or target substring."
                ),
                "schema": GetRecentScansArgs,
                "handler": self._tool_get_recent_scan_results,
            },
            "get_target_risk_profile": {
                "description": (
                    "Read-only: Look up existing risk scores, scan history, monitored delayed-rescan status, "
                    "and confirmed Evidence Book matches for a specific URL, domain, or filename without visiting it."
                ),
                "schema": GetTargetRiskProfileArgs,
                "handler": self._tool_get_target_risk_profile,
            },
            "get_authorized_threat_history": {
                "description": (
                    "Read-only: Retrieve authorized security alerts, candidate threat reports, and "
                    "confirmed Evidence Book indicators (excludes all user account/credential data)."
                ),
                "schema": GetAuthorizedThreatHistoryArgs,
                "handler": self._tool_get_authorized_threat_history,
            },
            "get_cybersecurity_recommendations": {
                "description": (
                    "Read-only: Retrieve verified preventive recommendations and knowledge-base guidance "
                    "for a specific threat category (PHISHING, MALWARE, DOCUMENT_THREAT, QR_SCAM, HOMOGLYPH, DELAYED_THREAT, APK_THREAT, UNKNOWN)."
                ),
                "schema": GetCybersecurityRecommendationsArgs,
                "handler": self._tool_get_cybersecurity_recommendations,
            },
            "generate_threat_summary": {
                "description": (
                    "Read-only: Aggregate SentinelX scan counts, status breakdown, top flagged targets, "
                    "open alerts, Evidence Book size, and SHA-256 history chain integrity."
                ),
                "schema": GenerateThreatSummaryArgs,
                "handler": self._tool_generate_threat_summary,
            },
            "search_security_knowledge": {
                "description": (
                    "Read-only: Search SentinelX's verified cybersecurity knowledge base (RAG) "
                    "to retrieve cited guidance with chunk IDs."
                ),
                "schema": SearchSecurityKnowledgeArgs,
                "handler": self._tool_search_security_knowledge,
            },
        }

    @property
    def allowed_tool_names(self) -> list[str]:
        return list(self._specs.keys())

    def openai_tool_definitions(self) -> list[dict[str, Any]]:
        """Generate OpenAI/OpenRouter-compatible `tools` parameter array."""
        defs: list[dict[str, Any]] = []
        for name, spec in self._specs.items():
            schema_cls: type[BaseModel] = spec["schema"]
            defs.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": spec["description"],
                        "parameters": schema_cls.model_json_schema(),
                    },
                }
            )
        return defs

    def list_tools_metadata(self) -> list[dict[str, Any]]:
        return [
            {
                "name": name,
                "read_only": True,
                "description": spec["description"],
                "parameters": spec["schema"].model_json_schema(),
            }
            for name, spec in self._specs.items()
        ]

    def execute(
        self,
        tool_name: str,
        raw_arguments: dict[str, Any] | str | None = None,
    ) -> tuple[dict[str, Any], ToolExecutionTrace]:
        """Validate tool name & arguments, execute read-only handler, and redact output."""
        t0 = time.perf_counter()
        if tool_name not in self._specs:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            err = {"error": f"Tool '{tool_name}' is not in the authorized read-only allowlist."}
            trace = ToolExecutionTrace(
                tool_name=tool_name,
                arguments={},
                read_only=True,
                success=False,
                summary="Blocked unauthorized tool call.",
                latency_ms=latency_ms,
            )
            return err, trace

        parsed_args: dict[str, Any]
        if raw_arguments is None:
            parsed_args = {}
        elif isinstance(raw_arguments, str):
            try:
                loaded = json.loads(raw_arguments) if raw_arguments.strip() else {}
                parsed_args = loaded if isinstance(loaded, dict) else {}
            except json.JSONDecodeError:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return (
                    {"error": "Malformed JSON arguments supplied to tool."},
                    ToolExecutionTrace(
                        tool_name=tool_name,
                        arguments={},
                        read_only=True,
                        success=False,
                        summary="Invalid JSON tool arguments.",
                        latency_ms=latency_ms,
                    ),
                )
        elif isinstance(raw_arguments, dict):
            parsed_args = dict(raw_arguments)
        else:
            parsed_args = {}

        spec = self._specs[tool_name]
        try:
            validated = spec["schema"].model_validate(parsed_args)
        except ValidationError as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return (
                {"error": f"Tool argument validation failed: {exc.error_count()} invalid field(s)."},
                ToolExecutionTrace(
                    tool_name=tool_name,
                    arguments={},
                    read_only=True,
                    success=False,
                    summary="Rejected invalid tool arguments.",
                    latency_ms=latency_ms,
                ),
            )

        handler: Callable[[BaseModel], dict[str, Any]] = spec["handler"]
        raw_output = handler(validated)
        redacted_output, _ = redact_payload(raw_output)
        redacted_args, _ = redact_payload(validated.model_dump())

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        summary = self._summarize_tool_output(tool_name, redacted_output)
        trace = ToolExecutionTrace(
            tool_name=tool_name,
            arguments=redacted_args,
            read_only=True,
            success=True,
            summary=summary,
            latency_ms=latency_ms,
        )
        return redacted_output, trace

    @staticmethod
    def _summarize_tool_output(tool_name: str, output: dict[str, Any]) -> str:
        if tool_name == "get_recent_scan_results":
            return f"Retrieved {output.get('count', 0)} scan record(s)."
        if tool_name == "get_target_risk_profile":
            return (
                f"Found {len(output.get('matching_scans', []))} scan(s); "
                f"evidence_match={bool(output.get('evidence_book_match'))}."
            )
        if tool_name == "get_authorized_threat_history":
            return (
                f"Retrieved {len(output.get('alerts', []))} alert(s) and "
                f"{len(output.get('evidence_book', []))} confirmed indicator(s)."
            )
        if tool_name == "get_cybersecurity_recommendations":
            return f"Returned {len(output.get('recommendations', []))} verified recommendation(s)."
        if tool_name == "generate_threat_summary":
            stats = output.get("stats", {})
            return f"Aggregated {stats.get('total_scans', 0)} scan(s), {stats.get('active_alerts', 0)} open alert(s)."
        if tool_name == "search_security_knowledge":
            return f"Retrieved {len(output.get('results', []))} KB excerpt(s)."
        return "Completed read-only tool call."

    # ------------------------------------------------------------------ Read-Only Handlers
    def _tool_get_recent_scan_results(self, args: GetRecentScansArgs) -> dict[str, Any]:
        rows = self.eb.list_history(limit=min(200, args.limit * 4))
        filtered: list[dict[str, Any]] = []
        tq = (args.target_query or "").lower()
        for r in rows:
            if args.status_filter and str(r.get("threat_status", "")).upper() != args.status_filter:
                continue
            if tq and tq not in str(r.get("url", "")).lower():
                continue
            filtered.append(
                {
                    "scan_id": r.get("scan_id"),
                    "url": r.get("url"),
                    "source_type": r.get("source_type"),
                    "threat_status": r.get("threat_status"),
                    "risk_score": r.get("risk_score"),
                    "action": r.get("action"),
                    "model_version": r.get("model_version"),
                    "scan_time": r.get("scan_time"),
                }
            )
            if len(filtered) >= args.limit:
                break
        return {"count": len(filtered), "scans": filtered}

    def _tool_get_target_risk_profile(self, args: GetTargetRiskProfileArgs) -> dict[str, Any]:
        target = args.target
        eb_match = None
        try:
            m = self.eb.match_url(target)
            if m:
                eb_match = {
                    "id": m.get("id"),
                    "domain": m.get("domain"),
                    "threat_type": m.get("threat_type"),
                    "source": m.get("source"),
                    "confidence": m.get("confidence"),
                    "match_type": m.get("match_type"),
                    "verification_status": m.get("verification_status"),
                }
        except Exception:
            eb_match = None

        t_lower = target.lower()
        host_hint = t_lower.replace("https://", "").replace("http://", "").replace("file://", "").split("/", 1)[0]
        scans = []
        for r in self.eb.list_history(limit=150):
            u = str(r.get("url", "")).lower()
            if t_lower in u or (host_hint and host_hint in u):
                scans.append(
                    {
                        "scan_id": r.get("scan_id"),
                        "url": r.get("url"),
                        "threat_status": r.get("threat_status"),
                        "risk_score": r.get("risk_score"),
                        "action": r.get("action"),
                        "scan_time": r.get("scan_time"),
                    }
                )
            if len(scans) >= 8:
                break

        monitored_hit = None
        for mrow in self.eb.list_monitored_urls(limit=200):
            if t_lower in str(mrow.get("url", "")).lower() or (host_hint and host_hint == str(mrow.get("domain", "")).lower()):
                monitored_hit = {
                    "url": mrow.get("url"),
                    "previous_status": mrow.get("previous_status"),
                    "current_status": mrow.get("current_status"),
                    "previous_risk_score": mrow.get("previous_risk_score"),
                    "current_risk_score": mrow.get("current_risk_score"),
                    "source_doc": mrow.get("source_doc"),
                    "last_checked": mrow.get("last_checked"),
                }
                break

        max_score = max([int(s.get("risk_score", 0)) for s in scans], default=None)
        if eb_match and max_score is None:
            max_score = int(round(float(eb_match.get("confidence", 0.95)) * 100))

        return {
            "target": target,
            "evidence_book_match": eb_match,
            "highest_recorded_risk_score": max_score,
            "matching_scans": scans,
            "monitored_delayed_status": monitored_hit,
            "note": "Read-only historical risk lookup; target was NOT visited or executed.",
        }

    def _tool_get_authorized_threat_history(self, args: GetAuthorizedThreatHistoryArgs) -> dict[str, Any]:
        alerts = [
            {
                "alert_id": a.get("alert_id"),
                "severity": a.get("severity"),
                "alert_type": a.get("alert_type"),
                "url": a.get("url"),
                "message": a.get("message"),
                "status": a.get("status"),
                "created_at": a.get("created_at"),
            }
            for a in self.eb.list_alerts(limit=args.limit, severity=args.severity)
        ]
        reports = [
            {
                "report_id": rep.get("report_id"),
                "domain": rep.get("domain"),
                "risk_score": rep.get("risk_score"),
                "verification_status": rep.get("verification_status"),
                "detection_source": rep.get("detection_source"),
                "created_at": rep.get("created_at"),
            }
            for rep in self.eb.list_threat_reports(limit=min(args.limit, 15))
        ]
        evidence = []
        if args.include_evidence_book:
            evidence = [
                {
                    "id": e.get("id"),
                    "domain": e.get("domain"),
                    "threat_type": e.get("threat_type"),
                    "source": e.get("source"),
                    "confidence": e.get("confidence"),
                    "verification_status": e.get("verification_status"),
                    "last_seen": e.get("last_seen"),
                }
                for e in self.eb.list_evidence(limit=min(args.limit, 20), status="CONFIRMED")
            ]
        return {
            "alerts": alerts,
            "candidate_reports": reports,
            "evidence_book": evidence,
        }

    def _tool_get_cybersecurity_recommendations(
        self, args: GetCybersecurityRecommendationsArgs
    ) -> dict[str, Any]:
        recs = _STATIC_RECOMMENDATIONS.get(args.threat_type, _STATIC_RECOMMENDATIONS["GENERAL"]).get(
            args.audience,
            _STATIC_RECOMMENDATIONS["GENERAL"]["non_technical"],
        )
        kb_refs = self.retriever.retrieve_refs(
            f"{args.threat_type} preventive recommendations safety actions",
            top_k=2,
            min_score=0.08,
        )
        return {
            "threat_type": args.threat_type,
            "audience": args.audience,
            "recommendations": recs,
            "supporting_sources": [r.model_dump() for r in kb_refs],
        }

    def _tool_generate_threat_summary(self, args: GenerateThreatSummaryArgs) -> dict[str, Any]:
        stats = self.eb.get_stats()
        history = self.eb.list_history(limit=args.limit)
        alerts = self.eb.list_alerts(limit=10)
        chain_check = self.eb.verify_history_chain()

        flagged = [
            {
                "url": h.get("url"),
                "threat_status": h.get("threat_status"),
                "risk_score": h.get("risk_score"),
                "action": h.get("action"),
                "source_type": h.get("source_type"),
                "scan_time": h.get("scan_time"),
            }
            for h in history
            if str(h.get("threat_status", "")).upper() in {"MALICIOUS", "SUSPICIOUS"}
        ][:10]

        avg_risk = (
            round(sum(int(h.get("risk_score", 0)) for h in history) / len(history), 1)
            if history
            else 0.0
        )

        return {
            "stats": stats,
            "window_scans_analyzed": len(history),
            "window_average_risk_score": avg_risk,
            "top_flagged_items": flagged,
            "recent_alerts": [
                {
                    "severity": a.get("severity"),
                    "alert_type": a.get("alert_type"),
                    "url": a.get("url"),
                    "message": a.get("message"),
                }
                for a in alerts[:5]
            ],
            "history_chain_integrity": chain_check,
        }

    def _tool_search_security_knowledge(self, args: SearchSecurityKnowledgeArgs) -> dict[str, Any]:
        refs = self.retriever.retrieve_refs(
            args.query,
            top_k=args.top_k,
            min_score=0.08,
            category=args.category,
        )
        return {
            "query": args.query,
            "count": len(refs),
            "results": [r.model_dump() for r in refs],
        }


def select_read_only_tools_for_query(
    message: str,
    active_scan_context: Optional[dict[str, Any]] = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Deterministic read-only tool router for offline fallback & tool-selection verification."""
    q = (message or "").lower()
    planned: list[tuple[str, dict[str, Any]]] = []

    # Detect explicit target URL/domain/file mentioned in query
    url_match = re.search(r"(https?://[^\s<>\"']+|[a-z0-9\-]+\.[a-z]{2,}(?:/[^\s]*)?|[\w\-]+\.(?:pdf|apk|exe|docx))", message or "", re.IGNORECASE)

    if any(k in q for k in ("summary", "summarize", "overview", "dashboard", "how many threats", "report of threats", "threat stats")):
        planned.append(("generate_threat_summary", {"limit": 25}))

    if any(k in q for k in ("recent scan", "scan history", "last scans", "scanned recently", "show scans", "latest scans")) or re.search(
        r"\b(recent|latest|last|list|show)\b.{0,28}\bscans?\b", q
    ):
        status_filter = None
        if "malicious" in q:
            status_filter = "MALICIOUS"
        elif "suspicious" in q:
            status_filter = "SUSPICIOUS"
        planned.append(("get_recent_scan_results", {"limit": 10, "status_filter": status_filter}))

    if any(k in q for k in ("risk score", "risk profile", "check history for", "evidence book match", "lookup", "was this flagged")) or (
        url_match and any(k in q for k in ("score", "profile", "flagged", "history", "status", "check"))
    ):
        target = (
            url_match.group(1)
            if url_match
            else str((active_scan_context or {}).get("url") or (active_scan_context or {}).get("filename") or "")
        )
        if len(target) >= 2:
            planned.append(("get_target_risk_profile", {"target": target}))

    if any(k in q for k in ("alert", "evidence book", "threat history", "confirmed threats", "community flagged", "open alerts")):
        sev = None
        if "critical" in q:
            sev = "CRITICAL"
        elif "high" in q:
            sev = "HIGH"
        planned.append(("get_authorized_threat_history", {"severity": sev, "limit": 10, "include_evidence_book": True}))

    if any(k in q for k in ("what should i do", "recommend", "prevent", "protect myself", "how to stay safe", "next steps", "already clicked", "entered password")):
        threat_type = "GENERAL"
        if any(w in q for w in ("phish", "fake login", "password", "otp", "bank", "paypal")):
            threat_type = "PHISHING"
        elif any(w in q for w in ("pdf", "document", "macro", "docx", "attachment")):
            threat_type = "DOCUMENT_THREAT"
        elif any(w in q for w in ("qr", "quishing", "upi")):
            threat_type = "QR_SCAM"
        elif any(w in q for w in ("homoglyph", "punycode", "xn--", "lookalike")):
            threat_type = "HOMOGLYPH"
        elif any(w in q for w in ("apk", "android", "sideload")):
            threat_type = "APK_THREAT"
        elif any(w in q for w in ("delayed", "periodic", "escalat")):
            threat_type = "DELAYED_THREAT"
        elif any(w in q for w in ("malware", "exe", "virus", "ransomware", "ms-msdt")):
            threat_type = "MALWARE"
        elif "unknown" in q:
            threat_type = "UNKNOWN"
        planned.append(("get_cybersecurity_recommendations", {"threat_type": threat_type, "audience": "non_technical"}))

    if not planned or any(k in q for k in ("what is", "how does", "explain", "why", "meaning of", "difference between")):
        planned.append(("search_security_knowledge", {"query": (message or "cybersecurity guidance")[:280], "top_k": 3}))

    # Deduplicate by tool name preserving order
    deduped: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    for name, args in planned:
        if name not in seen:
            seen.add(name)
            deduped.append((name, args))
    return deduped[:3]
