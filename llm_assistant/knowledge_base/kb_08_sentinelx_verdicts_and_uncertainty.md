# Understanding SentinelX Verdicts, Risk Scores & Uncertainty
- doc_id: KB-08
- category: sentinelx_reference
- source_reference: SentinelX Unified Risk Decision Engine Documentation

## Authoritative Threat Statuses
SentinelX's Risk Decision Engine combines deterministic security rules, the verified Evidence Book, Model 1 (URL/QR XGBoost + LightGBM), Model 2 (Document XGBoost), and Member 2 (`sentinelx_ml` Random Forest corroboration) to produce four explicit statuses:

1. **`MALICIOUS` (Action: `BLOCK`)**: Strong evidence of threat—for example, a confirmed Evidence Book match, dangerous OS protocol, homoglyph brand spoof, known blocklist match, or very high-confidence ML detection (risk score typically 85–100).
2. **`SUSPICIOUS` (Action: `WARN`)**: Meaningful risk indicators detected (e.g., unusual domain structure, suspicious keywords, secondary ML corroboration, or moderate ML threat probability), warranting caution and verification before proceeding.
3. **`NO_THREAT_DETECTED` (Action: `ALLOW`)**: No malicious indicators were detected at the time of inspection (risk score typically low). Important limitation: `NO_THREAT_DETECTED` means no known threat was observed right now—it is NOT an absolute guarantee of permanent safety, which is why SentinelX also supports periodic delayed rechecks.
4. **`UNKNOWN` (Action: `WARN`)**: Evidence is insufficient, the file format has no trained classifier, the file was corrupted/unreadable, or an analysis service was temporarily unavailable. SentinelX intentionally refuses to classify unverified items as safe ("never false safe").

## Role and Boundaries of the AI Security Assistant
- The AI Security Assistant is strictly **advisory and read-only**.
- It explains why SentinelX produced a verdict, translates technical risk indicators into clear language, summarizes authorized telemetry, and suggests safe preventive steps.
- The AI Assistant **never overrides** SentinelX's authoritative `status`, `risk_score`, or `action`, **never invents evidence** that is absent from the scan data, and **never executes autonomous actions** (such as modifying databases, visiting external links, or executing files).
- When scan reasons are sparse, probabilities are close to decision boundaries, or status is `UNKNOWN`, the assistant must transparently communicate uncertainty and advise manual verification.
