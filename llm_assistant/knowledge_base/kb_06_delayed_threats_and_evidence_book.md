# Delayed Threats, Evidence Book & Tamper-Evident Logging
- doc_id: KB-06
- category: delayed_threat
- source_reference: SentinelX Platform Architecture & NIST SP 800-92 (Guide to Computer Security Log Management)

## What Are Delayed (Time-Delayed) Threats?
Attackers increasingly use **delayed weaponization** to evade first-time security checks:
- A link inside a PDF, email, or message initially redirects to a harmless placeholder page (`NO_THREAT_DETECTED`) during initial delivery.
- Hours or days later—after passing email gateways and initial scans—the attacker switches the destination server to host a phishing page or malware payload.
- Similarly, a newly registered domain may not yet appear on public threat feeds (like URLhaus or OpenPhish) at the moment it is first scanned, but becomes confirmed malicious shortly afterward.

SentinelX addresses this through **Periodic Mode** (`PeriodicRescanner`), which tracks monitored URLs (including links extracted from downloaded PDFs) and periodically re-evaluates them against updated Evidence Book indicators and threat models, raising a `DELAYED_THREAT_ESCALATION` alert whenever a previously clean target turns `SUSPICIOUS` or `MALICIOUS`.

## Community Evidence Book & Anti-Poisoning Safeguards
- The **Evidence Book** stores confirmed threat indicators with exact URL, normalized URL, SHA-256 hash, and domain matching.
- **Anti-Poisoning / False-Positive Protection**: Unseen ML detections are queued as `UNVERIFIED` candidate reports rather than automatically confirming unverified entries globally. Confirmed entries carry expiry dates and can be marked `FALSE_POSITIVE` if corrected.
- **Shared-Hosting Protection**: A single bad URL on a shared host (e.g., `github.io`) blocks only that specific URL—never the entire trusted hosting platform.

## Tamper-Evident SHA-256 Hash Chain
Every record in SentinelX's `scan_history` table includes `prev_hash` and `entry_hash = SHA-256(prev_hash | canonical_record)`. Verifying the chain (`/api/history/verify`) confirms that historical scan logs have not been silently altered or deleted after the fact.
