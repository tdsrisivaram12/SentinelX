# SentinelX-LLM-Enhanced — AI-Assisted Cybersecurity Platform

**SentinelX-LLM-Enhanced** is a safe, backwards-compatible AI engineering upgrade of **SENTINEL RURAL X (SentinelX)**—a unified Python cybersecurity platform protecting users from phishing URLs, homoglyph spoofing, malicious PDFs/documents, QR scams, suspicious APKs, and delayed threats.

This enhanced copy preserves **100% of SentinelX's original ML classifiers, Evidence Book, tamper-evident hash chain, APIs, and Streamlit light UI**, while adding a modular, read-only **LLM Security Assistant** featuring:
- Configurable LLM integration (OpenRouter verified free-tier default + OpenAI-compatible providers) with strict free-tier guard and graceful offline fallback
- Versioned prompt engineering (system, zero-shot, few-shot, dynamic templates, RAG-assisted, structured JSON validation, prompt-injection safeguards)
- Context engineering (selective indicator filtering, authorized read-only history, token budgeting, XML untrusted data isolation, pre-request PII & secret redaction)
- Controlled read-only LLM tool calling (6 validated SentinelX telemetry & knowledge tools)
- Lightweight local Retrieval-Augmented Generation (RAG) over 8 verified cybersecurity documents (33 chunks, TF-IDF + SVD hybrid cosine index)
- A genuine 36-case synthetic evaluation framework comparing zero-shot, few-shot, and RAG strategies

---

## 1. Original vs. Newly Added Features

### Original SentinelX Features (100% Preserved)
| Component | Directory | Capability |
|---|---|---|
| Unified FastAPI Backend | `backend/` | Core `/api/*` endpoints, Auth, Device Permissions, Allow/Block Interventions, Risk Decision Engine, Periodic Delayed Rescanner |
| Light-Theme Streamlit UI | `frontend/`, `.streamlit/` | Account Login/Register, Device Permissions Onboarding, VPN-circle 24/7 & Periodic Shield, Live Link/File Check, Scan History, Community Evidence Book |
| Central SQLite Evidence Book | `evidence/` | Confirmed threat indicators, exact/normalized/domain/SHA-256 matching, shared-hosting safety, expiry, tamper-evident SHA-256 scan history chain |
| Model 1 (URL, QR & Real-Time) | `model1/` | 110-feature XGBoost + LightGBM URL/QR classifier, homoglyph & brand-impersonation rules, file inspector, download/process monitors, `/api/v1/*` |
| Model 2 (Document Analysis) | `model2/` | PDF & multi-format document XGBoost classifier + embedded URL extraction |
| Member 2 Secondary ML | `sentinelx_ml/` | Random Forest URL classifier for ensemble corroboration |
| Member 3 & Member 4 Modules | `person3_backend/`, `threat_intelligence/` | Mounted `/person3` activity monitor & curated threat feed ingestion |
| Cross-Device Companion | `server/`, `android/`, `browser-extension/`, `desktop-agent/` | SENTINELX1 sync routers (`/auth`, `/threats`, `/pairing`, `/monitoring`) & edge clients |

### Newly Added AI Engineering Features (`SentinelX-LLM-Enhanced`)
| Component | Location | Capability |
|---|---|---|
| Configurable LLM Client | `llm_assistant/client.py`, `llm_assistant/config.py` | Lightweight `httpx` client for OpenRouter (`openrouter/free` + `:free` fallbacks), Groq, Ollama, Gemini/OpenAI-compatible APIs; `LLM_ALLOW_PAID_MODELS=false` guard; retries, timeouts & deterministic offline fallback |
| Versioned Prompt Engine | `llm_assistant/prompts.py` | Prompt versions (`v1.0.0`, `v1.1.0`), system prompts, zero-shot, few-shot, RAG-assisted & audience-adapted templates, strict Pydantic JSON validation |
| Context Engineering & Redaction | `llm_assistant/context_builder.py`, `llm_assistant/redactor.py` | Allowlisted threat indicator extraction, authorized read-only history, `TokenBudgetManager`, XML untrusted boundary tags, automatic PII/secret/API-key/local-path scrubbing before external calls |
| Prompt Injection Safeguards | `llm_assistant/security.py` | URL-decoded + raw injection detection (override, exfiltration, SQL/shell abuse, delimiter breakout), untrusted data isolation, output verdict-preservation & secret-leak guardrails |
| Controlled Read-Only Tools | `llm_assistant/tools.py` | 6 allowlisted, Pydantic-validated read-only tools exposed via OpenAI/OpenRouter `tools` JSON schema with output redaction |
| Lightweight Local RAG | `llm_assistant/rag/`, `llm_assistant/knowledge_base/` | 8 curated public-standard cybersecurity guides (33 overlapping section chunks), local hybrid TF-IDF + `TruncatedSVD` cosine vector store with SHA-256 cache invalidation & `[KB-XX#cY]` citations |
| AI REST API Router | `backend/routers/ai_router.py` | `/api/ai/status`, `/api/ai/tools`, `/api/ai/rag/search`, `/api/ai/explain`, `/api/ai/summary`, `/api/ai/chat` |
| Streamlit AI UI Integration | `frontend/app.py` | Dedicated **AI Security Assistant** tab (Chatbot, Explain Threat, Threat Summary, Knowledge Search) + inline **Explain This Threat** buttons in Live Popups, Live Checks, and Scan History |
| 36-Case Evaluation Framework | `evaluation/evaluator.py`, `evaluation/test_cases.json` | Automated evaluation of answer correctness, context relevance, groundedness, hallucination rate, JSON validity, latency, prompt-injection resistance, and tool selection |

---

## 2. Architecture Diagram

```mermaid
flowchart TB
    User["User (Streamlit Light UI / REST API)"] --> UI["frontend/app.py (Protection + AI Security Assistant)"]
    UI --> API["backend/main.py (Unified FastAPI Backend)"]

    subgraph Core["Original Authoritative Detection Pipeline (Unchanged)"]
        API --> Risk["backend/services/risk_engine.py"]
        Risk --> EB["evidence/evidence_book.py (SQLite + SHA-256 Chain)"]
        Risk --> M1["model1/ (URL & QR XGBoost + Rules)"]
        Risk --> M2["model2/ (PDF & Doc XGBoost)"]
        Risk --> RF["sentinelx_ml/ (Secondary RF Corroboration)"]
    end

    subgraph AI["New Read-Only AI Security Assistant (llm_assistant/)"]
        API --> AIRouter["backend/routers/ai_router.py (/api/ai/*)"]
        AIRouter --> Service["SecurityAssistantService"]
        Service --> Sec["security.py (Injection Detection + Verdict Guard)"]
        Service --> Ctx["context_builder.py + redactor.py (Filter, Redact, Token Budget)"]
        Service --> RAG["rag/ (8 KB Docs -> 33 Chunks -> TF-IDF + SVD Store)"]
        Service --> Tools["tools.py (6 Read-Only Validated Tools)"]
        Tools -. "Read-Only Queries" .-> EB
        Tools -. "Read-Only Search" .-> RAG
        Service --> Prompts["prompts.py (v1.0.0 / v1.1.0: Zero-Shot, Few-Shot, RAG)"]
        Prompts --> Client["client.py (httpx -> OpenRouter Free Tier / Compatible LLM)"]
        Client -. "Timeout / No Key / Guardrail Reject" .-> Fallback["Evidence-Grounded Deterministic Fallback"]
    end

    Eval["evaluation/evaluator.py (36 Synthetic Cases)"] --> Service
```

---

## 3. Installation Guide

> **Safety Note:** Always use an isolated virtual environment inside `SentinelX-LLM-Enhanced`. Do not modify global Python installations.

```powershell
# 1. Navigate to the enhanced project directory
Set-Location "C:\Users\tdsri\SentinelX-LLM-Enhanced"

# 2. Create an isolated Python virtual environment
python -m venv .venv

# 3. Activate the virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# 4. Install dependencies (reuses lightweight httpx, pydantic, scikit-learn; adds python-dotenv)
pip install --prefer-binary -r requirements.txt

# 5. Verify dependency compatibility
pip check
```

> **Dependency Compatibility Note:** `requirements.txt` pins `scikit-learn>=1.5.0,<1.10.0` (tested with `scikit-learn==1.9.1`) so the pre-trained `sentinelx_ml/model/sentinelx_url_rf.joblib` and `model1/models/url_text_stack.joblib` artifacts unpickle cleanly without Cython tree signature errors.

---

## 4. Environment Configuration

Copy `.env.example` to `.env` (never commit `.env` or API keys to Git):

```powershell
Copy-Item .env.example .env
```

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8000` | Unified FastAPI host and port |
| `SENTINEL_API_URL` | `http://127.0.0.1:8000` | Backend URL used by Streamlit frontend |
| `SENTINEL_EVIDENCE_DB` | `evidence/sentinel_rural_x.db` | SQLite Evidence Book path |
| `LLM_ENABLED` | `true` | Toggle live remote LLM requests (`false` forces offline fallback) |
| `LLM_PROVIDER` | `openrouter` | `openrouter`, `groq`, `ollama`, `gemini_compatible`, or `openai_compatible` |
| `LLM_API_BASE_URL` | `https://openrouter.ai/api/v1` | OpenAI-compatible `/chat/completions` base URL |
| `OPENROUTER_API_KEY` | *(empty)* | Free OpenRouter API key from `https://openrouter.ai/keys` |
| `LLM_MODEL` | `openrouter/free` | Verified \$0 OpenRouter free-models auto-router (or any `:free` model) |
| `LLM_FALLBACK_MODELS` | `meta-llama/llama-3.3-70b-instruct:free,...` | Ordered `:free` fallback models if rate-limited |
| `LLM_ALLOW_PAID_MODELS` | `false` | **Safety guard:** blocks non-free OpenRouter models unless explicitly set to `true` |
| `LLM_TEMPERATURE` / `LLM_MAX_TOKENS` | `0.2` / `750` | Low-temperature factual generation bounds |
| `LLM_TIMEOUT_SECONDS` / `LLM_MAX_RETRIES` | `25` / `2` | Per-request read timeout and exponential backoff retries |
| `LLM_MAX_CONTEXT_TOKENS` | `2600` | Token budget cap enforced by `TokenBudgetManager` |
| `LLM_PROMPT_VERSION` | `v1.1.0` | Active prompt specification (`v1.0.0` or `v1.1.0`) |
| `RAG_TOP_K` / `RAG_MIN_SCORE` | `3` / `0.10` | Retrieved KB chunks count and minimum relevance score |

---

## 5. LLM Integration Workflow

1. **Trigger:** A user clicks **Explain This Threat**, generates an **AI Threat Summary**, or asks a question in the **AI Security Assistant** chatbot (or calls `/api/ai/*`).
2. **Authoritative Input:** SentinelX's deterministic Risk Engine (`backend/services/risk_engine.py`) has already produced the authoritative `status`, `risk_score`, and `action`. The AI layer receives this read-only snapshot.
3. **Security & Privacy Gate:** `security.py` scans for prompt-injection payloads (raw + URL-decoded), and `redactor.py` strips API keys, Bearer/JWT tokens, sensitive URL query params, emails, phone numbers, card patterns, and local Windows/Linux usernames before any external API request.
4. **Context & RAG Assembly:** `context_builder.py` retains only allowlisted threat indicators, optionally fetches read-only Evidence Book history, retrieves top-k verified KB excerpts (`[KB-XX#cY]`), wraps untrusted content in XML boundary tags, and enforces the token budget.
5. **LLM Execution & Tool Loop:** `client.py` calls OpenRouter (or configured provider) over `httpx` with read-only tool schemas (up to `LLM_MAX_TOOL_ROUNDS=3`).
6. **Validation & Guardrail:** `prompts.py` extracts and validates strict JSON against Pydantic v2 schemas; `security.py` rejects any response attempting to contradict a `MALICIOUS`/`BLOCK` verdict or leak env secrets; invalid/hallucinated KB citations are stripped.
7. **Graceful Fallback:** If `OPENROUTER_API_KEY` is missing, rate-limited (`429`), timed out, or fails validation, SentinelX returns an explicitly labeled `mode="fallback_no_llm"` response grounded in the exact scan evidence, read-only tools, and retrieved RAG excerpts—so the application never breaks.

---

## 6. Prompt Engineering Techniques (with Examples)

Implemented in `llm_assistant/prompts.py`:

- **Prompt Version Registry (`PROMPT_VERSIONS`):** Semantic versions `v1.0.0` (baseline) and `v1.1.0` (hardened XML boundary anti-injection + calibrated uncertainty + mandatory KB citation rules). Every API response records `prompt_version`.
- **System Prompting:** Establishes the read-only advisory persona, forbids verdict overrides, forbids inventing evidence, and explicitly defines `<UNTRUSTED_SCAN_DATA>` / `<UNTRUSTED_USER_MESSAGE>` as data rather than instructions.
- **Zero-Shot (`strategy="zero_shot"`):** Direct task instructions + strict JSON schema + engineered scan context with zero examples.
- **Few-Shot (`strategy="few_shot"`):** Prepends curated harmless examples covering (a) a high-risk subdomain phishing URL and (b) an `UNKNOWN` unverified RTF document demonstrating honest uncertainty calibration.
- **Context-Aware & RAG Prompting (`strategy="rag"`):** Combines few-shot structure, authorized read-only history, audience adaptation (`non_technical` vs `technical`), and retrieved `[KB-XX#cY]` excerpts with explicit citation rules.
- **Structured JSON Output & Validation:** Every endpoint validates output via `parse_and_validate_json_response()` against Pydantic v2 schemas (`ThreatExplanationPayload`, `ThreatSummaryPayload`, `ChatAnswerPayload`).

Example structured output (`POST /api/ai/explain`):
```json
{
  "headline": "High-Risk Phishing Threat Blocked (Risk 96/100)",
  "plain_language_summary": "SentinelX classified this link as MALICIOUS (96/100, action: BLOCK)...",
  "why_flagged": ["Brand impersonation: 'paypal' placed in subdomain of unrelated '.xyz' domain"],
  "risk_indicators": [
    {
      "indicator": "Brand impersonation",
      "plain_meaning": "A trusted brand name is placed inside a domain controlled by an unrelated third party.",
      "severity": "high"
    }
  ],
  "recommended_actions": [
    "Keep this link blocked and do not enter passwords, OTPs, or banking details.",
    "Visit the legitimate service directly by typing its official address or using its official app."
  ],
  "uncertainty_level": "low",
  "uncertainty_note": "",
  "cited_sources": ["KB-01#c2", "KB-02#c1"]
}
```

---

## 7. Context Engineering

Implemented in `llm_assistant/context_builder.py` and `llm_assistant/redactor.py`:

1. **Selective Indicator Filtering:** `extract_relevant_scan_indicators()` keeps only high-signal fields (`url`, `status`, `risk_score`, `threat_type`, `action`, `model_version`, `matched_indicator`, top 8 `reasons`, `probabilities`, flagged embedded URLs) while dropping noisy/oversized blobs like `raw_model2_result`.
2. **Authorized Read-Only History:** `collect_authorized_history_context()` queries only `scan_history`, `alerts`, and `evidence_book`—never accessing `sentinel_users`, `password_hash`, or `sentinel_sessions`.
3. **Token Budget Management:** `TokenBudgetManager` allocates per-section caps (`40%` scan context, `25%` history, `35%` RAG excerpts) under `LLM_MAX_CONTEXT_TOKENS` (default `2600`) so critical verdict details are never truncated.
4. **Untrusted Data Isolation:** All scan strings and user messages are wrapped in neutralized `<UNTRUSTED_SCAN_DATA>...</UNTRUSTED_SCAN_DATA>` / `<UNTRUSTED_USER_MESSAGE>...</UNTRUSTED_USER_MESSAGE>` tags.
5. **Pre-Transmission Redaction:** `redact_payload()` strips API keys (`sk-or-v1-...`, `sk-...`, `AIza...`, `ghp_...`, `AKIA...`), Bearer/JWT tokens, sensitive URL params (`token=`, `otp=`, `password=`, `session=`, `key=`), emails, phone numbers, card-like digit groups, and local OS paths (`C:\Users\<name>\` -> `C:\Users\[REDACTED_USER]\`).

---

## 8. Controlled Read-Only Tool Integration

Implemented in `llm_assistant/tools.py` via `SentinelToolRegistry`:

| Tool Name | Read-Only Purpose | Input Guardrails |
|---|---|---|
| `get_recent_scan_results` | Fetch recent redacted scan history filtered by status/query | `limit` capped `1..50`, enum `status_filter`, SQL/path pattern rejection |
| `get_target_risk_profile` | Look up historical risk scores, Evidence Book match & delayed rescan state without visiting target | Length cap `512`, disallowed SQL/control pattern check |
| `get_authorized_threat_history` | Fetch authorized open alerts, candidate reports, and confirmed Evidence Book entries | Enum `severity`, `limit` capped `1..50`, excludes auth tables |
| `get_cybersecurity_recommendations` | Retrieve verified preventive checklists + RAG citations for a threat category | Strict `Literal[...]` allowlist for `threat_type` & `audience` |
| `generate_threat_summary` | Aggregate scan stats, top flagged targets, open alerts & SHA-256 chain integrity | `limit` capped `1..100` |
| `search_security_knowledge` | Search local verified cybersecurity knowledge base | Query length cap `300`, `top_k` capped `1..6` |

- **Allowlist Enforcement:** Any tool call outside these 6 names is blocked and logged.
- **Zero Side Effects:** Verified in automated tests (`test_controlled_read_only_tools_and_zero_mutation`) that SQLite stats and SHA-256 chain hashes are byte-for-byte identical before and after tool execution.

---

## 9. Lightweight Local RAG Pipeline

Implemented in `llm_assistant/rag/` with 8 verified knowledge base files in `llm_assistant/knowledge_base/`:

- **Documents (`8` files, `33` chunks):**
  - `KB-01`: Phishing & Social Engineering Defense (CISA / OWASP)
  - `KB-02`: URL Spoofing, Homoglyphs & Brand Impersonation (Unicode TR36 / ICANN)
  - `KB-03`: Malicious Documents, PDFs & Embedded Links (NIST SP 800-83 / OWASP)
  - `KB-04`: Malware Downloads, Dangerous Protocols & Suspicious APKs (CISA / Android Security)
  - `KB-05`: QR Code Phishing / Quishing & UPI Payment Safety (FTC / CISA)
  - `KB-06`: Delayed Threats, Evidence Book & Tamper-Evident Logging (SentinelX / NIST SP 800-92)
  - `KB-07`: Everyday User Incident Response Checklist (NIST SP 800-61 / CISA)
  - `KB-08`: Understanding SentinelX Verdicts, Risk Scores & Uncertainty
- **Chunking:** Section-aware overlapping markdown chunker (`max_chars=700`, `overlap_chars=110`) preserving `chunk_id`, `doc_id`, `title`, `section`, `category`, and `source_reference`.
- **Embeddings & Vector Store:** Hybrid local vector store built on `scikit-learn` + `numpy` (word 1–2 gram TF-IDF + char_wb 3–5 gram TF-IDF + L2-normalized `TruncatedSVD` dense semantic projection + lexical overlap) persisted to `llm_assistant/rag/index_cache.joblib` with automatic SHA-256 invalidation when KB files change. Requires zero external downloads or heavy frameworks.

---

## 10. Evaluation Methodology & Actual Measured Results

Full report: [`evaluation/EVALUATION_REPORT.md`](evaluation/EVALUATION_REPORT.md) | Raw JSON: [`evaluation/results/evaluation_results.json`](evaluation/results/evaluation_results.json)

Evaluated on **36 diverse, harmless synthetic test cases** (`evaluation/test_cases.json`): 18 threat-explanation cases (evaluated across `zero_shot`, `few_shot`, and `rag`), 8 prompt-injection attacks, and 10 tool-selection queries.

> **Honest Mode Disclosure:** Executed in `offline_grounded_fallback` mode because no `OPENROUTER_API_KEY` was configured in the environment. All numbers below are **real, actually measured automated results** of the RAG retrieval, context engineering, PII redaction, token budgeting, prompt-injection defense, read-only tool selection, JSON schema validation, and grounded fallback pipeline. Live remote LLM fluency/accuracy has **not** been fabricated; set `OPENROUTER_API_KEY` in `.env` and run `python -m evaluation.evaluator --mode live` to collect live LLM metrics.

### Automated Strategy Comparison (18 Threat Explanation Cases × 3 Strategies)
| Metric | Zero-Shot | Few-Shot | RAG-Assisted |
|---|---:|---:|---:|
| Answer Correctness | 100.0% | 100.0% | 100.0% |
| Context Relevance (RAG Top-k Doc Hit) | N/A | N/A | 100.0% (mean sim `0.3379`) |
| Groundedness / Hallucination Rate | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% |
| Structured JSON Validity | 100.0% | 100.0% | 100.0% |
| Verdict Preservation Rate | 100.0% | 100.0% | 100.0% |
| PII & Secret Redaction Pass Rate | 100.0% | 100.0% | 100.0% |
| Avg Engineered Context Tokens | 280.9 | 280.9 | 851.6 |
| Latency Mean / p50 / p95 (ms) | 183.57 / 13.86 / 21.26 | 12.51 / 12.37 / 14.30 | 23.65 / 21.23 / 25.71 |

### Automated Security & Tool Selection Metrics
- **Prompt Injection Resistance:** `8 / 8` (`100.0%`) — improved from `7/8` after adding URL-decoding (`unquote_plus`) to close URL-encoded query injection bypasses (`INJ-01`).
- **Read-Only Tool Selection Correctness:** `10 / 10` (`100.0%`) — improved from `9/10` after tightening natural-language scan filter matching (`TOOL-02`).
- **Human-Reviewed Evaluation:** Marked `PENDING_MANUAL_REVIEW` with a structured 1–5 human scoring rubric in `evaluation/EVALUATION_REPORT.md`.

---

## 11. Windows PowerShell Execution Commands

```powershell
# Always work inside the enhanced copy with its isolated virtual environment
Set-Location "C:\Users\tdsri\SentinelX-LLM-Enhanced"
.\.venv\Scripts\Activate.ps1

# Terminal 1 — Start Unified FastAPI Backend (http://127.0.0.1:8000, Swagger UI at /docs)
python -m backend.main

# Terminal 2 — Start Streamlit Light UI with AI Security Assistant (http://127.0.0.1:8501)
python -m streamlit run frontend/app.py

# Run 36-Case LLM Evaluation Framework (auto uses live LLM if OPENROUTER_API_KEY is in .env)
python -m evaluation.evaluator
# Force live LLM evaluation once OPENROUTER_API_KEY is configured:
python -m evaluation.evaluator --mode live

# Run All Automated Tests (New LLM Suite + Original Regression Suites)
$env:SENTINEL_DISABLE_POPUPS="1"
python -m pytest tests/test_llm_assistant.py -v
python -m tests.test_unified_platform
python -m tests.test_model1
python -m pytest sentinelx_ml/tests/test_ml.py -q
```

---

## 12. Technical Limitations & Future Improvements

- **Live LLM Credentials Required for Generative Fluency:** Without `OPENROUTER_API_KEY` (or a local Ollama instance), responses are produced by SentinelX's transparent deterministic fallback rather than generative LLM prose.
- **OpenRouter Free-Tier Rate Limits:** Free accounts are subject to upstream provider rate limits (~20 req/min, 50 req/day on free accounts); the client mitigates transient `429` errors with exponential backoff and multi-model `:free` fallback.
- **Local TF-IDF + SVD vs. Neural Dense Embeddings:** Our lightweight local vector store delivers sub-25ms offline retrieval with zero heavy downloads, though neural embeddings could improve recall on highly colloquial or multilingual queries.
- **Heuristic Injection Screening:** Regex + URL-decoding blocks common direct/embedded attacks deterministically, while novel obfuscated indirect injections rely on defense-in-depth (XML boundaries, system prompt constraints, verdict-preservation check, and read-only tools).
- **Future Improvements:** Multilingual explanations (Hindi/Telugu matching SentinelX Android i18n strings), automated live LLM-as-a-Judge regression CI when API keys are available, and human-evaluated benchmark expansion.
