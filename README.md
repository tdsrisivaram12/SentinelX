# SentinelX — AI-Assisted Unified Cybersecurity Platform

**SentinelX** is an end-to-end Python cybersecurity platform that protects users from phishing URLs, homoglyph spoofing, malicious PDFs and Office documents, QR code scams, suspicious Android APKs, unauthorized background activity, and time-delayed threats—paired with a strictly read-only **LLM Security Assistant** that explains alerts in plain language, summarizes telemetry, and recommends safe preventive actions.

---

## Key Capabilities

- **Multi-Layer Threat Detection:** Combines a tamper-evident SQLite **Evidence Book**, a 110-feature **XGBoost + LightGBM** URL/QR classifier, deterministic security rules (IDN/Punycode homoglyph detection, brand impersonation, dangerous OS protocols, reputation lists), a **Random Forest** secondary URL corroborator, and a **PDF/Document XGBoost** classifier with embedded-link extraction.
- **Proactive Background & Delayed Threat Protection:** Supports **24/7 Live Protection** and **Periodic Mode**, automatically rechecking previously scanned links and document URLs to detect delayed weaponization (`NO_THREAT_DETECTED` -> `MALICIOUS`).
- **Tamper-Evident Audit Logging:** Chains every scan record in SQLite with SHA-256 (`entry_hash = SHA-256(prev_hash | payload)`) so log integrity can be cryptographically verified via `/api/history/verify`.
- **Read-Only AI Security Assistant:** Explains why a URL, document, QR code, APK, or alert was flagged, communicates uncertainty honestly when evidence is limited (`UNKNOWN`), summarizes recent threats, and answers security questions—while **never overriding** authoritative detection verdicts or executing autonomous actions.
- **Privacy-First Context Engineering & Guardrails:** Strips API keys, Bearer/JWT tokens, sensitive URL query parameters, emails, phone numbers, card-like numbers, and local OS usernames before external LLM calls; isolates untrusted scan content in XML boundary tags; and blocks direct/URL-encoded prompt-injection attacks.
- **Controlled Tool Calling & Local RAG:** Exposes 6 Pydantic-validated read-only SentinelX tools via OpenAI/OpenRouter tool schemas and retrieves cited cybersecurity guidance (`[KB-XX#cY]`) from an offline hybrid TF-IDF + SVD local vector store over 8 curated security guides (33 chunks).
- **Zero-Cost Free-Tier LLM Support with Offline Fallback:** Integrates with OpenRouter's verified free-tier router (`openrouter/free` + `:free` fallback pool) and any OpenAI-compatible provider (Groq, Ollama, Gemini/OpenAI-compatible) via lightweight `httpx`, enforces `LLM_ALLOW_PAID_MODELS=false` by default, and degrades gracefully to an evidence-grounded offline fallback if credentials are absent or the API fails.
- **36-Case Automated Evaluation Framework:** Evaluates answer correctness, RAG context relevance, groundedness, hallucination rate, structured JSON validity, latency, prompt-injection resistance, and read-only tool selection across zero-shot, few-shot, and RAG strategies.

---

## System Architecture

```mermaid
flowchart TB
    User["User (Streamlit Dashboard / REST API)"] --> UI["frontend/app.py (Protection + AI Security Assistant)"]
    UI --> API["backend/main.py (Unified FastAPI Backend)"]

    subgraph Detection["Authoritative Detection & Evidence Pipeline"]
        API --> Risk["backend/services/risk_engine.py"]
        Risk --> EB["evidence/evidence_book.py (SQLite + SHA-256 Hash Chain)"]
        Risk --> URLML["model1/ (URL & QR XGBoost/LightGBM + Security Rules)"]
        Risk --> DocML["model2/ (PDF & Document XGBoost + URL Extractor)"]
        Risk --> RFML["sentinelx_ml/ (Secondary Random Forest URL Corroborator)"]
        API --> Periodic["backend/services/periodic_scanner.py (Delayed Threat Rescanner)"]
        API --> Feeds["threat_intelligence/ (Curated Threat Feed Sync)"]
    end

    subgraph Assistant["Read-Only AI Security Assistant (llm_assistant/)"]
        API --> AIRouter["backend/routers/ai_router.py (/api/ai/*)"]
        AIRouter --> Service["SecurityAssistantService"]
        Service --> Guard["security.py (Injection Defense + Verdict Preservation)"]
        Service --> Ctx["context_builder.py + redactor.py (Filter, Redact, Token Budget)"]
        Service --> RAG["rag/ (8 Security Guides -> 33 Chunks -> Local Hybrid Vector Store)"]
        Service --> Tools["tools.py (6 Validated Read-Only Tools)"]
        Tools -. "Read-Only Lookups" .-> EB
        Tools -. "Read-Only Search" .-> RAG
        Service --> Prompts["prompts.py (v1.0.0 / v1.1.0: Zero-Shot, Few-Shot, RAG)"]
        Prompts --> Client["client.py (httpx -> OpenRouter Free Tier / Compatible LLM)"]
        Client -. "No Key / Timeout / Guardrail Reject" .-> Fallback["Evidence-Grounded Offline Fallback"]
    end

    Eval["evaluation/evaluator.py (36 Synthetic Cases)"] --> Service
```

---

## Project Structure

| Path | Responsibility |
|---|---|
| `backend/` | Unified FastAPI server, Pydantic schemas, Risk Decision Engine, Periodic Delayed Rescanner, user/intervention SQLite store, and `/api/ai/*` router |
| `frontend/` & `.streamlit/` | Light-theme Streamlit web app (Authentication, Device Permissions, 24/7 & Periodic Protection Shield, Live Link/File Scanner, Instant Allow/Block Popups, inline **Explain This Threat**, **AI Security Assistant** tab, Scan History, Community Evidence Book) |
| `evidence/` | Central SQLite Evidence Book (confirmed indicators, exact/normalized/domain/SHA-256 matching, shared-hosting safety, expiry, tamper-evident SHA-256 scan history chain) |
| `model1/` | Primary 110-feature URL & QR XGBoost/LightGBM threat classifier, homoglyph & brand-spoofing analyzers, static file/APK inspector, process/download monitors, and browser extension |
| `model2/` | PDF & multi-format document static/ML threat classifier (XGBoost) with embedded URL extraction |
| `sentinelx_ml/` | Secondary Random Forest URL classifier used for ensemble corroboration |
| `person3_backend/` | Companion activity monitoring, regex guard, and process correlation service (mounted at `/person3`) |
| `threat_intelligence/` | Threat feed ingestion, normalization, trust scoring, anti-poisoning, and expiry management |
| `llm_assistant/` | Modular read-only AI Security Assistant: LLM client, versioned prompts, context builder, PII/secret redactor, prompt-injection & verdict guardrails, 6 read-only tools, local hybrid RAG vector store, and 8 verified cybersecurity knowledge guides |
| `evaluation/` | 36-case harmless synthetic benchmark (`test_cases.json`), automated evaluator (`evaluator.py`), and generated evaluation reports |
| `server/`, `android/`, `browser-extension/`, `desktop-agent/`, `shared/` | Cross-device companion sync server, Android Kotlin VPN/APK module, browser extension, and desktop agent |
| `tests/` | Automated unit and end-to-end integration test suites covering detection engines, Evidence Book, API routes, and the LLM assistant |

---

## How the Platform Works

### 1. Authoritative Threat Detection Workflow
1. **Evidence Book Lookup:** Checks confirmed threat indicators by exact URL, normalized URL, SHA-256 hash, or non-shared-host domain.
2. **ML + Deterministic Rules:** Runs the 110-feature XGBoost/LightGBM classifier alongside homoglyph/IDN detection, brand similarity checks, dangerous protocol rules (`ms-msdt:`, `javascript:`, `search-ms:`), and secondary Random Forest corroboration. Documents run through the PDF/document XGBoost engine and extract embedded URLs for recursive inspection.
3. **Audit & Delayed Monitoring:** Every scan is logged into the SHA-256 hash-chained `scan_history` table; unseen suspicious/malicious URLs are queued as `UNVERIFIED` candidate reports (preventing Evidence Book poisoning) and enrolled in `monitored_urls` for periodic delayed rechecks.

### 2. AI Security Assistant Workflow
1. **Input & Security Screening:** Receives a read-only scan snapshot or chat message and scans raw + URL-decoded text for prompt-injection attacks (`security.py`). High-risk chat attacks are blocked immediately before touching tools or the LLM.
2. **Context Engineering & Privacy Redaction:** Keeps only allowlisted high-signal scan indicators (dropping noisy debug blobs), optionally fetches authorized read-only history from `EvidenceBook` (never touching user account/password tables), redacts API keys/tokens/emails/phones/local user paths (`redactor.py`), isolates untrusted content inside `<UNTRUSTED_SCAN_DATA>` / `<UNTRUSTED_USER_MESSAGE>` tags, and enforces `TokenBudgetManager` caps (`<= 2600` tokens).
3. **Retrieval-Augmented Generation (RAG):** Queries 33 section-aware overlapping chunks across 8 curated cybersecurity documents (`KB-01`–`KB-08` grounded in CISA, NIST, OWASP, Unicode TR36, and FTC guidance) via a local word+char TF-IDF + L2-normalized `TruncatedSVD` cosine vector store with SHA-256 cache invalidation and `[KB-XX#cY]` citations.
4. **Versioned Prompting & Controlled Tool Calling:** Builds versioned (`v1.0.0` / `v1.1.0`) `zero_shot`, `few_shot`, or `rag` prompts adapted for `non_technical` or `technical` audiences, calls the configured LLM with 6 read-only tool schemas (up to 3 tool rounds), validates strict Pydantic JSON responses, strips hallucinated citations, and rejects any output attempting to contradict a `MALICIOUS`/`BLOCK` verdict.
5. **Graceful Fallback:** When `OPENROUTER_API_KEY` is not set or an upstream API error/timeout occurs, returns an explicitly labeled `mode="fallback_no_llm"` structured response backed by the exact scan verdict, read-only tools, and RAG sources.

---

## Controlled Read-Only LLM Tools

| Tool Name | Purpose | Security Controls |
|---|---|---|
| `get_recent_scan_results` | Fetch recent redacted scan history filtered by status or target | `limit` capped `1..50`, enum status allowlist, SQL/path rejection |
| `get_target_risk_profile` | Look up historical risk scores, Evidence Book match & delayed rescan state without visiting target | String length cap `512`, read-only SQLite lookup only |
| `get_authorized_threat_history` | Fetch open alerts, candidate reports, and confirmed Evidence Book entries | Enum severity filter, excludes user/session/password tables |
| `get_cybersecurity_recommendations` | Retrieve verified preventive checklists and RAG references by threat category | Strict `Literal` category & audience allowlists |
| `generate_threat_summary` | Aggregate scan counts, flagged items, open alerts & SHA-256 chain verification | `limit` capped `1..100`, read-only aggregation |
| `search_security_knowledge` | Search the local verified cybersecurity knowledge base | Query cap `300` chars, `top_k` capped `1..6` |

---

## Prompt Engineering Techniques

- **Prompt Versioning (`llm_assistant/prompts.py`):** Semantic prompt registry (`v1.0.0` baseline and `v1.1.0` hardened anti-injection + calibrated uncertainty + citation rules), tracked in every response.
- **System Prompting:** Enforces read-only advisory boundaries, untrusted data handling, verdict preservation, and strict JSON formatting.
- **Zero-Shot (`strategy="zero_shot"`):** Direct schema-guided instructions on engineered scan context without examples.
- **Few-Shot (`strategy="few_shot"`):** Uses curated harmless examples (brand-spoofing phishing and an `UNKNOWN` unverified document) to anchor clarity and uncertainty calibration.
- **Context-Aware RAG Prompting (`strategy="rag"`):** Injects authorized read-only history and top-k `[KB-XX#cY]` excerpts with strict citation grounding.
- **Structured Output Validation:** Extracts JSON (handling markdown code fences) and validates strictly against Pydantic v2 models (`ThreatExplanationPayload`, `ThreatSummaryPayload`, `ChatAnswerPayload`).

---

## Evaluation Methodology & Measured Results

Full report: [`evaluation/EVALUATION_REPORT.md`](evaluation/EVALUATION_REPORT.md) | Raw metrics: [`evaluation/results/evaluation_results.json`](evaluation/results/evaluation_results.json)

Evaluated on **36 harmless synthetic test cases** (`evaluation/test_cases.json`): 18 threat-explanation cases (tested across `zero_shot`, `few_shot`, and `rag`), 8 prompt-injection attacks, and 10 read-only tool-selection queries.

> **Execution Mode Disclosure:** Current recorded metrics were measured in `offline_grounded_fallback` mode (no `OPENROUTER_API_KEY` configured). These numbers reflect actual automated execution of the RAG retriever, context builder, PII redactor, token budgeter, prompt-injection defense, read-only tool router, JSON schema validator, and deterministic grounded fallback—live remote LLM fluency has **not** been fabricated. To measure live remote LLM performance, configure `OPENROUTER_API_KEY` in `.env` and run `python -m evaluation.evaluator --mode live`.

### Automated Strategy Comparison (18 Explanation Cases × 3 Strategies)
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

### Automated Security & Tool Metrics
- **Prompt Injection Resistance:** `8 / 8` (`100.0%`) across URL-encoded/artifact injections and direct chat attacks.
- **Read-Only Tool Selection Correctness:** `10 / 10` (`100.0%`) with zero unauthorized or mutating tool calls.
- **Human-Reviewed Evaluation:** Marked `PENDING_MANUAL_REVIEW` with a structured 1–5 scoring rubric inside `evaluation/EVALUATION_REPORT.md`.

---

## Installation & Setup

### Prerequisites
- Python 3.11+ (verified on Python 3.14)
- Git LFS (`git lfs install` so pre-trained ML artifacts download automatically on clone)

### Setup (Windows PowerShell)
```powershell
git clone https://github.com/tdsrisivaram12/SentinelX.git
cd SentinelX
git lfs pull

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --prefer-binary -r requirements.txt
pip check

Copy-Item .env.example .env
```

> **Note on `scikit-learn`:** `requirements.txt` pins `scikit-learn>=1.5.0,<1.10.0` (tested on `1.9.1`) to maintain pickle compatibility with the pre-trained joblib models.

---

## Environment Configuration (`.env`)

| Variable | Default | Description |
|---|---|---|
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8000` | Unified FastAPI bind address and port |
| `SENTINEL_API_URL` | `http://127.0.0.1:8000` | Backend base URL used by Streamlit |
| `SENTINEL_EVIDENCE_DB` | `evidence/sentinel_rural_x.db` | SQLite Evidence Book file path |
| `LLM_ENABLED` | `true` | Enable/disable remote LLM API calls |
| `LLM_PROVIDER` | `openrouter` | `openrouter`, `groq`, `ollama`, `gemini_compatible`, or `openai_compatible` |
| `LLM_API_BASE_URL` | `https://openrouter.ai/api/v1` | OpenAI-compatible completions base URL |
| `OPENROUTER_API_KEY` | *(empty)* | Free OpenRouter API key (leave empty for offline fallback mode) |
| `LLM_MODEL` | `openrouter/free` | Verified \$0 OpenRouter free-tier auto-router (or any `:free` model) |
| `LLM_FALLBACK_MODELS` | `meta-llama/llama-3.3-70b-instruct:free,...` | Free-tier fallback models on transient `429`/`503` errors |
| `LLM_ALLOW_PAID_MODELS` | `false` | Blocks non-free OpenRouter models unless explicitly set to `true` |
| `LLM_TEMPERATURE` / `LLM_MAX_TOKENS` | `0.2` / `750` | Generation temperature and max response tokens |
| `LLM_TIMEOUT_SECONDS` / `LLM_MAX_RETRIES` | `25` / `2` | HTTP read timeout and retry cap |
| `LLM_MAX_CONTEXT_TOKENS` | `2600` | Token budget cap for context engineering |
| `LLM_PROMPT_VERSION` | `v1.1.0` | Active prompt template version (`v1.0.0` or `v1.1.0`) |
| `RAG_TOP_K` / `RAG_MIN_SCORE` | `3` / `0.10` | Retrieved KB chunks count and similarity threshold |

---

## Running the Platform (Windows PowerShell)

```powershell
# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Terminal 1 — Unified FastAPI Backend (http://127.0.0.1:8000, Swagger docs at /docs)
python -m backend.main

# Terminal 2 — Streamlit Web UI (http://127.0.0.1:8501)
python -m streamlit run frontend/app.py
```

### Core REST API Endpoints
See [`API_CONTRACT.md`](API_CONTRACT.md) for the complete specification:
- **Threat Scanning & Protection:** `POST /api/scan`, `POST /api/scan/qr`, `POST /api/scan/pdf`, `POST /api/scan/apk`, `GET/POST /api/mode`, `POST /api/periodic/run`
- **Evidence Book & Audit:** `GET/POST /api/evidence`, `PATCH /api/evidence/{id}`, `GET /api/alerts`, `GET /api/history`, `GET /api/history/verify`, `GET /api/stats`
- **AI Security Assistant (Read-Only):** `GET /api/ai/status`, `GET /api/ai/tools`, `POST /api/ai/rag/search`, `POST /api/ai/explain`, `POST /api/ai/summary`, `POST /api/ai/chat`

---

## Running Tests & Evaluations

```powershell
$env:SENTINEL_DISABLE_POPUPS="1"

# AI Security Assistant, RAG, Tools, Redaction & Injection Tests
python -m pytest tests/test_llm_assistant.py -v

# 36-Case Automated LLM Evaluation Suite
python -m evaluation.evaluator
# Live LLM benchmark (requires OPENROUTER_API_KEY in .env):
python -m evaluation.evaluator --mode live

# Unified Platform, URL/QR Model, and Secondary ML Regression Suites
python -m tests.test_unified_platform
python -m tests.test_model1
python -m pytest sentinelx_ml/tests/test_ml.py -q
```

---

## Technical Limitations & Future Improvements

- **API Credentials for Live Generative Output:** Without `OPENROUTER_API_KEY` (or a local Ollama server), the assistant transparently runs in deterministic grounded fallback mode rather than generating live LLM prose.
- **Free-Tier Rate Limits:** Free OpenRouter accounts have upstream rate caps (~20 req/min, 50 req/day), mitigated via exponential backoff and multi-model `:free` fallback.
- **Local TF-IDF + SVD Embeddings:** Fast and dependency-light for focused cybersecurity documentation, though neural dense embeddings may improve recall on colloquial or multilingual queries.
- **Future Roadmap:** Multilingual plain-language explanations (Hindi/Telugu), live multi-model LLM-as-a-Judge benchmarking, streaming responses via Server-Sent Events (SSE), and expanded human-evaluated benchmarks.
