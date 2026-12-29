"""SENTINEL RURAL X — Clean Light Automatic Cybersecurity Platform.

Features:
  - Backend-stored Login & Create Account
  - Device Permissions Onboarding
  - VPN-style Circular ON/OFF Protection Toggle (24/7 Live Mode & Periodic Mode ONLY)
  - Instant Allow/Block Threat Intervention Popup (with exact File Path / Link & Community Warning)
  - Automatic Background Protection (No manual URL/QR/PDF scanners or Model Performance clutter)
  - Scan History (exact source path/link) & Community Evidence Book
"""
from __future__ import annotations

import os
from datetime import datetime

import pandas as pd
import requests
import streamlit as st

API_BASE = os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(
    page_title="SENTINEL RURAL X",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------------------------------------------------ Clean Light Professional Theme
st.markdown(
    """
    <style>
    /* Force clean light theme everywhere (idle, hover, active, focus, top header, inputs, buttons) */
    html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
        background-color: #f4f7fb !important;
        color: #0f172a !important;
        font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
    }
    header[data-testid="stHeader"], [data-testid="stToolbar"] {
        background-color: #f4f7fb !important;
        color: #0f172a !important;
    }
    section[data-testid="stSidebar"], section[data-testid="stSidebar"] > div {
        background-color: #ffffff !important;
        border-right: 1px solid #e2e8f0;
        color: #0f172a !important;
    }
    h1, h2, h3, h4, p, span, label, div, li {
        color: #0f172a;
    }
    /* Inputs, textboxes, number inputs, forms */
    input, textarea, [data-baseweb="input"], [data-baseweb="base-input"] {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border-color: #cbd5e1 !important;
    }
    [data-testid="stForm"] {
        background-color: #ffffff !important;
        border: 1px solid #e2e8f0 !important;
        border-radius: 16px !important;
        padding: 20px !important;
    }
    /* All secondary / normal buttons: crisp white with subtle blue-gray hover/active (never dark!) */
    .stButton > button,
    [data-testid="stFormSubmitButton"] > button,
    button[kind="secondary"] {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 10px !important;
        font-weight: 600 !important;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04) !important;
        transition: background-color 0.15s ease, border-color 0.15s ease !important;
    }
    .stButton > button:hover,
    button[kind="secondary"]:hover {
        background-color: #eff6ff !important;
        border-color: #93c5fd !important;
        color: #1e3a8a !important;
    }
    .stButton > button:active,
    .stButton > button:focus,
    button[kind="secondary"]:active,
    button[kind="secondary"]:focus {
        background-color: #dbeafe !important;
        border-color: #60a5fa !important;
        color: #1e3a8a !important;
        box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18) !important;
    }
    /* Primary buttons: crisp emerald green with light hover/active */
    button[kind="primary"],
    [data-testid="stFormSubmitButton"] > button[kind="primary"] {
        background-color: #10b981 !important;
        color: #ffffff !important;
        border: 1px solid #059669 !important;
    }
    button[kind="primary"] *,
    [data-testid="stFormSubmitButton"] > button[kind="primary"] * {
        color: #ffffff !important;
    }
    button[kind="primary"]:hover,
    [data-testid="stFormSubmitButton"] > button[kind="primary"]:hover {
        background-color: #059669 !important;
        color: #ffffff !important;
    }
    button[kind="primary"]:active,
    button[kind="primary"]:focus {
        background-color: #047857 !important;
        color: #ffffff !important;
        box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.25) !important;
    }
    /* Tabs, Expanders, Alerts, Sidebar status banners */
    [data-baseweb="tab-list"], [data-baseweb="tab"] {
        background-color: transparent !important;
        color: #334155 !important;
    }
    [data-baseweb="tab"][aria-selected="true"] {
        color: #059669 !important;
        font-weight: 700 !important;
    }
    [data-testid="stExpander"], [data-testid="stExpander"] details, [data-testid="stExpander"] summary {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border-color: #e2e8f0 !important;
        border-radius: 12px !important;
    }
    [data-testid="stAlert"] {
        background-color: #ecfdf5 !important;
        border: 1px solid #a7f3d0 !important;
        color: #065f46 !important;
        border-radius: 10px !important;
    }
    [data-testid="stAlert"] * {
        color: #065f46 !important;
    }
    .srx-card {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 16px;
        padding: 22px 24px;
        box-shadow: 0 4px 16px rgba(15, 23, 42, 0.04);
        margin-bottom: 16px;
    }
    .srx-auth-wrap {
        max-width: 460px;
        margin: 28px auto;
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 20px;
        padding: 32px;
        box-shadow: 0 12px 32px rgba(15, 23, 42, 0.06);
    }
    .srx-brand {
        font-size: 24px;
        font-weight: 800;
        letter-spacing: -0.02em;
        color: #0f172a;
        margin-bottom: 4px;
    }
    .srx-sub {
        font-size: 13px;
        color: #64748b;
        margin-bottom: 18px;
    }
    .vpn-ring-wrap {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 26px 12px 14px 12px;
    }
    .vpn-circle {
        width: 196px;
        height: 196px;
        border-radius: 50%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        text-align: center;
        transition: all 0.25s ease;
        margin-bottom: 16px;
    }
    .vpn-circle.on-24x7 {
        background: radial-gradient(circle at 30% 30%, #34d399, #059669);
        box-shadow: 0 0 0 12px rgba(16, 185, 129, 0.14), 0 0 0 24px rgba(16, 185, 129, 0.06), 0 16px 32px rgba(5, 150, 105, 0.28);
        color: #ffffff !important;
    }
    .vpn-circle.on-periodic {
        background: radial-gradient(circle at 30% 30%, #60a5fa, #2563eb);
        box-shadow: 0 0 0 12px rgba(37, 99, 235, 0.14), 0 0 0 24px rgba(37, 99, 235, 0.06), 0 16px 32px rgba(37, 99, 235, 0.25);
        color: #ffffff !important;
    }
    .vpn-circle.off {
        background: radial-gradient(circle at 30% 30%, #cbd5e1, #94a3b8);
        box-shadow: 0 0 0 10px rgba(148, 163, 184, 0.14);
        color: #ffffff !important;
    }
    .vpn-circle * {
        color: #ffffff !important;
    }
    .vpn-icon { font-size: 46px; line-height: 1; margin-bottom: 8px; }
    .vpn-title { font-size: 16px; font-weight: 800; letter-spacing: 0.04em; }
    .vpn-sub { font-size: 12px; opacity: 0.92; margin-top: 3px; }
    .guard-pill {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 12px 14px;
        text-align: center;
    }
    .guard-dot-on { color: #059669 !important; font-weight: 700; font-size: 12px; }
    .guard-dot-off { color: #94a3b8 !important; font-weight: 700; font-size: 12px; }
    .popup-alert {
        background: #fef2f2;
        border: 2px solid #dc2626;
        border-radius: 16px;
        padding: 20px 22px;
        margin-bottom: 18px;
        box-shadow: 0 10px 28px rgba(220, 38, 38, 0.12);
    }
    .popup-badge {
        display: inline-block;
        background: #dc2626;
        color: #ffffff !important;
        font-size: 11px;
        font-weight: 800;
        letter-spacing: 0.05em;
        padding: 4px 10px;
        border-radius: 999px;
        margin-bottom: 8px;
    }
    .popup-path {
        background: #ffffff;
        border: 1px solid #fecaca;
        border-radius: 8px;
        padding: 8px 12px;
        font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
        font-size: 12.5px;
        color: #991b1b !important;
        word-break: break-all;
        margin: 8px 0 10px 0;
    }
    .community-note {
        background: #fff7ed;
        border: 1px solid #fdba74;
        color: #9a3412 !important;
        border-radius: 8px;
        padding: 8px 12px;
        font-size: 12.5px;
        font-weight: 600;
        margin-bottom: 10px;
    }
    .ai-card {
        background: #ffffff;
        border: 1px solid #bfdbfe;
        border-left: 4px solid #2563eb;
        border-radius: 14px;
        padding: 16px 18px;
        margin: 10px 0 14px 0;
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.06);
    }
    .ai-pill-live {
        display: inline-block;
        background: #ecfdf5;
        color: #065f46 !important;
        border: 1px solid #a7f3d0;
        border-radius: 999px;
        padding: 2px 10px;
        font-size: 11.5px;
        font-weight: 700;
        margin-right: 6px;
    }
    .ai-pill-fallback {
        display: inline-block;
        background: #eff6ff;
        color: #1e40af !important;
        border: 1px solid #bfdbfe;
        border-radius: 999px;
        padding: 2px 10px;
        font-size: 11.5px;
        font-weight: 700;
        margin-right: 6px;
    }
    .ai-source-chip {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 8px 10px;
        font-size: 12px;
        margin-bottom: 6px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ------------------------------------------------------------------ API Helpers
def auth_headers() -> dict:
    tok = st.session_state.get("auth_token")
    return {"Authorization": f"Bearer {tok}"} if tok else {}


def api_get(path: str, params: dict | None = None):
    r = requests.get(f"{API_BASE}{path}", params=params, headers=auth_headers(), timeout=15)
    r.raise_for_status()
    return r.json()


def api_post(path: str, body: dict | None = None, timeout: int = 20):
    r = requests.post(f"{API_BASE}{path}", json=body, headers=auth_headers(), timeout=timeout)
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except Exception:
            detail = r.text
        raise RuntimeError(detail)
    return r.json()


def render_ai_explanation_panel(resp: dict) -> None:
    """Render structured AI threat explanation, preventive actions, uncertainty & RAG sources."""
    exp = resp.get("explanation") or {}
    verdict = resp.get("original_verdict") or {}
    sources = resp.get("sources") or []
    metrics = resp.get("context_metrics") or {}

    mode_badge = (
        f"<span class='ai-pill-live'>● Live LLM ({resp.get('model_used') or resp.get('provider')})</span>"
        if resp.get("llm_used")
        else "<span class='ai-pill-fallback'>● Grounded Offline Fallback (Set OPENROUTER_API_KEY for Live LLM)</span>"
    )
    verdict_badge = (
        f"<span class='ai-pill-live'>Verdict Preserved: {verdict.get('status', 'UNKNOWN')} / {verdict.get('action', 'WARN')}</span>"
    )

    st.markdown(
        f"""
        <div class="ai-card">
            <div style="margin-bottom:8px;">{mode_badge}{verdict_badge}</div>
            <div style="font-size:16px; font-weight:800; color:#0f172a; margin-bottom:6px;">🤖 {exp.get('headline', 'AI Threat Explanation')}</div>
            <div style="font-size:13.5px; color:#1e293b; line-height:1.55;">{exp.get('plain_language_summary', '')}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if resp.get("injection_detected"):
        st.warning("Security Guardrail: Untrusted prompt-injection text was detected inside the scanned item and safely isolated as data.")

    if exp.get("uncertainty_note") or exp.get("uncertainty_level") in {"medium", "high"}:
        st.info(
            f"**Uncertainty ({str(exp.get('uncertainty_level', 'medium')).upper()}):** "
            f"{exp.get('uncertainty_note') or 'Evidence is limited; independently verify before acting.'}"
        )

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### 🔍 Risk Indicators Explained")
        indicators = exp.get("risk_indicators") or []
        if indicators:
            for ind in indicators:
                sev = str(ind.get("severity", "medium")).upper()
                st.markdown(f"- **[{sev}] {ind.get('indicator', '')}** — {ind.get('plain_meaning', '')}")
        else:
            for reason in exp.get("why_flagged") or []:
                st.markdown(f"- {reason}")

    with c2:
        st.markdown("##### ✅ Recommended Preventive Actions")
        for act in exp.get("recommended_actions") or []:
            st.markdown(f"- {act}")

    if sources:
        with st.expander(f"📚 Supporting Knowledge Sources ({len(sources)})", expanded=False):
            for s in sources:
                st.markdown(
                    f"""
                    <div class="ai-source-chip">
                        <b>[{s.get('chunk_id')}] {s.get('title')}</b> — {s.get('section')}
                        <span style="color:#64748b;">(relevance: {s.get('score')})</span><br/>
                        <span style="color:#475569;">Source: {s.get('source_reference')}</span><br/>
                        <span>{s.get('excerpt')}</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    st.caption(
        f"Strategy: `{resp.get('strategy')}` • Prompt: `{resp.get('prompt_version')}` • "
        f"Audience: `{resp.get('audience')}` • Context Tokens: `{metrics.get('estimated_tokens', 0)}/{metrics.get('max_token_budget', 2600)}` • "
        f"Privacy Redactions: `{metrics.get('redactions_applied', 0)}` • Latency: `{resp.get('latency_ms', 0)} ms`"
    )
    if not resp.get("llm_used") and resp.get("fallback_reason"):
        st.caption(f"Fallback note: {resp.get('fallback_reason')}")


# ------------------------------------------------------------------ Check Backend Connectivity
try:
    health = api_get("/api/health")
except Exception:
    st.error(f"Sentinel Rural X background engine is offline at `{API_BASE}`. Start it with `python -m backend.main`.")
    st.stop()


# ------------------------------------------------------------------ Step 1: Login / Create Account
if not st.session_state.get("auth_token"):
    st.markdown(
        """
        <div style="text-align:center; padding-top:18px;">
            <div style="font-size:42px;">🛡️</div>
            <div class="srx-brand">SENTINEL RURAL X</div>
            <div class="srx-sub">Automatic 24/7 Background Threat & Data Protection</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    col_l, col_c, col_r = st.columns([1, 1.35, 1])
    with col_c:
        tab_login, tab_signup = st.tabs(["Sign In", "Create New Account"])

        with tab_login:
            with st.form("login_form"):
                email = st.text_input("Email Address", placeholder="you@example.com")
                password = st.text_input("Password", type="password", placeholder="Enter your password")
                if st.form_submit_button("Sign In", type="primary", use_container_width=True):
                    try:
                        res = api_post("/api/auth/login", {"email": email, "password": password})
                        st.session_state["auth_token"] = res["token"]
                        st.session_state["user"] = res["user"]
                        st.session_state["permissions"] = res["permissions"]
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

        with tab_signup:
            with st.form("register_form"):
                full_name = st.text_input("Full Name", placeholder="Your full name")
                new_email = st.text_input("Email Address", placeholder="you@example.com")
                new_password = st.text_input("Password (min 6 characters)", type="password")
                if st.form_submit_button("Create Account", type="primary", use_container_width=True):
                    try:
                        res = api_post(
                            "/api/auth/register",
                            {"full_name": full_name, "email": new_email, "password": new_password},
                        )
                        st.session_state["auth_token"] = res["token"]
                        st.session_state["user"] = res["user"]
                        st.session_state["permissions"] = res["permissions"]
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
    st.stop()


# Refresh user & permissions from backend
if "user" not in st.session_state or "permissions" not in st.session_state:
    try:
        me = api_get("/api/auth/me")
        st.session_state["user"] = me["user"]
        st.session_state["permissions"] = me["permissions"]
    except Exception:
        st.session_state.clear()
        st.rerun()

user = st.session_state["user"]
perms = st.session_state["permissions"]


# ------------------------------------------------------------------ Step 2: Required Device Permissions Onboarding
if not perms.get("all_granted"):
    st.markdown(
        f"""
        <div style="text-align:center; padding-top:12px;">
            <div style="font-size:38px;">🔐</div>
            <div class="srx-brand">Device Permissions Required</div>
            <div class="srx-sub">Welcome, <b>{user['full_name']}</b>. Allow these permissions so Sentinel Rural X can protect you automatically in the background.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    _, col_mid, _ = st.columns([0.8, 1.8, 0.8])
    with col_mid:
        with st.form("permissions_form"):
            st.markdown("#### Allow Background Protection Access")
            p1 = st.checkbox("Browser & Link Guard — Instantly inspect clicked links before they access your data", value=True)
            p2 = st.checkbox("Downloads & PDF Monitor — Automatically watch downloaded PDFs & files for hidden or delayed threats", value=True)
            p3 = st.checkbox("Unauthorized Process & Data Guard — Stop silent installations or personal data access without your permission", value=True)
            p4 = st.checkbox("Cross-App Screen Popup Alerts — Show Allow / Block popups even when you are in other apps", value=True)
            p5 = st.checkbox("Periodic Delayed-Behavior Recheck — Recheck previously downloaded files & links at your set interval", value=True)

            if st.form_submit_button("Allow All & Start Protection", type="primary", use_container_width=True):
                if not (p1 and p2 and p3 and p4 and p5):
                    st.warning("Please enable all required device permissions for full background protection.")
                else:
                    saved = api_post(
                        "/api/auth/permissions",
                        {
                            "browser_link_guard": p1,
                            "download_pdf_guard": p2,
                            "process_data_guard": p3,
                            "overlay_alerts": p4,
                            "periodic_recheck": p5,
                        },
                    )
                    st.session_state["permissions"] = saved["permissions"]
                    # Default to 24/7 Live Mode automatically once permissions are granted
                    api_post("/api/mode", {"mode": "24x7"})
                    st.rerun()
    st.stop()


# ------------------------------------------------------------------ Step 3: Main Minimalist Automatic App
mode_info = api_get("/api/mode")
current_mode = mode_info.get("mode", "24x7")
if current_mode == "manual":
    current_mode = "24x7"
interval_min = int(mode_info.get("periodic_interval_minutes", 30))
interventions_data = api_get("/api/interventions", params={"limit": 30})
pending_items = [i for i in interventions_data.get("interventions", []) if i.get("status") == "PENDING"]
monitors = interventions_data.get("monitors", {})

# Clean Light Sidebar
st.sidebar.markdown("## 🛡️ SENTINEL RURAL X")
st.sidebar.caption(f"Signed in as **{user['full_name']}**")
if current_mode == "24x7":
    st.sidebar.success("24/7 Live Protection ON")
elif current_mode == "periodic":
    st.sidebar.info(f"Periodic Protection ({interval_min}m)")
else:
    st.sidebar.warning("Protection Paused")

if pending_items:
    st.sidebar.error(f"🚨 {len(pending_items)} Threat Popup(s) Waiting")

nav = st.sidebar.radio(
    "Menu",
    ["Protection", "AI Security Assistant", "Scan History", "Evidence Book", "Account & Permissions"],
    label_visibility="collapsed",
)

st.sidebar.divider()
if st.sidebar.button("Sign Out", use_container_width=True):
    st.session_state.clear()
    st.rerun()


# ------------------------------------------------------------------ Global Instant Allow / Block Popup Banner (Visible Anywhere)
if pending_items:
    for item in pending_items:
        st.markdown(
            f"""
            <div class="popup-alert">
                <div class="popup-badge">🚨 INSTANT THREAT STOPPED • {item['threat_type']} ({item['risk_score']}% RISK)</div>
                <h3 style="margin:0 0 6px 0; color:#991b1b;">{item['title']}</h3>
                <div style="font-size:13.5px; color:#7f1d1d;">{item['message']}</div>
                <div class="popup-path"><b>Source Path / Link:</b> {item['source_path_or_url']}</div>
                {"<div class='community-note'>⚠️ Community Warning: Sentinel Rural X agents have already encountered this as malware. Do not open unless you are certain.</div>" if item.get('community_flagged') else ""}
            </div>
            """,
            unsafe_allow_html=True,
        )
        b1, b2, b3, _ = st.columns([1.2, 1.4, 1.4, 1.0])
        if b1.button("🛑 Block & Protect", key=f"blk_{item['id']}", type="primary", use_container_width=True):
            api_post(f"/api/interventions/{item['id']}/decide", {"decision": "BLOCK"})
            st.success("Blocked and recorded in Evidence Book.")
            st.rerun()
        if b2.button("✅ Allow (I Need This)", key=f"alw_{item['id']}", use_container_width=True):
            api_post(f"/api/interventions/{item['id']}/decide", {"decision": "ALLOW"})
            st.info("Allowed for your use. Stored in Evidence Book so other users still receive a safety warning.")
            st.rerun()
        if b3.button("🤖 Explain This Threat", key=f"exp_{item['id']}", use_container_width=True):
            try:
                ai_exp = api_post(
                    "/api/ai/explain",
                    {
                        "scan_result": {
                            "url": item["source_path_or_url"],
                            "source_type": item.get("source_type"),
                            "status": "MALICIOUS" if int(item.get("risk_score", 0)) >= 85 else "SUSPICIOUS",
                            "risk_score": item.get("risk_score", 90),
                            "threat_type": item.get("threat_type"),
                            "action": "BLOCK",
                            "community_flagged": item.get("community_flagged", False),
                            "reasons": [item.get("message", item.get("title", ""))],
                        },
                        "strategy": "rag",
                        "audience": "non_technical",
                    },
                    timeout=35,
                )
                st.session_state[f"popup_ai_{item['id']}"] = ai_exp
            except Exception as exc:
                st.warning(f"AI explanation unavailable: {exc}")
        if st.session_state.get(f"popup_ai_{item['id']}"):
            render_ai_explanation_panel(st.session_state[f"popup_ai_{item['id']}"])


# ================================================================== VIEW 1: PROTECTION (VPN CIRCLE + 2 MODES ONLY)
if nav == "Protection":
    is_on = current_mode in {"24x7", "periodic"}
    circle_cls = "on-24x7" if current_mode == "24x7" else ("on-periodic" if current_mode == "periodic" else "off")
    circle_title = "24/7 PROTECTED" if current_mode == "24x7" else (f"PERIODIC • {interval_min}m" if current_mode == "periodic" else "PROTECTION OFF")
    circle_sub = "Live background shield active" if current_mode == "24x7" else ("Scheduled delayed-threat check" if current_mode == "periodic" else "Tap below to activate")

    col_left, col_center, col_right = st.columns([1, 1.8, 1])
    with col_center:
        st.markdown(
            f"""
            <div class="srx-card">
                <div class="vpn-ring-wrap">
                    <div class="vpn-circle {circle_cls}">
                        <div class="vpn-icon">{"🛡️" if is_on else "⏻"}</div>
                        <div class="vpn-title">{circle_title}</div>
                        <div class="vpn-sub">{circle_sub}</div>
                    </div>
                </div>
            """,
            unsafe_allow_html=True,
        )

        # Primary VPN-style ON/OFF toggle button
        btn_label = "Turn Protection OFF" if is_on else "Activate 24/7 Live Protection"
        if st.button(btn_label, type="primary" if not is_on else "secondary", use_container_width=True):
            next_mode = "off" if is_on else "24x7"
            api_post("/api/mode", {"mode": next_mode})
            st.rerun()

        st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)

        # ONLY 2 Modes Selector: 24/7 Live Mode vs Periodic Mode
        m1, m2 = st.columns(2)
        if m1.button(
            "🟢 24/7 Live" + (" ✓" if current_mode == "24x7" else ""),
            use_container_width=True,
            type="primary" if current_mode == "24x7" else "secondary",
        ):
            api_post("/api/mode", {"mode": "24x7"})
            st.rerun()

        if m2.button(
            "🔵 Periodic" + (" ✓" if current_mode == "periodic" else ""),
            use_container_width=True,
            type="primary" if current_mode == "periodic" else "secondary",
        ):
            api_post("/api/mode", {"mode": "periodic", "periodic_interval_minutes": interval_min})
            st.rerun()

        if current_mode == "periodic":
            st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
            p_col1, p_col2 = st.columns([2, 1])
            new_interval = p_col1.number_input(
                "Recheck Interval (minutes)",
                min_value=1,
                max_value=1440,
                value=interval_min,
                help="Automatically rechecks previously downloaded PDFs & clicked links for delayed malicious behavior.",
            )
            if p_col2.button("Save Interval", use_container_width=True):
                api_post("/api/mode", {"mode": "periodic", "periodic_interval_minutes": int(new_interval)})
                st.success(f"Periodic check set to every {int(new_interval)} min.")
                st.rerun()
            if st.button("Run Delayed Behavior Recheck Now", use_container_width=True):
                res = api_post("/api/periodic/run")
                st.success(f"Rechecked {res.get('checked_urls', 0)} saved link(s)/file(s). Escalations found: {res.get('escalations_found', 0)}.")

        st.markdown("</div>", unsafe_allow_html=True)

    # Automatic Background Guards Status Strip
    g1, g2, g3, g4 = st.columns(4)
    g1.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Browser & Link Guard</div>"
        f"<div class='{'guard-dot-on' if is_on else 'guard-dot-off'}'>{'● Automatic Active' if is_on else '○ Paused'}</div></div>",
        unsafe_allow_html=True,
    )
    g2.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Downloads & PDF Watcher</div>"
        f"<div class='{'guard-dot-on' if is_on and monitors.get('download_monitor') else 'guard-dot-off'}'>{'● Watching Downloads' if is_on and monitors.get('download_monitor') else '○ Paused'}</div></div>",
        unsafe_allow_html=True,
    )
    g3.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Unauthorized Data Guard</div>"
        f"<div class='{'guard-dot-on' if is_on and monitors.get('process_monitor') else 'guard-dot-off'}'>{'● Active OS Guard' if is_on and monitors.get('process_monitor') else '○ Paused'}</div></div>",
        unsafe_allow_html=True,
    )
    g4.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Delayed Behavior Shield</div>"
        f"<div class='{'guard-dot-on' if is_on else 'guard-dot-off'}'>{'● Tracking Files & Links' if is_on else '○ Paused'}</div></div>",
        unsafe_allow_html=True,
    )

    # Clean Live Input Card inside Protection (works on both laptop & phone)
    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)
    st.markdown(
        """
        <div class="srx-card" style="padding:18px 20px;">
            <div style="font-weight:700; font-size:15px; margin-bottom:2px;">🔎 Live Threat Check (Link or PDF / File)</div>
            <div style="font-size:12.5px; color:#64748b; margin-bottom:10px;">
                Paste any link or pick a PDF/file to test instant detection, Allow/Block popups, and Evidence Book protection.
            </div>
        """,
        unsafe_allow_html=True,
    )
    in_tab_link, in_tab_file = st.tabs(["Check a Link", "Check a PDF / File"])

    with in_tab_link:
        with st.form("live_link_input_form"):
            test_url = st.text_input("Paste Link", placeholder="http://paypal.com.account-verify-login.xyz/signin")
            if st.form_submit_button("Check Link Now", type="primary", use_container_width=True) and test_url.strip():
                with st.spinner("Analyzing link with Evidence Book + AI models..."):
                    res = api_post("/api/scan", {"url": test_url.strip(), "source": "live_input", "mode": current_mode})
                st.session_state["last_live_scan"] = res
                st.session_state.pop("last_live_scan_ai", None)
                if res["status"] in {"MALICIOUS", "SUSPICIOUS"}:
                    reason_text = (res.get("reasons") or ["Suspicious or unauthorized scam link detected"])[0]
                    api_post(
                        "/api/interventions/trigger",
                        {
                            "source_type": "link",
                            "source_path_or_url": res["url"],
                            "threat_type": res.get("threat_type") or res["status"],
                            "risk_score": int(res["risk_score"]),
                            "reason": reason_text,
                        },
                    )
                    st.rerun()
                else:
                    st.success(f"Safe — No threat detected for `{res['url']}` (Risk: {res['risk_score']}%).")

    with in_tab_file:
        uploaded_doc = st.file_uploader(
            "Choose a PDF or document file",
            type=["pdf", "docx", "doc", "xlsx", "pptx", "rtf", "csv", "txt"],
            key="live_file_input",
        )
        if uploaded_doc and st.button("Check File Now", type="primary", use_container_width=True):
            with st.spinner("Inspecting file and embedded links..."):
                r = requests.post(
                    f"{API_BASE}/api/scan/pdf",
                    files={"file": (uploaded_doc.name, uploaded_doc.getvalue(), uploaded_doc.type or "application/pdf")},
                    headers=auth_headers(),
                    timeout=60,
                )
                r.raise_for_status()
                fres = r.json()
            st.session_state["last_live_scan"] = fres
            st.session_state.pop("last_live_scan_ai", None)
            if fres["status"] in {"MALICIOUS", "SUSPICIOUS"}:
                reason_text = (fres.get("reasons") or ["Malicious or suspicious document structure / embedded link detected"])[0]
                api_post(
                    "/api/interventions/trigger",
                    {
                        "source_type": "pdf_file",
                        "source_path_or_url": f"file://{uploaded_doc.name}",
                        "threat_type": fres.get("model_prediction") or "MALWARE",
                        "risk_score": int(fres["risk_score"]),
                        "reason": reason_text,
                    },
                )
                st.rerun()
            else:
                st.success(
                    f"Safe — `{uploaded_doc.name}` passed inspection (Risk: {fres['risk_score']}%, "
                    f"Embedded links tracked for delayed recheck: {fres.get('embedded_urls_count', 0)})."
                )

    if st.session_state.get("last_live_scan"):
        last_scan = st.session_state["last_live_scan"]
        if st.button("🤖 Explain Latest Scan Result", key="btn_explain_latest_live", use_container_width=True):
            with st.spinner("Generating grounded AI threat explanation..."):
                try:
                    st.session_state["last_live_scan_ai"] = api_post(
                        "/api/ai/explain",
                        {"scan_result": last_scan, "strategy": "rag", "audience": "non_technical"},
                        timeout=35,
                    )
                except Exception as exc:
                    st.warning(f"AI explanation unavailable: {exc}")
        if st.session_state.get("last_live_scan_ai"):
            render_ai_explanation_panel(st.session_state["last_live_scan_ai"])

    st.markdown("</div>", unsafe_allow_html=True)

    # Subtle Demo Trigger for Instant Popup Verification
    with st.expander("Quick 1-Tap Threat Popup Demo"):
        t1, t2 = st.columns(2)
        if t1.button("Simulate Scam Link Popup", use_container_width=True):
            api_post(
                "/api/interventions/trigger",
                {
                    "source_type": "link",
                    "source_path_or_url": "http://paypal.com.account-verify-login.xyz/signin",
                    "threat_type": "PHISHING",
                    "risk_score": 97,
                    "reason": "Blocked unauthorized credential harvesting & background installer attempt after link click",
                },
            )
            st.rerun()
        if t2.button("Simulate Delayed PDF Behavior", use_container_width=True):
            api_post(
                "/api/interventions/trigger",
                {
                    "source_type": "delayed_behavior",
                    "source_path_or_url": r"C:\Users\tdsri\Downloads\pm_kisan_scheme_update.pdf",
                    "threat_type": "MALWARE",
                    "risk_score": 94,
                    "reason": "Previously silent downloaded PDF attempted unauthorized background data access without user opening it",
                },
            )
            st.rerun()


# ================================================================== VIEW 1B: AI SECURITY ASSISTANT
elif nav == "AI Security Assistant":
    st.markdown("### 🤖 AI Security Assistant")
    st.caption(
        "Read-only, evidence-grounded cybersecurity assistant. Explains detected threats in plain language, "
        "summarizes telemetry, and answers security questions using SentinelX tools and a verified knowledge base. "
        "Never overrides detection verdicts."
    )

    try:
        ai_status = api_get("/api/ai/status")
    except Exception as exc:
        st.warning(f"AI Assistant status endpoint is currently unavailable ({exc}). Core SentinelX protection continues unaffected.")
        ai_status = {}

    llm_info = ai_status.get("llm") or {}
    rag_info = ai_status.get("rag") or {}
    s1, s2, s3, s4 = st.columns(4)
    s1.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>LLM Mode</div>"
        f"<div class='{'guard-dot-on' if llm_info.get('live_llm_ready') else 'guard-dot-off'}'>"
        f"{'● Live (' + str(llm_info.get('provider', 'openrouter')) + ')' if llm_info.get('live_llm_ready') else '● Grounded Fallback'}</div></div>",
        unsafe_allow_html=True,
    )
    s2.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Configured Model</div>"
        f"<div style='font-size:12px; color:#334155;'>{llm_info.get('model', 'openrouter/free')}</div></div>",
        unsafe_allow_html=True,
    )
    s3.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>RAG Knowledge Base</div>"
        f"<div class='guard-dot-on'>{rag_info.get('document_count', 0)} docs • {rag_info.get('chunk_count', 0)} chunks</div></div>",
        unsafe_allow_html=True,
    )
    s4.markdown(
        f"<div class='guard-pill'><div style='font-weight:700;'>Read-Only Tools</div>"
        f"<div class='guard-dot-on'>{len(ai_status.get('read_only_tools') or [])} Controlled Tools</div></div>",
        unsafe_allow_html=True,
    )

    if not llm_info.get("live_llm_ready"):
        st.info(
            "Running in **Grounded Offline Fallback Mode** (no `OPENROUTER_API_KEY` detected). "
            "RAG citations, read-only tools, PII redaction, and structured threat explanations still work locally. "
            "Add `OPENROUTER_API_KEY` to `.env` to enable live free-tier LLM reasoning."
        )

    st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
    opt_c1, opt_c2 = st.columns(2)
    ai_strategy = opt_c1.selectbox(
        "Prompting Strategy",
        options=["rag", "few_shot", "zero_shot"],
        format_func=lambda x: {
            "rag": "RAG-Assisted (Knowledge Base + Citations)",
            "few_shot": "Few-Shot Prompting",
            "zero_shot": "Zero-Shot Prompting",
        }[x],
    )
    ai_audience = opt_c2.selectbox(
        "Explanation Style",
        options=["non_technical", "technical"],
        format_func=lambda x: "Simple Non-Technical English" if x == "non_technical" else "Technical Security Analyst",
    )

    tab_chat, tab_explain, tab_summary, tab_kb = st.tabs(
        ["💬 Context-Aware Chatbot", "🔍 Explain This Threat", "📊 AI Threat Summary", "📚 Knowledge Sources"]
    )

    with tab_chat:
        st.markdown("Ask about recent scans, risk scores, alerts, Evidence Book entries, or what to do after a suspicious link/file.")
        if "ai_chat_messages" not in st.session_state:
            st.session_state["ai_chat_messages"] = []

        for msg in st.session_state["ai_chat_messages"]:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])
                if msg.get("actions"):
                    st.markdown("**Recommended Preventive Actions:**")
                    for a in msg["actions"]:
                        st.markdown(f"- {a}")
                if msg.get("tools"):
                    st.caption("Read-only tools used: " + ", ".join(f"`{t['tool_name']}`" for t in msg["tools"]))
                if msg.get("sources"):
                    with st.expander(f"Supporting Knowledge Sources ({len(msg['sources'])})"):
                        for src in msg["sources"]:
                            st.markdown(f"- **[{src['chunk_id']}] {src['title']} — {src['section']}** *(score {src['score']})*: {src['excerpt']}")

        user_q = st.chat_input("Ask SentinelX AI (e.g., 'Summarize my recent threats' or 'What is a homoglyph attack?')")
        if user_q:
            st.session_state["ai_chat_messages"].append({"role": "user", "content": user_q})
            prior_turns = [
                {"role": m["role"], "content": m["content"]}
                for m in st.session_state["ai_chat_messages"][:-1][-6:]
            ]
            with st.spinner("Consulting read-only SentinelX tools and knowledge base..."):
                try:
                    c_res = api_post(
                        "/api/ai/chat",
                        {
                            "message": user_q,
                            "conversation_history": prior_turns,
                            "active_scan_context": st.session_state.get("last_live_scan"),
                            "strategy": ai_strategy,
                            "audience": ai_audience,
                            "enable_tools": True,
                        },
                        timeout=40,
                    )
                    rep = c_res.get("reply") or {}
                    answer_md = rep.get("answer", "")
                    if c_res.get("injection_blocked"):
                        answer_md = f"🛡️ **Prompt-Injection Guardrail Triggered:** {answer_md}"
                    if rep.get("uncertainty_note"):
                        answer_md += f"\n\n*Uncertainty note: {rep['uncertainty_note']}*"
                    st.session_state["ai_chat_messages"].append(
                        {
                            "role": "assistant",
                            "content": answer_md,
                            "actions": rep.get("recommended_actions") or [],
                            "tools": c_res.get("tools_used") or [],
                            "sources": c_res.get("sources") or [],
                        }
                    )
                except Exception as exc:
                    st.session_state["ai_chat_messages"].append(
                        {"role": "assistant", "content": f"Assistant unavailable: {exc}"}
                    )
            st.rerun()

        if st.session_state["ai_chat_messages"]:
            if st.button("Clear Chat History"):
                st.session_state["ai_chat_messages"] = []
                st.rerun()

    with tab_explain:
        st.markdown("Select any recorded scan from SentinelX history to get a plain-language threat explanation and preventive actions.")
        recent_hist = api_get("/api/history", params={"limit": 50}).get("history", [])
        if recent_hist:
            options = {
                f"[{h.get('threat_status')} • {h.get('risk_score')}%] {str(h.get('url', ''))[:80]} ({h.get('scan_id')})": h
                for h in recent_hist
            }
            chosen_label = st.selectbox("Recorded Scan to Explain", list(options.keys()))
            chosen = options[chosen_label]
            if st.button("🤖 Explain Selected Threat", type="primary", use_container_width=True):
                with st.spinner("Analyzing threat indicators and retrieving security references..."):
                    exp_resp = api_post(
                        "/api/ai/explain",
                        {
                            "scan_id": chosen.get("scan_id"),
                            "strategy": ai_strategy,
                            "audience": ai_audience,
                            "include_history": True,
                        },
                        timeout=35,
                    )
                    st.session_state["assistant_explain_resp"] = exp_resp
            if st.session_state.get("assistant_explain_resp"):
                render_ai_explanation_panel(st.session_state["assistant_explain_resp"])
        else:
            st.info("No scan records yet. Run a Live Threat Check under Protection first, then return here to explain it.")

    with tab_summary:
        st.markdown("Generate a grounded summary of recent detections, open alerts, Evidence Book entries, and hash-chain integrity.")
        sum_limit = st.slider("Recent Scans to Include", min_value=5, max_value=100, value=25, step=5)
        if st.button("📊 Generate AI Threat Summary", type="primary", use_container_width=True):
            with st.spinner("Aggregating authorized SentinelX telemetry..."):
                st.session_state["assistant_summary_resp"] = api_post(
                    "/api/ai/summary",
                    {"limit": int(sum_limit), "strategy": ai_strategy, "audience": ai_audience},
                    timeout=35,
                )
        s_resp = st.session_state.get("assistant_summary_resp")
        if s_resp:
            summ = s_resp.get("summary") or {}
            st.markdown(
                f"""
                <div class="ai-card">
                    <div style="font-size:15px; font-weight:800;">Overall Risk Level: {summ.get('overall_risk_level', 'LOW')}</div>
                    <div style="margin-top:6px; font-size:13.5px; color:#1e293b;">{summ.get('executive_summary', '')}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            sc1, sc2 = st.columns(2)
            with sc1:
                st.markdown("##### Key Findings")
                for kf in summ.get("key_findings") or []:
                    st.markdown(f"- {kf}")
            with sc2:
                st.markdown("##### Top Preventive Actions")
                for pa in summ.get("top_preventive_actions") or []:
                    st.markdown(f"- {pa}")
            if s_resp.get("sources"):
                with st.expander(f"📚 Supporting Knowledge Sources ({len(s_resp['sources'])})"):
                    for src in s_resp["sources"]:
                        st.markdown(f"- **[{src['chunk_id']}] {src['title']} — {src['section']}**: {src['excerpt']}")
            st.caption(
                f"Mode: `{s_resp.get('mode')}` • Strategy: `{s_resp.get('strategy')}` • Latency: `{s_resp.get('latency_ms', 0)} ms`"
            )

    with tab_kb:
        st.markdown("Search SentinelX's verified local cybersecurity knowledge base (used by the RAG pipeline).")
        kb_q = st.text_input("Search Knowledge Base", placeholder="e.g., homoglyph punycode, malicious PDF JavaScript, UPI QR scam")
        if st.button("Search Verified Knowledge Base", use_container_width=True) and kb_q.strip():
            kb_res = api_post("/api/ai/rag/search", {"query": kb_q.strip(), "top_k": 4})
            hits = kb_res.get("results") or []
            if hits:
                for h in hits:
                    st.markdown(
                        f"""
                        <div class="ai-source-chip">
                            <b>[{h['chunk_id']}] {h['title']}</b> — {h['section']}
                            <span style="color:#059669; font-weight:700;">(relevance {h['score']})</span><br/>
                            <span style="color:#64748b;">Ref: {h['source_reference']}</span><br/>
                            <span>{h['excerpt']}</span>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("No relevant excerpts matched that query above the relevance threshold.")


# ================================================================== VIEW 2: SCAN HISTORY (EXACT PATH / LINK)
elif nav == "Scan History":
    st.markdown("### 🕒 Scan & Detection History")
    st.caption("Shows the exact file path or link where malicious or unauthorized background activity originated.")

    c_v, _ = st.columns([1.4, 3])
    if c_v.button("Verify Tamper-Evident Integrity"):
        v = api_get("/api/history/verify")
        if v.get("valid"):
            st.success(f"Verified: All {v['checked']} history records are intact (SHA-256 chain valid).")
        else:
            st.error(f"Integrity warning at record `{v.get('broken_scan_id')}`.")

    hist = api_get("/api/history", params={"limit": 200}).get("history", [])
    if hist:
        df = pd.DataFrame(hist)[["scan_time", "url", "source_type", "threat_status", "risk_score", "action"]]
        df.columns = ["Time (UTC)", "Source File Path / Link", "Trigger", "Status", "Risk %", "Action Taken"]
        st.dataframe(df, use_container_width=True, hide_index=True)

        st.markdown("#### 🤖 Explain a Recorded Scan")
        hist_opts = {
            f"[{h.get('threat_status')} • {h.get('risk_score')}%] {str(h.get('url', ''))[:80]} ({h.get('scan_id')})": h.get("scan_id")
            for h in hist[:50]
        }
        sel_hist_lbl = st.selectbox("Choose scan record", list(hist_opts.keys()), key="hist_explain_sel")
        if st.button("🤖 Explain This Threat", key="hist_explain_btn"):
            try:
                st.session_state["hist_explain_resp"] = api_post(
                    "/api/ai/explain",
                    {"scan_id": hist_opts[sel_hist_lbl], "strategy": "rag", "audience": "non_technical"},
                    timeout=35,
                )
            except Exception as exc:
                st.warning(f"AI explanation unavailable: {exc}")
        if st.session_state.get("hist_explain_resp"):
            render_ai_explanation_panel(st.session_state["hist_explain_resp"])
    else:
        st.info("No detections recorded yet. Background monitors will automatically log events here.")


# ================================================================== VIEW 3: COMMUNITY EVIDENCE BOOK
elif nav == "Evidence Book":
    st.markdown("### 📚 Community Evidence Book")
    st.caption("Links and file paths encountered as malware by Sentinel Rural X agents. Any user clicking them receives an instant warning popup.")

    ev = api_get("/api/evidence", params={"limit": 200}).get("evidence", [])
    if ev:
        df = pd.DataFrame(ev)[["domain", "normalized_url", "threat_type", "source", "confidence", "last_seen"]]
        df.columns = ["Domain / Host", "Flagged Link or Path", "Threat Type", "Reported By", "Confidence", "Last Seen"]
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("Evidence Book is currently empty.")


# ================================================================== VIEW 4: ACCOUNT & PERMISSIONS
elif nav == "Account & Permissions":
    st.markdown("### 👤 Account & Device Permissions")
    st.markdown(
        f"""
        <div class="srx-card">
            <div style="font-weight:700; font-size:16px;">{user['full_name']}</div>
            <div style="color:#64748b; font-size:13px;">{user['email']}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.form("update_perms_form"):
        st.markdown("#### Granted Device Permissions")
        u1 = st.checkbox("Browser & Link Guard", value=perms.get("browser_link_guard", True))
        u2 = st.checkbox("Downloads & PDF Monitor", value=perms.get("download_pdf_guard", True))
        u3 = st.checkbox("Unauthorized Process & Data Guard", value=perms.get("process_data_guard", True))
        u4 = st.checkbox("Cross-App Screen Popup Alerts", value=perms.get("overlay_alerts", True))
        u5 = st.checkbox("Periodic Delayed-Behavior Recheck", value=perms.get("periodic_recheck", True))
        if st.form_submit_button("Update Permissions", type="primary"):
            saved = api_post(
                "/api/auth/permissions",
                {
                    "browser_link_guard": u1,
                    "download_pdf_guard": u2,
                    "process_data_guard": u3,
                    "overlay_alerts": u4,
                    "periodic_recheck": u5,
                },
            )
            st.session_state["permissions"] = saved["permissions"]
            st.success("Device permissions updated.")
            st.rerun()
