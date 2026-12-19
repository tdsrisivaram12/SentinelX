/* SentinelX Model 1 — Background Service Worker (MV3)
 * Features 9 (Background monitoring), 10 (Link blocking), 11 (Warning system),
 * 13 (Download monitoring), 15 (Security alerts), plus QR & link context menus.
 */

const API_BASE = "http://127.0.0.1:8000";
const CACHE_TTL_MS = 60_000;

const verdictCache = new Map();       // url -> { verdict, ts }
const sessionAllowOnce = new Set();   // urls user explicitly chose to proceed to from warning page
const tabVerdicts = new Map();        // tabId -> latest verdict
const tabLastUserClick = new Map();   // tabId -> timestamp of last trusted user click

const RISKY_DOWNLOAD_EXTS = new Set([
  "exe", "msi", "apk", "bat", "cmd", "ps1", "vbs", "js", "hta", "scr", "jar", "iso", "lnk", "dll", "docm", "xlsm"
]);

const OFFLINE_SUSPICIOUS_TLDS = new Set([
  "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "loan", "work", "vip", "cyou", "cfd", "sbs", "icu"
]);
const OFFLINE_SCAM_BRANDS = [
  "paypal", "apple", "icloud", "microsoft", "google", "amazon", "netflix", "facebook",
  "instagram", "whatsapp", "hdfc", "icici", "sbi", "axisbank", "paytm", "phonepe", "chase", "wellsfargo"
];
const OFFLINE_CRED_RE = /(login|signin|verify|account|update|secure|password|wallet|kyc|banking|webscr|otp)/i;
const OFFLINE_EXEC_RE = /\.(exe|msi|apk|bat|cmd|ps1|vbs|hta|scr|jar|iso|lnk|dll)(\?|$)/i;
const OFFLINE_IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

function offlineHeuristicAnalyze(url, errMsg) {
  const reasons = [];
  let risk = 0.0;
  let label = "Genuine";

  try {
    const u = new URL(url);
    const host = (u.hostname || "").toLowerCase();
    const tld = host.includes(".") ? host.split(".").pop() : "";
    const pathAndQuery = `${u.pathname}${u.search}`;

    if (host.includes("xn--")) {
      risk += 0.55;
      reasons.push("Offline heuristic: Punycode/IDN homoglyph domain detected");
    }
    if (OFFLINE_IPV4_RE.test(host)) {
      risk += 0.45;
      reasons.push("Offline heuristic: Direct IP address host");
    }
    if (OFFLINE_EXEC_RE.test(pathAndQuery)) {
      risk += 0.55;
      label = "Malware";
      reasons.push("Offline heuristic: Direct executable/installer download link");
    }
    if (OFFLINE_SUSPICIOUS_TLDS.has(tld) && OFFLINE_CRED_RE.test(url)) {
      risk += 0.5;
      reasons.push(`Offline heuristic: Suspicious TLD (.${tld}) combined with credential/login keywords`);
    }
    for (const brand of OFFLINE_SCAM_BRANDS) {
      if (host.includes(brand) && !host.endsWith(`${brand}.com`) && !host.endsWith(`${brand}.in`) && !host.endsWith(`${brand}.org`)) {
        risk += 0.55;
        reasons.push(`Offline heuristic: Possible '${brand}' brand impersonation in host '${host}'`);
        break;
      }
    }
    if (u.protocol === "http:" && OFFLINE_CRED_RE.test(pathAndQuery)) {
      risk += 0.25;
      reasons.push("Offline heuristic: Unencrypted HTTP used with credential/login path");
    }
  } catch (_) {}

  risk = Math.min(0.99, risk);
  let decision = "allow";
  if (risk >= 0.85) {
    decision = "block";
    if (label === "Genuine") label = "Phishing";
  } else if (risk >= 0.5) {
    decision = "warn";
    if (label === "Genuine") label = "Phishing";
  }

  if (reasons.length === 0) {
    reasons.push(`SentinelX local server unreachable (${errMsg}); offline heuristic found no immediate threats`);
  } else {
    reasons.push(`Evaluated by offline fail-safe heuristic (local server unreachable: ${errMsg})`);
  }

  return {
    url,
    normalized_url: url,
    display_url: url,
    label,
    decision,
    risk_score: Number(risk.toFixed(4)),
    reasons,
    source_rule: "offline_heuristic",
    offline: true
  };
}

function incrementLocalUnauthCount() {
  chrome.storage.local.get(["unauthBlockedCount"], (data) => {
    const next = (data && data.unauthBlockedCount ? data.unauthBlockedCount : 0) + 1;
    chrome.storage.local.set({ unauthBlockedCount: next });
  });
}

function reportUnauthorizedBackground(url, activityType, pageUrl = "", details = {}) {
  incrementLocalUnauthCount();
  fetch(`${API_BASE}/api/v1/events/unauthorized`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, activity_type: activityType, page_url: pageUrl, details })
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (data && data.auto_blacklisted) {
        verdictCache.clear();
        notifyUser(
          "SentinelX Auto-Blacklisted Offending Domain",
          `Domain "${data.blacklisted_domain}" was automatically blocked after unauthorized ${activityType} activity.`
        );
      }
    })
    .catch(() => {});
}

function isInternalUrl(url) {
  if (!url) return true;
  return (
    url.startsWith("chrome://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("moz-extension://") ||
    url.startsWith("http://127.0.0.1:8000") ||
    url.startsWith("http://localhost:8000") ||
    url.startsWith("http://127.0.0.1:8501") ||
    url.startsWith("http://localhost:8501") ||
    url.startsWith("http://127.0.0.1:8765") ||
    url.startsWith("http://localhost:8765")
  );
}

async function analyzeUrl(url, source = "browser") {
  const now = Date.now();
  const cached = verdictCache.get(url);
  if (cached && now - cached.ts < CACHE_TTL_MS) {
    return cached.verdict;
  }

  try {
    const resp = await fetch(`${API_BASE}/api/v1/url/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, check_online: false, emit_alert: true, source })
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const verdict = await resp.json();
    verdictCache.set(url, { verdict, ts: now });
    return verdict;
  } catch (err) {
    return offlineHeuristicAnalyze(url, err.message);
  }
}

async function analyzeBatch(urls) {
  const unique = Array.from(new Set((urls || []).filter((u) => u && !isInternalUrl(u)))).slice(0, 50);
  if (unique.length === 0) return [];
  try {
    const resp = await fetch(`${API_BASE}/api/v1/url/batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls: unique, check_online: false })
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    const now = Date.now();
    for (const v of data.results || []) {
      if (v && v.url) verdictCache.set(v.url, { verdict: v, ts: now });
    }
    return data.results || [];
  } catch (err) {
    return unique.map((u) => offlineHeuristicAnalyze(u, err.message));
  }
}

function notifyUser(title, message) {
  if (!chrome.notifications) return;
  chrome.notifications.create({
    type: "basic",
    iconUrl: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='12' fill='%23dc2626'/><text x='32' y='44' font-size='36' text-anchor='middle' fill='white'>!</text></svg>",
    title,
    message: message.slice(0, 220),
    priority: 2
  });
}

function redirectToWarning(tabId, verdict) {
  const key = `warn_${tabId}_${Date.now()}`;
  chrome.storage.local.set({ [key]: verdict }, () => {
    const target = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(key)}`);
    chrome.tabs.update(tabId, { url: target });
  });
}

// ------------------------------------------------------------------ Feature 9, 10, 11: Background navigation & hidden iframe monitoring
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  const url = details.url;
  if (isInternalUrl(url)) return;

  if (details.frameId === 0 && sessionAllowOnce.has(url)) {
    sessionAllowOnce.delete(url);
    return;
  }

  const verdict = await analyzeUrl(url, details.frameId === 0 ? "browser" : "background_frame");

  // Sub-frame / hidden iframe silently navigating to a scam/malicious URL without user intimation
  if (details.frameId !== 0) {
    if (verdict.decision === "block") {
      verdict.reasons = [
        "BLOCKED unauthorized background access (hidden iframe/sub-frame) attempting to load a scam link without user intimation",
        ...(verdict.reasons || [])
      ];
      reportUnauthorizedBackground(url, "hidden_iframe", "", { tabId: details.tabId, frameId: details.frameId });
      redirectToWarning(details.tabId, verdict);
      notifyUser(
        "SentinelX STOPPED Unauthorized Background Access",
        `Hidden background frame tried to access ${verdict.display_url} without your permission.`
      );
    }
    return;
  }

  tabVerdicts.set(details.tabId, verdict);

  if (verdict.decision === "block" || verdict.decision === "warn") {
    redirectToWarning(details.tabId, verdict);
    notifyUser(
      `SentinelX ${verdict.decision.toUpperCase()}: ${verdict.label}`,
      `${verdict.display_url} — ${(verdict.reasons && verdict.reasons[0]) || "Suspicious URL"}`
    );
    // Sync to unified Sentinel Rural X app (Scan History + Allow/Block Intervention + Evidence Book)
    fetch(`${API_BASE}/api/interventions/trigger`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        source_type: "link",
        source_path_or_url: url,
        threat_type: (verdict.label || "PHISHING").toUpperCase(),
        risk_score: Math.round((verdict.risk_score || 0.85) * 100),
        reason: (verdict.reasons && verdict.reasons[0]) || "Suspicious or fake link blocked in browser"
      })
    }).catch(() => {});
  }
});

// ------------------------------------------------------------------ Feature 13: Drive-by & unauthorized background download blocking
chrome.downloads.onCreated.addListener(async (item) => {
  const filename = (item.filename || item.finalUrl || item.url || "").toLowerCase();
  const ext = filename.includes(".") ? filename.split(".").pop().split("?")[0] : "";
  const url = item.finalUrl || item.url || "";
  const isRiskyExt = RISKY_DOWNLOAD_EXTS.has(ext);

  // Check if ANY tab had a trusted user click in the last 6 seconds
  const now = Date.now();
  let recentUserClick = false;
  for (const ts of tabLastUserClick.values()) {
    if (now - ts <= 6000) {
      recentUserClick = true;
      break;
    }
  }

  let verdict = null;
  if (url && !isInternalUrl(url)) {
    verdict = await analyzeUrl(url, "download");
  }

  const isDriveBy = !recentUserClick && (isRiskyExt || (verdict && verdict.decision !== "allow"));
  const isMaliciousSource = verdict && verdict.decision === "block";

  if (isMaliciousSource || isDriveBy) {
    try {
      chrome.downloads.cancel(item.id, () => {
        try {
          chrome.downloads.erase({ id: item.id });
        } catch (_) {}
      });
    } catch (_) {}

    const reason = isDriveBy
      ? `Blocked silent background download/installation (.${ext || "file"}) started WITHOUT user permission`
      : `Blocked malicious download from ${verdict.display_url} (${verdict.label})`;

    reportUnauthorizedBackground(url || filename, "silent_download", item.referrer || "", {
      filename: item.filename,
      ext,
      recentUserClick
    });
    notifyUser("SentinelX STOPPED Unauthorized Background Install/Download", reason);
    return;
  }

  if (isRiskyExt) {
    notifyUser(
      `SentinelX Download Alert (.${ext.toUpperCase()})`,
      `Executable/installer file detected. Local file inspector will verify hash & signature.`
    );
  }
});

// ------------------------------------------------------------------ Context menus: scan link or QR image
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "sentinelx-scan-link",
      title: "SentinelX: Scan Link for Threats",
      contexts: ["link"]
    });
    chrome.contextMenus.create({
      id: "sentinelx-scan-qr",
      title: "SentinelX: Scan QR Code Image",
      contexts: ["image"]
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === "sentinelx-scan-link" && info.linkUrl) {
    const verdict = await analyzeUrl(info.linkUrl, "browser");
    notifyUser(
      `SentinelX Scan: ${verdict.label} (${verdict.decision.toUpperCase()})`,
      `${verdict.display_url} — Risk ${(verdict.risk_score * 100).toFixed(0)}%`
    );
  } else if (info.menuItemId === "sentinelx-scan-qr" && info.srcUrl) {
    try {
      const imgResp = await fetch(info.srcUrl);
      const blob = await imgResp.blob();
      const buf = await blob.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      const b64 = btoa(bin);
      const resp = await fetch(`${API_BASE}/api/v1/qr/scan-base64`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ image_base64: b64, check_online: false, emit_alert: true })
      });
      const res = await resp.json();
      if (!res.qr_detected) {
        notifyUser("SentinelX QR Scan", "No QR code detected in the selected image.");
      } else {
        const first = res.findings[0];
        notifyUser(
          `SentinelX QR Scan: ${res.overall_decision.toUpperCase()}`,
          `Payload: ${first.raw_data.slice(0, 120)}`
        );
      }
    } catch (err) {
      notifyUser("SentinelX QR Scan Error", String(err));
    }
  }
});

// ------------------------------------------------------------------ Messages from content.js, warning.js, popup.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "LINK_CLICKED") {
    if (sender && sender.tab && sender.tab.id >= 0) {
      tabLastUserClick.set(sender.tab.id, Date.now());
    }
    fetch(`${API_BASE}/api/v1/events/click`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: msg.url, decision: msg.decision || "allow", protocol: msg.protocol || null })
    }).catch(() => {});
    if (msg.protocol) {
      notifyUser("SentinelX External Protocol Alert", `Blocked/flagged external handler: ${msg.protocol}:`);
    }
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "UNAUTHORIZED_BG_ACTIVITY") {
    reportUnauthorizedBackground(msg.url || "", msg.activityType || "background_access", msg.pageUrl || "", msg.details || {});
    notifyUser(
      "SentinelX STOPPED Unauthorized Background Access",
      `${msg.message || "A page tried to access/install something in the background without your permission."}`
    );
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "SCAN_URL") {
    analyzeUrl(msg.url, msg.source || "browser").then((verdict) => sendResponse({ verdict }));
    return true;
  }

  if (msg.type === "SCAN_BATCH") {
    analyzeBatch(msg.urls || []).then((results) => sendResponse({ results }));
    return true;
  }

  if (msg.type === "LOG_AUTHORIZATION") {
    fetch(`${API_BASE}/api/v1/events/authorization`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: msg.url || "",
        action: msg.action || "proceed_once",
        target: msg.target || "",
        confirmed: Boolean(msg.confirmed)
      })
    }).catch(() => {});
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "PROCEED_ONCE" && msg.url) {
    sessionAllowOnce.add(msg.url);
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "TRUST_DOMAIN" && msg.target) {
    fetch(`${API_BASE}/api/v1/reputation/override`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: msg.target, allow: true })
    })
      .then(() => {
        verdictCache.clear();
        sendResponse({ ok: true });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (msg.type === "GET_TAB_STATUS") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs && tabs[0];
      const verdict = tab ? tabVerdicts.get(tab.id) || null : null;
      sendResponse({ tabUrl: tab ? tab.url : "", verdict });
    });
    return true;
  }
});
