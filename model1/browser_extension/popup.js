const API_BASE = "http://127.0.0.1:8000";

async function init() {
  const pill = document.getElementById("statusPill");
  try {
    const h = await (await fetch(`${API_BASE}/health`)).json();
    pill.textContent = h.model_loaded ? "Active (ML)" : "Active (Rules)";
    pill.className = "pill ok";
  } catch (_) {
    pill.textContent = "Offline (Heuristics)";
    pill.className = "pill err";
  }

  try {
    const u = await (await fetch(`${API_BASE}/api/v1/events/unauthorized?limit=5`)).json();
    const unauthEl = document.getElementById("unauthCount");
    const autoEl = document.getElementById("autoBlockCount");
    if (unauthEl) unauthEl.textContent = String(u.total_blocked || 0);
    if (autoEl) autoEl.textContent = String((u.auto_blacklisted_domains || []).length);
  } catch (_) {
    chrome.storage.local.get(["unauthBlockedCount"], (data) => {
      const unauthEl = document.getElementById("unauthCount");
      if (unauthEl) unauthEl.textContent = String((data && data.unauthBlockedCount) || 0);
    });
  }

  try {
    const res = await (await fetch(`${API_BASE}/api/v1/alerts?limit=6`)).json();
    const box = document.getElementById("alerts");
    if (!res.alerts || res.alerts.length === 0) {
      box.textContent = "No alerts recorded yet.";
    } else {
      box.innerHTML = "";
      for (const a of res.alerts) {
        const div = document.createElement("div");
        div.className = "alert-item";
        div.textContent = `[${a.severity.toUpperCase()}] ${a.title}`;
        box.appendChild(div);
      }
    }
  } catch (_) {
    document.getElementById("alerts").textContent = "Start realtime_server.py to view alerts.";
  }
}

document.getElementById("scanBtn").onclick = () => {
  const url = document.getElementById("urlInput").value.trim();
  const out = document.getElementById("scanResult");
  if (!url) return;
  out.textContent = "Scanning...";
  chrome.runtime.sendMessage({ type: "SCAN_URL", url, source: "popup" }, (resp) => {
    const v = resp && resp.verdict;
    if (!v) {
      out.textContent = "Scan failed.";
      return;
    }
    out.textContent = `Label: ${v.label} | Decision: ${v.decision.toUpperCase()}\nRisk: ${(v.risk_score * 100).toFixed(1)}%\n${(v.reasons || []).join("\n")}`;
  });
};

init();
