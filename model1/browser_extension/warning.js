/* SentinelX Model 1 — Warning / Block Interstitial Controller */

const params = new URLSearchParams(window.location.search);
const key = params.get("id");

function render(verdict) {
  const isBlock = verdict.decision === "block";
  const badge = document.getElementById("badge");
  const heading = document.getElementById("heading");
  const subtitle = document.getElementById("subtitle");
  const urlBox = document.getElementById("urlBox");
  const riskPct = document.getElementById("riskPct");
  const meterFill = document.getElementById("meterFill");
  const reasonsEl = document.getElementById("reasons");
  const metaEl = document.getElementById("meta");

  badge.textContent = isBlock ? `BLOCKED • ${verdict.label}` : `WARNING • ${verdict.label}`;
  badge.className = `badge ${isBlock ? "block" : "warn"}`;
  heading.textContent = isBlock
    ? `SentinelX Blocked This ${verdict.label} Link`
    : `Suspicious Link Detected (${verdict.label})`;
  subtitle.textContent = isBlock
    ? "Confirmed high-risk threat. Navigation was blocked before the page could open."
    : "This link shows suspicious indicators. Proceed only if you are certain it is legitimate.";

  urlBox.textContent = verdict.display_url || verdict.url;

  const pct = Math.round((verdict.risk_score || 0) * 100);
  riskPct.textContent = `${pct}%`;
  meterFill.style.width = `${pct}%`;
  meterFill.style.background = isBlock ? "#ef4444" : "#f59e0b";

  reasonsEl.className = `reasons ${isBlock ? "block" : ""}`;
  reasonsEl.innerHTML = "";
  for (const r of verdict.reasons || ["Flagged by SentinelX classifier"]) {
    const li = document.createElement("li");
    li.textContent = r;
    reasonsEl.appendChild(li);
  }

  const probs = verdict.probabilities || {};
  metaEl.textContent =
    `Model probabilities — Genuine: ${((probs.Genuine || 0) * 100).toFixed(1)}% | ` +
    `Phishing: ${((probs.Phishing || 0) * 100).toFixed(1)}% | ` +
    `Malware: ${((probs.Malware || 0) * 100).toFixed(1)}%  •  Rule: ${verdict.source_rule || "ml+rules"}`;

  document.getElementById("btnBack").onclick = () => {
    if (window.history.length > 1) window.history.back();
    else window.location.href = "about:blank";
  };

  document.getElementById("btnProceed").onclick = () => {
    if (isBlock) {
      const ok = window.confirm(
        `SentinelX HIGH-RISK WARNING:\n\nThis URL was BLOCKED as ${verdict.label} (${pct}% risk).\nAre you sure you want to authorize a one-time visit?`
      );
      if (!ok) return;
    }
    chrome.runtime.sendMessage({ type: "LOG_AUTHORIZATION", url: verdict.url, action: "proceed_once", confirmed: true });
    chrome.runtime.sendMessage({ type: "PROCEED_ONCE", url: verdict.url }, () => {
      window.location.href = verdict.url;
    });
  };

  document.getElementById("btnTrust").onclick = () => {
    try {
      const host = new URL(verdict.normalized_url || verdict.url).hostname;
      if (isBlock) {
        const ok = window.confirm(
          `SentinelX HIGH-RISK WARNING:\n\nPermanently trusting "${host}" will disable blocking for this domain.\nContinue?`
        );
        if (!ok) return;
      }
      chrome.runtime.sendMessage({ type: "LOG_AUTHORIZATION", url: verdict.url, target: host, action: "trust_domain", confirmed: true });
      chrome.runtime.sendMessage({ type: "TRUST_DOMAIN", target: host }, () => {
        chrome.runtime.sendMessage({ type: "PROCEED_ONCE", url: verdict.url }, () => {
          window.location.href = verdict.url;
        });
      });
    } catch (_) {}
  };
}

if (key) {
  chrome.storage.local.get([key], (data) => {
    if (data && data[key]) {
      render(data[key]);
      chrome.storage.local.remove(key);
    }
  });
}
