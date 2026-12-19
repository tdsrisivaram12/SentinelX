/* SentinelX Model 1 — Content Script
 * Features 1 (Link extraction), 9 (Page link monitoring), 10/11 (Pre-click check),
 * and 12 (External-protocol & link-click correlation with process_monitor.py).
 */

const DANGEROUS_PROTOCOLS = new Set([
  "ms-msdt", "search-ms", "ms-officecmd", "ms-appinstaller",
  "javascript", "vbscript", "jnlp", "file", "smb", "data", "ldap"
]);

const EXTERNAL_APP_PROTOCOLS = new Set([
  "zoommtg", "zoomus", "msteams", "slack", "discord", "steam", "tg", "whatsapp", "skype", "vscode"
]);

function getAnchor(target) {
  let el = target;
  while (el && el.tagName !== "A") {
    el = el.parentElement;
  }
  return el;
}

function showUnauthorizedBanner(reasonText, targetUrl) {
  if (document.getElementById("sentinelx-unauth-banner")) return;
  const bar = document.createElement("div");
  bar.id = "sentinelx-unauth-banner";
  bar.style.cssText =
    "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#b91c1c;color:#fff;" +
    "padding:12px 18px;font:600 14px/1.4 -apple-system,Segoe UI,sans-serif;box-shadow:0 4px 16px rgba(0,0,0,0.4);" +
    "display:flex;justify-content:space-between;align-items:center;gap:12px;";
  bar.innerHTML =
    `<span>🛡️ <b>SentinelX Protection:</b> Blocked unauthorized background access/installation without your permission — ${reasonText} (${(targetUrl || "").slice(0, 80)})</span>` +
    `<button id="sentinelx-dismiss-btn" style="background:#fff;color:#991b1b;border:none;border-radius:6px;padding:6px 12px;font-weight:700;cursor:pointer;">Dismiss</button>`;
  (document.body || document.documentElement).prepend(bar);
  const btn = document.getElementById("sentinelx-dismiss-btn");
  if (btn) btn.onclick = () => bar.remove();
}

// Report clicked links to background.js -> process_monitor.py, block untrusted silent downloads & dangerous protocols.
document.addEventListener(
  "click",
  (event) => {
    const anchor = getAnchor(event.target);
    if (!anchor || !anchor.href) return;

    const rawHref = anchor.getAttribute("href") || anchor.href;
    const scheme = rawHref.includes(":") ? rawHref.split(":", 1)[0].toLowerCase().trim() : "";

    // Block programmatic / scripted silent download clicks triggered WITHOUT a real user click
    if (!event.isTrusted && (anchor.hasAttribute("download") || /\.(exe|msi|apk|bat|ps1|vbs|hta|scr|jar|zip)(\?|$)/i.test(rawHref))) {
      event.preventDefault();
      event.stopPropagation();
      chrome.runtime.sendMessage({
        type: "UNAUTHORIZED_BG_ACTIVITY",
        activityType: "silent_download",
        url: anchor.href,
        pageUrl: window.location.href,
        message: `Page attempted a silent background download without your click: ${anchor.href.slice(0, 100)}`
      });
      showUnauthorizedBanner("Silent scripted download stopped", anchor.href);
      return;
    }

    if (DANGEROUS_PROTOCOLS.has(scheme)) {
      event.preventDefault();
      event.stopPropagation();
      chrome.runtime.sendMessage({
        type: "LINK_CLICKED",
        url: rawHref,
        decision: "block",
        protocol: scheme
      });
      alert(
        `SentinelX Blocked Dangerous Protocol\n\nThis link tried to invoke "${scheme}:" which can launch local system handlers.\n\nLink: ${rawHref.slice(0, 140)}`
      );
      return;
    }

    if (EXTERNAL_APP_PROTOCOLS.has(scheme)) {
      chrome.runtime.sendMessage({
        type: "LINK_CLICKED",
        url: rawHref,
        decision: "warn",
        protocol: scheme
      });
      return;
    }

    // Standard HTTP/HTTPS click: record for external-process correlation window
    if (anchor.href.startsWith("http://") || anchor.href.startsWith("https://")) {
      chrome.runtime.sendMessage({
        type: "LINK_CLICKED",
        url: anchor.href,
        decision: "allow"
      });
    }
  },
  true
);

// Highlight visually deceptive links (anchor text looks like a different domain than href)
function flagDeceptiveLinks() {
  const domainRe = /^https?:\/\/([^/\s]+)/i;
  for (const a of document.querySelectorAll("a[href]")) {
    const text = (a.textContent || "").trim();
    const mText = text.match(domainRe);
    if (!mText) continue;
    try {
      const shownHost = new URL(text).hostname.replace(/^www\./, "").toLowerCase();
      const realHost = new URL(a.href).hostname.replace(/^www\./, "").toLowerCase();
      if (shownHost && realHost && shownHost !== realHost && !realHost.endsWith("." + shownHost)) {
        a.style.outline = "2px dashed #dc2626";
        a.title = `SentinelX Warning: Link text says "${shownHost}" but actually goes to "${realHost}"`;
      }
    } catch (_) {}
  }
}

// Proactively batch-scan external page links and highlight scam/malicious links before click
function scanPageLinks() {
  const pageHost = (window.location.hostname || "").replace(/^www\./, "").toLowerCase();
  const anchorByUrl = new Map();
  for (const a of document.querySelectorAll("a[href]")) {
    const href = a.href;
    if (!href || !/^https?:\/\//i.test(href)) continue;
    try {
      const linkHost = new URL(href).hostname.replace(/^www\./, "").toLowerCase();
      if (!linkHost || linkHost === pageHost || linkHost.endsWith("." + pageHost)) continue;
      if (!anchorByUrl.has(href)) anchorByUrl.set(href, []);
      anchorByUrl.get(href).push(a);
      if (anchorByUrl.size >= 40) break;
    } catch (_) {}
  }
  if (anchorByUrl.size === 0) return;

  chrome.runtime.sendMessage({ type: "SCAN_BATCH", urls: Array.from(anchorByUrl.keys()) }, (resp) => {
    const results = (resp && resp.results) || [];
    for (const v of results) {
      if (!v || !v.url || v.decision === "allow") continue;
      const anchors = anchorByUrl.get(v.url) || [];
      const isBlock = v.decision === "block";
      for (const a of anchors) {
        a.style.outline = isBlock ? "2px solid #dc2626" : "2px dashed #f59e0b";
        a.style.backgroundColor = isBlock ? "rgba(220, 38, 38, 0.10)" : "rgba(245, 158, 11, 0.10)";
        a.title = `SentinelX ${v.decision.toUpperCase()} (${v.label}, ${Math.round((v.risk_score || 0) * 100)}% risk): ${(v.reasons && v.reasons[0]) || "Suspicious link"}`;
      }
    }
  });
}

// Guard credential/payment forms submitting to suspicious external or unencrypted destinations
document.addEventListener(
  "submit",
  (event) => {
    const form = event.target;
    if (!form || form.tagName !== "FORM") return;
    if (form.dataset.sentinelxApproved === "1") return;

    const hasSensitiveInput = Boolean(
      form.querySelector(
        'input[type="password"], input[autocomplete*="cc-"], input[autocomplete="one-time-code"], ' +
        'input[name*="pass" i], input[name*="otp" i], input[name*="card" i], input[name*="cvv" i]'
      )
    );
    if (!hasSensitiveInput) return;

    let actionUrl = "";
    try {
      actionUrl = new URL(form.getAttribute("action") || window.location.href, window.location.href).href;
    } catch (_) {
      return;
    }
    if (!/^https?:\/\//i.test(actionUrl)) return;

    let isCrossOrigin = false;
    let isInsecureHttp = false;
    try {
      const target = new URL(actionUrl);
      isCrossOrigin = target.hostname.toLowerCase() !== window.location.hostname.toLowerCase();
      isInsecureHttp = target.protocol === "http:" && target.hostname !== "localhost" && target.hostname !== "127.0.0.1";
    } catch (_) {}

    if (!isCrossOrigin && !isInsecureHttp) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    chrome.runtime.sendMessage({ type: "SCAN_URL", url: actionUrl, source: "credential_form" }, (resp) => {
      const v = resp && resp.verdict;
      if (v && (v.decision === "block" || v.decision === "warn")) {
        chrome.runtime.sendMessage({
          type: "UNAUTHORIZED_BG_ACTIVITY",
          activityType: "credential_harvest",
          url: actionUrl,
          pageUrl: window.location.href,
          details: { crossOrigin: isCrossOrigin, insecureHttp: isInsecureHttp, label: v.label, risk_score: v.risk_score },
          message: `Blocked sensitive form submission to ${v.label} URL: ${actionUrl.slice(0, 100)}`
        });
        showUnauthorizedBanner(`Blocked credential submission to ${v.label} destination`, actionUrl);
      } else {
        form.dataset.sentinelxApproved = "1";
        form.submit();
      }
    });
  },
  true
);

// Guard against clipboard hijacking ("ClickFix" scam technique injecting shell/installer commands)
const CLIPBOARD_CMD_RE = /(powershell(\.exe)?\s+.*(-enc|-e\b|iex|downloadstring|irm\b|hidden|bypass)|mshta(\.exe)?\s+https?:|cmd(\.exe)?\s+\/c\s+|certutil\s+.*-urlcache|curl\s+https?:\/\/[^\s]+\s*\|\s*(sh|bash|iex))/i;
document.addEventListener(
  "copy",
  (event) => {
    try {
      const copied = (event.clipboardData && event.clipboardData.getData("text/plain")) || (window.getSelection && window.getSelection().toString()) || "";
      if (copied && CLIPBOARD_CMD_RE.test(copied)) {
        event.preventDefault();
        if (event.clipboardData) event.clipboardData.setData("text/plain", "");
        chrome.runtime.sendMessage({
          type: "UNAUTHORIZED_BG_ACTIVITY",
          activityType: "clipboard_hijack",
          url: window.location.href,
          pageUrl: window.location.href,
          details: { snippet: copied.slice(0, 140) },
          message: `Blocked suspicious command copied to clipboard from ${window.location.hostname}`
        });
        showUnauthorizedBanner("Blocked malicious command copied to clipboard (ClickFix protection)", window.location.href);
      }
    } catch (_) {}
  },
  true
);

// Watch for hidden iframes or silent meta-refresh redirects injected in the background without user permission
function inspectBackgroundElement(node) {
  if (!node || node.nodeType !== 1) return;
  const tag = node.tagName;

  if (tag === "IFRAME" && node.src && /^https?:\/\//i.test(node.src)) {
    const style = window.getComputedStyle(node);
    const hidden =
      style.display === "none" ||
      style.visibility === "hidden" ||
      parseFloat(style.opacity || "1") === 0 ||
      node.offsetWidth <= 2 ||
      node.offsetHeight <= 2;
    if (hidden) {
      const targetSrc = node.src;
      chrome.runtime.sendMessage({ type: "SCAN_URL", url: targetSrc, source: "hidden_iframe" }, (resp) => {
        const v = resp && resp.verdict;
        if (v && (v.decision === "block" || v.decision === "warn")) {
          node.remove();
          chrome.runtime.sendMessage({
            type: "UNAUTHORIZED_BG_ACTIVITY",
            activityType: "hidden_iframe",
            url: targetSrc,
            pageUrl: window.location.href,
            message: `Removed hidden background iframe accessing ${v.label} link without your intimation: ${targetSrc.slice(0, 100)}`
          });
          showUnauthorizedBanner(`Hidden iframe (${v.label}) removed`, targetSrc);
        }
      });
    }
  } else if ((tag === "OBJECT" || tag === "EMBED") && (node.data || node.src)) {
    const targetSrc = node.data || node.src;
    if (/^https?:\/\//i.test(targetSrc)) {
      const style = window.getComputedStyle(node);
      const hidden =
        style.display === "none" ||
        style.visibility === "hidden" ||
        parseFloat(style.opacity || "1") === 0 ||
        node.offsetWidth <= 2 ||
        node.offsetHeight <= 2;
      if (hidden) {
        chrome.runtime.sendMessage({ type: "SCAN_URL", url: targetSrc, source: "hidden_embed" }, (resp) => {
          const v = resp && resp.verdict;
          if (v && (v.decision === "block" || v.decision === "warn")) {
            node.remove();
            chrome.runtime.sendMessage({
              type: "UNAUTHORIZED_BG_ACTIVITY",
              activityType: "hidden_embed",
              url: targetSrc,
              pageUrl: window.location.href,
              message: `Removed hidden ${tag.toLowerCase()} accessing ${v.label} link without your permission: ${targetSrc.slice(0, 100)}`
            });
            showUnauthorizedBanner(`Hidden ${tag.toLowerCase()} (${v.label}) removed`, targetSrc);
          }
        });
      }
    }
  } else if (tag === "META" && (node.getAttribute("http-equiv") || "").toLowerCase() === "refresh") {
    const content = node.getAttribute("content") || "";
    const m = content.match(/url\s*=\s*['"]?([^'">\s]+)/i);
    if (m && m[1] && /^https?:\/\//i.test(m[1])) {
      const targetUrl = m[1];
      chrome.runtime.sendMessage({ type: "SCAN_URL", url: targetUrl, source: "background_redirect" }, (resp) => {
        const v = resp && resp.verdict;
        if (v && v.decision === "block") {
          node.remove();
          window.stop();
          chrome.runtime.sendMessage({
            type: "UNAUTHORIZED_BG_ACTIVITY",
            activityType: "background_redirect",
            url: targetUrl,
            pageUrl: window.location.href,
            message: `Stopped silent auto-redirect to ${v.label} URL without your permission: ${targetUrl.slice(0, 100)}`
          });
          showUnauthorizedBanner(`Silent auto-redirect (${v.label}) stopped`, targetUrl);
        }
      });
    }
  }
}

const bgObserver = new MutationObserver((mutations) => {
  for (const m of mutations) {
    for (const node of m.addedNodes) {
      inspectBackgroundElement(node);
    }
  }
});

if (document.documentElement) {
  bgObserver.observe(document.documentElement, { childList: true, subtree: true });
}
function runInitialDomChecks() {
  flagDeceptiveLinks();
  scanPageLinks();
  for (const el of document.querySelectorAll("iframe[src], object[data], embed[src], meta[http-equiv='refresh'], meta[http-equiv='Refresh']")) {
    inspectBackgroundElement(el);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", runInitialDomChecks, { once: true });
} else {
  runInitialDomChecks();
}
