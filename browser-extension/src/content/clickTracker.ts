/**
 * MV3 Content Script (Person 5 Area A):
 * - Detects real user clicks on <a> hyperlinks.
 * - Observes external application/protocol launches (ms-msdt:, file:, intent:, tel:, mailto:, etc.).
 * - Never captures form inputs, passwords, cookies, or URL query strings.
 */

declare const chrome: any;

const STANDARD_WEB_PROTOCOLS = new Set(["http:", "https:"]);

function sanitizeDomainOnly(rawHref: string): { protocol: string; domain: string; isExternalProtocol: boolean } {
  try {
    const parsed = new URL(rawHref, window.location.href);
    const protocol = parsed.protocol.toLowerCase();
    const isExternalProtocol = !STANDARD_WEB_PROTOCOLS.has(protocol);
    return {
      protocol,
      domain: parsed.hostname ? parsed.hostname.toLowerCase() : protocol.replace(/:$/, ""),
      isExternalProtocol
    };
  } catch {
    return { protocol: "unknown:", domain: "unknown", isExternalProtocol: false };
  }
}

document.addEventListener(
  "click",
  (event: MouseEvent) => {
    const target = event.target as HTMLElement | null;
    const anchor = target?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!anchor) return;

    const rawHref = anchor.getAttribute("href");
    if (!rawHref || rawHref.startsWith("#") || rawHref.startsWith("javascript:")) return;

    const info = sanitizeDomainOnly(rawHref);
    const sourceDomain = window.location.hostname.toLowerCase();

    if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({
        type: info.isExternalProtocol ? "TELEMETRY_PROTOCOL_LAUNCH" : "TELEMETRY_LINK_CLICK",
        payload: {
          sourceDomain,
          domain: info.domain,
          protocol: info.protocol,
          isExternalProtocol: info.isExternalProtocol,
          timestampUtc: new Date().toISOString()
        }
      });
    }
  },
  true
);
