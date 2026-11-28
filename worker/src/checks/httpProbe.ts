// ============================================================
// checks/httpProbe.ts – HTTP headers & HTML passive scan
// ============================================================

import type { HttpProbeResult } from "../types.js";

const MAX_BODY_BYTES = 1_500_000; // 1.5 MB cap

const DESKTOP_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

// Legal text markers for mail-drop extraction
const LEGAL_MARKERS = [
  /©/,
  /\bLLC\b/i,
  /\bInc\.\b/i,
  /\bLtd\.\b/i,
  /\bregistered office\b/i,
  /\boperated by\b/i,
];

function extractLegalSnippets(html: string): string[] {
  const snippets: string[] = [];
  for (const re of LEGAL_MARKERS) {
    let match: RegExpExecArray | null;
    const globalRe = new RegExp(re.source, "gi");
    while ((match = globalRe.exec(html)) !== null) {
      const start = Math.max(0, match.index - 100);
      const end = Math.min(html.length, match.index + 200);
      const snippet = html.slice(start, end).replace(/\s+/g, " ").trim();
      snippets.push(snippet);
      if (snippets.length >= 20) return snippets; // cap at 20
    }
  }
  return snippets;
}

export async function checkHttpProbe(
  cleanUrl: string
): Promise<HttpProbeResult> {
  const FAIL: HttpProbeResult = {
    status: null,
    finalUrl: null,
    server: null,
    cfRay: null,
    isNativeShopify: false,
    spoofedShopifyBadges: false,
    hasAdDisclaimerBoilerplate: false,
    extractedLegalText: [],
  };

  try {
    const resp = await fetch(cleanUrl, {
      method: "GET",
      redirect: "follow",
      signal: AbortSignal.timeout(4000),
      headers: {
        "User-Agent": DESKTOP_UA,
        Accept:
          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
      },
    });

    const headers = resp.headers;
    const server = headers.get("server");
    const cfRay = headers.get("cf-ray");
    const xShopId = headers.get("x-shopid");
    const status = resp.status;
    const finalUrl = resp.url;

    // Read body with byte cap
    const reader = resp.body?.getReader();
    let html = "";
    if (reader) {
      let bytesRead = 0;
      const decoder = new TextDecoder();
      while (bytesRead < MAX_BODY_BYTES) {
        const { done, value } = await reader.read();
        if (done) break;
        bytesRead += value.byteLength;
        html += decoder.decode(value, { stream: true });
        if (bytesRead >= MAX_BODY_BYTES) {
          reader.cancel();
          break;
        }
      }
    }

    // Native Shopify detection
    const isNativeShopify =
      xShopId !== null ||
      /\.myshopify\.com/i.test(html) ||
      headers.get("x-shopify-stage") !== null;

    // Spoofed Shopify: CDN checkout assets on non-Shopify host
    const spoofedShopifyBadges =
      !isNativeShopify &&
      /cdn\.shopify\.com\/shopifycloud\/checkout-web\/assets\//i.test(html);

    // Ad disclaimer boilerplate
    const hasAdDisclaimerBoilerplate =
      /not part of the facebook/i.test(html) ||
      /not affiliated with/i.test(html) ||
      /bytedance\s*ltd/i.test(html) ||
      /meta platforms,\s*inc/i.test(html) ||
      /this site is not endorsed by/i.test(html) ||
      /this product is not from/i.test(html);

    const extractedLegalText = extractLegalSnippets(html);

    return {
      status,
      finalUrl,
      server,
      cfRay,
      isNativeShopify,
      spoofedShopifyBadges,
      hasAdDisclaimerBoilerplate,
      extractedLegalText,
    };
  } catch {
    return FAIL;
  }
}
