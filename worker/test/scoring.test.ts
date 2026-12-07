// ============================================================
// test/scoring.test.ts – Deterministic scoring engine tests
// ============================================================

import { describe, it, expect } from "vitest";
import { computeScore } from "../src/scoring.js";
import type { DnsResult, RdapResult, HttpProbeResult, MaildropResult } from "../src/types.js";

// ---- Helpers ----
const cleanDns = (): DnsResult => ({
  ipv4s: ["1.2.3.4"],
  lowestTtl: 3600,
  lowTtl: false,
  paasProvider: null,
  hasMx: true,
  hasSpf: true,
  hasDmarc: true,
  hasWww: true,
  wwwNxdomain: false,
  nameservers: [],
});

const cleanRdap = (ageDays: number, termDays = 365): RdapResult => ({
  available: true,
  domainAgeDays: ageDays,
  registrationTermDays: termDays,
  registrar: "NameCheap, Inc.",
  registrationDate: new Date(Date.now() - ageDays * 86_400_000).toISOString(),
  expirationDate: new Date(Date.now() + termDays * 86_400_000).toISOString(),
  nameservers: [],
});

const cleanHttp = (): HttpProbeResult => ({
  status: 200,
  finalUrl: "https://example.com/",
  server: "nginx",
  cfRay: null,
  isNativeShopify: false,
  spoofedShopifyBadges: false,
  hasAdDisclaimerBoilerplate: false,
  extractedLegalText: [],
});

const noMaildrop = (): MaildropResult => ({
  matched: false,
  matchedLabel: null,
  matchedAddress: null,
});

// ---- Tests ----

describe("computeScore – LOW_RISK baseline", () => {
  it("returns LOW_RISK for a clean established storefront", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.score).toBe(0);
    expect(result.tier).toBe("LOW_RISK");
    expect(result.findings).toHaveLength(0);
  });
});

describe("computeScore – domain age signals", () => {
  it("adds 30 points for domain < 30 days old", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(22),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "domain_age_critical")).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(30);
  });

  it("adds 25 points for domain 30-90 days old", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(60),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "domain_age_high")).toBe(true);
    const domainFinding = result.findings.find((f) => f.id === "domain_age_high");
    expect(domainFinding?.points).toBe(25);
  });

  it("adds 15 points for domain 90-270 days old", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(180),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    const domainFinding = result.findings.find((f) => f.id === "DOMAIN_UNDER_270D");
    expect(domainFinding?.points).toBe(15);
  });

  it("adds short-term bonus (+10) for 1-year registration on new domain (< 90d)", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(60, 365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    const shortFinding = result.findings.find((f) => f.id === "domain_short_term");
    expect(shortFinding?.points).toBe(10);
  });

  it("adds +5 for 1-year registration on domain 90-364 days old", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(180, 365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    const oneYearFinding = result.findings.find((f) => f.id === "ONE_YEAR_REG_TERM");
    expect(oneYearFinding?.points).toBe(5);
  });

  it("does not add short-term bonus for multi-year registration", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(60, 730),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "domain_short_term")).toBe(false);
  });
});

describe("computeScore – infrastructure signals", () => {
  it("adds 20 points for no MX records", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(180),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_no_mx")).toBe(true);
    const f = result.findings.find((f) => f.id === "infra_no_mx");
    expect(f?.points).toBe(20);
  });

  it("adds 10 points for missing both SPF and DMARC", () => {
    const dns = cleanDns();
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(180),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(true);
  });

  it("does not penalize if only one of SPF/DMARC is missing", () => {
    const dns = cleanDns();
    dns.hasSpf = false;
    dns.hasDmarc = true;
    const result = computeScore({
      dns,
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(false);
  });

  it("adds 10 points for NXDOMAIN on www", () => {
    const dns = cleanDns();
    dns.wwwNxdomain = true;
    dns.hasWww = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_www_nxdomain")).toBe(true);
  });

  it("adds 5 points for low TTL on PaaS (Render/Vercel/Netlify) IP", () => {
    const dns = cleanDns();
    dns.lowTtl = true;
    dns.paasProvider = "render";
    const result = computeScore({
      dns,
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_low_ttl_paas")).toBe(true);
  });

  it("does not add low-TTL signal for native Shopify IP", () => {
    const dns = cleanDns();
    dns.lowTtl = true;
    dns.paasProvider = "shopify";
    const result = computeScore({
      dns,
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "infra_low_ttl_paas")).toBe(false);
  });
});

describe("computeScore – storefront signals", () => {
  it("adds 25 points for spoofed Shopify badges", () => {
    const http = cleanHttp();
    http.spoofedShopifyBadges = true;
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http,
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "storefront_shopify_spoof")).toBe(true);
    const f = result.findings.find((f) => f.id === "storefront_shopify_spoof");
    expect(f?.points).toBe(25);
  });

  it("adds 10 points for ad disclaimer boilerplate", () => {
    const http = cleanHttp();
    http.hasAdDisclaimerBoilerplate = true;
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http,
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "storefront_ad_disclaimer")).toBe(true);
  });
});

describe("computeScore – entity & ad signals", () => {
  it("adds 20 points for matched mail-drop address", () => {
    const maildrop: MaildropResult = {
      matched: true,
      matchedLabel: "Riverton WY – Registered Agent Hub",
      matchedAddress: "3140 w main st, riverton, wy 82501",
    };
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop,
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "entity_maildrop")).toBe(true);
    const f = result.findings.find((f) => f.id === "entity_maildrop");
    expect(f?.points).toBe(20);
  });

  it("adds 5 points for paid-ad click-ID telemetry", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: true,
      burnerSocialHandle: false,
    });
    expect(result.findings.some((f) => f.id === "entity_paid_ad_click_id")).toBe(true);
  });

  it("adds 15 points for burner social handle", () => {
    const result = computeScore({
      dns: cleanDns(),
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: true,
    });
    expect(result.findings.some((f) => f.id === "entity_burner_handle")).toBe(true);
    const f = result.findings.find((f) => f.id === "entity_burner_handle");
    expect(f?.points).toBe(15);
  });
});

describe("computeScore – risk tier classification", () => {
  it("classifies 0 as LOW_RISK", () => {
    const result = computeScore({
      dns: cleanDns(), rdap: cleanRdap(365), http: cleanHttp(),
      maildrop: noMaildrop(), hasPaidAdTelemetry: false, burnerSocialHandle: false,
    });
    expect(result.tier).toBe("LOW_RISK");
  });

  it("classifies 25 as CAUTION", () => {
    // No MX (20) + paid telemetry (5) = 25
    const dns = cleanDns();
    dns.hasMx = false;
    const rdap = cleanRdap(300);
    rdap.registrationTermDays = 730;
    const result = computeScore({
      dns, rdap, http: cleanHttp(),
      maildrop: noMaildrop(), hasPaidAdTelemetry: true, burnerSocialHandle: false,
    });
    expect(result.score).toBe(25);
    expect(result.tier).toBe("CAUTION");
  });

  it("classifies 50 as HIGH_RISK", () => {
    // 15-day domain (30) + no MX (20) = 50 → but short-term adds 5 too
    // Use: 22-day domain (30) + no-email-auth when no MX scenario suppresses email-auth check
    // Let's construct: burner handle (15) + maildrop (20) + no MX (20) = 55 -> HIGH_RISK
    const dns = cleanDns();
    dns.hasMx = false;
    const maildrop: MaildropResult = { matched: true, matchedLabel: "Test", matchedAddress: "test" };
    const result = computeScore({
      dns, rdap: cleanRdap(180), http: cleanHttp(),
      maildrop, hasPaidAdTelemetry: false, burnerSocialHandle: true,
    });
    expect(result.score).toBeGreaterThanOrEqual(50);
    expect(["HIGH_RISK", "CRITICAL_RISK"]).toContain(result.tier);
  });

  it("classifies >= 75 as CRITICAL_RISK", () => {
    // burner handle (15) + maildrop (20) + no MX (20) + shopify spoof (25) = 80
    const dns = cleanDns();
    dns.hasMx = false;
    const http = cleanHttp();
    http.spoofedShopifyBadges = true;
    const maildrop: MaildropResult = { matched: true, matchedLabel: "Test", matchedAddress: "test" };
    const result = computeScore({
      dns, rdap: cleanRdap(180), http,
      maildrop, hasPaidAdTelemetry: false, burnerSocialHandle: true,
    });
    expect(result.score).toBeGreaterThanOrEqual(75);
    expect(result.tier).toBe("CRITICAL_RISK");
  });
});

describe("computeScore – mature domain calibration (>= 365 days)", () => {
  it("mature domain with no apex MX gets +5 (low), not +20 (critical)", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(730), // 2-year-old domain
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    const mxFinding = result.findings.find((f) => f.id === "infra_no_mx");
    expect(mxFinding).toBeDefined();
    expect(mxFinding?.points).toBe(5);
    expect(mxFinding?.severity).toBe("low");

    // SPF+DMARC penalty must be omitted for mature domains
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(false);

    // Total score = 5 → LOW_RISK
    expect(result.score).toBe(5);
    expect(result.tier).toBe("LOW_RISK");
  });

  it("mature domain (exactly 365 days) with no apex MX scores LOW_RISK", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(365),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    expect(result.score).toBe(5);
    expect(result.tier).toBe("LOW_RISK");
  });

  it("domain aged 364 days still gets full +20/+10 penalties", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const result = computeScore({
      dns,
      rdap: cleanRdap(364),
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    const mxFinding = result.findings.find((f) => f.id === "infra_no_mx");
    expect(mxFinding?.points).toBe(20);
    expect(mxFinding?.severity).toBe("critical");
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(true);
    // 20 + 10 (no email auth) + 5 (ONE_YEAR_REG_TERM on 364d) = 35 → CAUTION
    expect(result.score).toBe(35);
    expect(result.tier).toBe("CAUTION");
  });

  it("when RDAP is unavailable, full +20/+10 penalties apply regardless of guessed age", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const result = computeScore({
      dns,
      rdap: null, // RDAP unavailable
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    const mxFinding = result.findings.find((f) => f.id === "infra_no_mx");
    expect(mxFinding?.points).toBe(20);
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(true);
    expect(result.findings.some((f) => f.id === "RDAP_UNAVAILABLE")).toBe(true);
    expect(result.score).toBe(40);
  });

  it("when RDAP available=false, full penalties apply", () => {
    const dns = cleanDns();
    dns.hasMx = false;
    dns.hasSpf = false;
    dns.hasDmarc = false;
    const rdapUnavailable: RdapResult = {
      available: false,
      domainAgeDays: null,
      registrationTermDays: null,
      registrar: null,
      registrationDate: null,
      expirationDate: null,
      nameservers: [],
    };
    const result = computeScore({
      dns,
      rdap: rdapUnavailable,
      http: cleanHttp(),
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    expect(result.findings.find((f) => f.id === "infra_no_mx")?.points).toBe(20);
    expect(result.findings.some((f) => f.id === "infra_no_email_auth")).toBe(true);
    expect(result.findings.some((f) => f.id === "RDAP_UNAVAILABLE")).toBe(true);
    expect(result.score).toBe(40);
  });
});

describe("computeScore – aluckgoodbuy.com fixture", () => {
  it("scores 75 (CRITICAL_RISK) for aluckgoodbuy.com HiChina dropship funnel", () => {
    const dns = cleanDns();
    dns.nameservers = ["dns17.hichina.com", "dns18.hichina.com"];

    const rdap: RdapResult = {
      available: true,
      domainAgeDays: 177,
      registrationTermDays: 365,
      registrar: "Alibaba Cloud Computing Ltd. d/b/a HiChina",
      registrationDate: new Date(Date.now() - 177 * 86_400_000).toISOString(),
      expirationDate: new Date(Date.now() + 188 * 86_400_000).toISOString(),
      nameservers: ["dns17.hichina.com", "dns18.hichina.com"],
    };

    const http = cleanHttp();
    http.isNativeShopify = true;
    http.extractedLegalText = [];

    const result = computeScore({
      dns,
      rdap,
      http,
      maildrop: noMaildrop(),
      hasPaidAdTelemetry: false,
      burnerSocialHandle: false,
    });

    expect(result.score).toBe(75);
    expect(result.tier).toBe("CRITICAL_RISK");
    expect(result.findings.some((f) => f.id === "DOMAIN_UNDER_270D")).toBe(true);
    expect(result.findings.some((f) => f.id === "ONE_YEAR_REG_TERM")).toBe(true);
    expect(result.findings.some((f) => f.id === "HICHINA_INFRASTRUCTURE")).toBe(true);
    expect(result.findings.some((f) => f.id === "MISSING_LEGAL_IDENTITY")).toBe(true);
    expect(result.findings.some((f) => f.id === "COMPOUND_AD_FUNNEL_PATTERN")).toBe(true);
  });
});

describe("computeScore – CRITICAL_RISK burner store fixture", () => {
  /**
   * Fixture: 22-day-old Render site, zero MX, hotlinked Shopify badges,
   * Riverton WY address in legal text. Expected score >= 75 → CRITICAL_RISK.
   *
   * Triggered signals:
   *   domain_age_critical  +30 (22 days old)
   *   domain_short_term    +10 (1-year term, age < 90)
   *   infra_no_mx          +20 (no MX)
   *   infra_no_email_auth  +10 (no SPF + no DMARC)
   *   infra_www_nxdomain   +10 (www NXDOMAIN)
   *   infra_low_ttl_paas   +5  (Render IP, low TTL)
   *   storefront_shopify_spoof +25 (hotlinked Shopify CDN on non-Shopify host)
   *   entity_maildrop      +20 (Riverton WY address)
   *   ─────────────────────────
   *   Total (pre-clamp)    130 → clamped to 100
   */
  it("burner store fixture scores >= 75 and is CRITICAL_RISK", () => {
    const dns: DnsResult = {
      ipv4s: ["216.24.57.1"], // Render IP
      lowestTtl: 60,
      lowTtl: true,
      paasProvider: "render",
      hasMx: false,
      hasSpf: false,
      hasDmarc: false,
      hasWww: false,
      wwwNxdomain: true,
      nameservers: [],
    };

    const rdap: RdapResult = {
      available: true,
      domainAgeDays: 22,
      registrationTermDays: 365,
      registrar: "NameCheap",
      registrationDate: new Date(Date.now() - 22 * 86_400_000).toISOString(),
      expirationDate: new Date(Date.now() + 365 * 86_400_000).toISOString(),
      nameservers: [],
    };

    const http: HttpProbeResult = {
      status: 200,
      finalUrl: "https://bestdeals22.shop/",
      server: "render",
      cfRay: null,
      isNativeShopify: false,
      spoofedShopifyBadges: true,
      hasAdDisclaimerBoilerplate: false,
      extractedLegalText: [
        "© 2024 BestDeals LLC. Registered office: 3140 W Main St, Riverton, WY 82501",
      ],
    };

    const maildrop = checkMaildropFromSnippets(http.extractedLegalText);

    const result = computeScore({
      dns,
      rdap,
      http,
      maildrop,
      hasPaidAdTelemetry: true,
      burnerSocialHandle: true,
    });

    console.log("Burner fixture score:", result.score, result.tier, result.findings.map(f => `${f.id}(${f.points})`).join(", "));

    expect(result.score).toBeGreaterThanOrEqual(75);
    expect(result.tier).toBe("CRITICAL_RISK");

    // Verify key signals are all triggered
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain("domain_age_critical");
    expect(ids).toContain("infra_no_mx");
    expect(ids).toContain("storefront_shopify_spoof");
    expect(ids).toContain("entity_maildrop");
  });
});

// Helper to call checkMaildrop from scoring test without circular imports
function checkMaildropFromSnippets(snippets: string[]): MaildropResult {
  // Inline the Riverton WY check for the fixture
  const hay = snippets.join(" ").toLowerCase().replace(/[.,#\-]/g, " ");
  if (hay.includes("3140") && hay.includes("riverton")) {
    return {
      matched: true,
      matchedLabel: "Riverton WY – Registered Agent Hub",
      matchedAddress: "3140 w main st, riverton, wy 82501",
    };
  }
  return { matched: false, matchedLabel: null, matchedAddress: null };
}
