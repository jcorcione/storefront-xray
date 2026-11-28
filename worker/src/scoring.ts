// ============================================================
// scoring.ts – Deterministic 0-100 risk scoring engine
// ============================================================

import type {
  DnsResult,
  RdapResult,
  HttpProbeResult,
  MaildropResult,
  ScoreResult,
  Finding,
  RiskTier,
} from "./types.js";

interface ScoreInputs {
  dns: DnsResult | null;
  rdap: RdapResult | null;
  http: HttpProbeResult | null;
  maildrop: MaildropResult | null;
  hasPaidAdTelemetry: boolean;
  burnerSocialHandle: boolean;
}

function clamp(n: number, min: number, max: number): number {
  return Math.min(Math.max(n, min), max);
}

function tierLabel(tier: RiskTier): string {
  switch (tier) {
    case "LOW_RISK":
      return "Low Risk";
    case "CAUTION":
      return "Caution — Verify Before Buying";
    case "HIGH_RISK":
      return "High Risk — Multiple Burner Signals";
    case "CRITICAL_RISK":
      return "Critical Risk — Do Not Transact";
  }
}

function classifyTier(score: number): RiskTier {
  if (score <= 24) return "LOW_RISK";
  if (score <= 49) return "CAUTION";
  if (score <= 74) return "HIGH_RISK";
  return "CRITICAL_RISK";
}

export function computeScore(inputs: ScoreInputs): ScoreResult {
  const findings: Finding[] = [];
  let total = 0;

  function add(f: Finding): void {
    findings.push(f);
    total += f.points;
  }

  // ── Domain signals ──────────────────────────────────────────
  if (inputs.rdap?.available) {
    const age = inputs.rdap.domainAgeDays;
    const term = inputs.rdap.registrationTermDays;

    if (age !== null && age < 30) {
      add({
        id: "domain_age_critical",
        category: "domain",
        severity: "critical",
        points: 30,
        title: "Domain registered < 30 days ago",
        detail: `Domain is only ${age} day${age === 1 ? "" : "s"} old — a hallmark of burner storefronts spun up for ad campaign drops.`,
      });
    } else if (age !== null && age < 90) {
      add({
        id: "domain_age_high",
        category: "domain",
        severity: "high",
        points: 15,
        title: "Domain registered < 90 days ago",
        detail: `Domain is ${age} days old. Legitimate stores typically operate for months before heavy ad spend.`,
      });
    }

    if (
      term !== null &&
      term <= 370 &&
      age !== null &&
      age < 90
    ) {
      add({
        id: "domain_short_term",
        category: "domain",
        severity: "medium",
        points: 5,
        title: "1-year registration term on a new domain",
        detail:
          "Short registration term combined with a new domain suggests minimal long-term commitment.",
      });
    }
  }

  // ── Infrastructure signals ──────────────────────────────────
  if (inputs.dns) {
    const dns = inputs.dns;

    // Mature domain (RDAP confirms >= 365 days): enterprises commonly route mail from
    // subdomains and omit apex MX/SPF records. Apply reduced penalties only when
    // RDAP is available and confirms the domain is at least a year old.
    const isMatureDomain =
      inputs.rdap?.available === true &&
      inputs.rdap.domainAgeDays !== null &&
      inputs.rdap.domainAgeDays >= 365;

    if (!dns.hasMx) {
      if (isMatureDomain) {
        add({
          id: "infra_no_mx",
          category: "infrastructure",
          severity: "low",
          points: 5,
          title: "No apex MX records (mature domain)",
          detail:
            "No MX records on the apex domain. For this established domain (≥ 1 year old) this is consistent with enterprise subdomain-based mail routing rather than a burner storefront.",
        });
      } else {
        add({
          id: "infra_no_mx",
          category: "infrastructure",
          severity: "critical",
          points: 20,
          title: "No email (MX) records found",
          detail:
            "No MX records means this domain cannot receive email. Legitimate businesses need email for order confirmations, receipts, and support.",
        });
      }
    }

    if (!dns.hasSpf && !dns.hasDmarc) {
      if (!isMatureDomain) {
        add({
          id: "infra_no_email_auth",
          category: "infrastructure",
          severity: "medium",
          points: 10,
          title: "Missing SPF and DMARC records",
          detail:
            "No email authentication records. Burner storefronts rarely configure email infrastructure.",
        });
      }
      // Mature domains: omit this penalty — large enterprises often configure
      // SPF/DMARC only on their mail-sending subdomains, not the apex.
    }

    if (dns.wwwNxdomain) {
      add({
        id: "infra_www_nxdomain",
        category: "infrastructure",
        severity: "medium",
        points: 10,
        title: "www subdomain does not exist (NXDOMAIN)",
        detail:
          "The www. variant of this domain returns NXDOMAIN, suggesting minimal DNS setup.",
      });
    }

    if (
      dns.lowTtl &&
      dns.paasProvider !== null &&
      ["render", "vercel", "netlify"].includes(dns.paasProvider)
    ) {
      add({
        id: "infra_low_ttl_paas",
        category: "infrastructure",
        severity: "low",
        points: 5,
        title: `Low DNS TTL on ${dns.paasProvider} ingress IP`,
        detail: `Apex A record TTL ≤ 300 seconds pointing to ${dns.paasProvider}. Rapid teardown pattern observed on throwaway storefronts.`,
      });
    }
  }

  // ── Storefront signals ──────────────────────────────────────
  if (inputs.http) {
    const http = inputs.http;

    if (http.spoofedShopifyBadges) {
      add({
        id: "storefront_shopify_spoof",
        category: "storefront",
        severity: "critical",
        points: 25,
        title: "Hotlinked Shopify checkout badges on non-Shopify host",
        detail:
          "This site hotlinks Shopify CDN payment/checkout imagery to impersonate a trusted platform while operating outside Shopify's fraud controls.",
      });
    }

    if (http.hasAdDisclaimerBoilerplate) {
      add({
        id: "storefront_ad_disclaimer",
        category: "storefront",
        severity: "medium",
        points: 10,
        title: "Paid-ad disclaimer boilerplate detected",
        detail:
          'Page contains standard affiliate/ad disclaimer language (e.g., "not affiliated with Meta/TikTok"). Common on drop-ship landing pages.',
      });
    }
  }

  // ── Entity & Ad signals ─────────────────────────────────────
  if (inputs.maildrop?.matched) {
    add({
      id: "entity_maildrop",
      category: "entity",
      severity: "high",
      points: 20,
      title: `Known mail-drop address: ${inputs.maildrop.matchedLabel}`,
      detail: `Legal/footer text matches a known registered-agent or virtual mail-drop hub: "${inputs.maildrop.matchedAddress}". Commonly used to conceal operator identity.`,
    });
  }

  if (inputs.hasPaidAdTelemetry) {
    add({
      id: "entity_paid_ad_click_id",
      category: "entity",
      severity: "low",
      points: 5,
      title: "Paid-ad click-ID telemetry in URL",
      detail:
        "URL contains ttclid or fbclid — the visitor arrived via a paid TikTok or Meta ad. Not suspicious alone, but elevates risk when combined with other signals.",
    });
  }

  if (inputs.burnerSocialHandle) {
    add({
      id: "entity_burner_handle",
      category: "entity",
      severity: "high",
      points: 15,
      title: "Auto-generated burner social handle in ad URL",
      detail:
        'The ad URL contains an auto-generated handle (e.g., @user8f4a2c...) — a pattern used by throwaway TikTok/Facebook ad accounts.',
    });
  }

  const score = clamp(total, 0, 100);
  const tier = classifyTier(score);

  return {
    score,
    tier,
    tierLabel: tierLabel(tier),
    findings,
  };
}
