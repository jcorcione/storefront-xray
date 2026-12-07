// ============================================================
// checks/dns.ts – Cloudflare DoH passive DNS checks
// ============================================================

import type { DnsResult } from "../types.js";

const DOH_BASE = "https://cloudflare-dns.com/dns-query";

// Known PaaS ingress IPs
const PAAS_IPS: Record<string, string> = {
  "216.24.57.1": "render",
  "76.76.21.21": "vercel",
  "75.2.60.5": "netlify",
  "23.227.38.65": "shopify",
};

interface DohResponse {
  Status: number;
  Answer?: Array<{ type: number; TTL: number; data: string }>;
}

async function dohQuery(
  name: string,
  type: string
): Promise<DohResponse> {
  const url = `${DOH_BASE}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const resp = await fetch(url, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(4000),
  });
  if (!resp.ok) {
    return { Status: 2 }; // SERVFAIL
  }
  return (await resp.json()) as DohResponse;
}

export async function checkDns(apex: string): Promise<DnsResult> {
  const [aRes, mxRes, txtRes, dmarcRes, wwwRes, nsRes] = await Promise.allSettled([
    dohQuery(apex, "A"),
    dohQuery(apex, "MX"),
    dohQuery(apex, "TXT"),
    dohQuery(`_dmarc.${apex}`, "TXT"),
    dohQuery(`www.${apex}`, "A"),
    dohQuery(apex, "NS"),
  ]);

  // ---- Apex A ----
  const ipv4s: string[] = [];
  let lowestTtl: number | null = null;
  let lowTtl = false;
  let paasProvider: string | null = null;

  if (aRes.status === "fulfilled") {
    const data = aRes.value;
    if (data.Answer) {
      for (const rec of data.Answer) {
        if (rec.type === 1) {
          // A record
          ipv4s.push(rec.data);
          if (lowestTtl === null || rec.TTL < lowestTtl) {
            lowestTtl = rec.TTL;
          }
          if (PAAS_IPS[rec.data]) {
            paasProvider = PAAS_IPS[rec.data];
          }
        }
      }
      if (lowestTtl !== null && lowestTtl <= 300) {
        lowTtl = true;
      }
    }
  }

  // ---- MX ----
  let hasMx = false;
  if (mxRes.status === "fulfilled" && mxRes.value.Answer?.length) {
    hasMx = true;
  }

  // ---- TXT / SPF ----
  let hasSpf = false;
  if (txtRes.status === "fulfilled" && txtRes.value.Answer) {
    for (const rec of txtRes.value.Answer) {
      if (rec.type === 16 && rec.data.toLowerCase().includes("v=spf1")) {
        hasSpf = true;
        break;
      }
    }
  }

  // ---- DMARC ----
  let hasDmarc = false;
  if (dmarcRes.status === "fulfilled" && dmarcRes.value.Answer) {
    for (const rec of dmarcRes.value.Answer) {
      if (rec.type === 16 && rec.data.toLowerCase().includes("v=dmarc1")) {
        hasDmarc = true;
        break;
      }
    }
  }

  // ---- www A ----
  let hasWww = false;
  let wwwNxdomain = false;
  if (wwwRes.status === "fulfilled") {
    const wr = wwwRes.value;
    if (wr.Status === 3) {
      wwwNxdomain = true;
    } else if (wr.Answer && wr.Answer.length > 0) {
      hasWww = true;
    }
  }

  // ---- NS ----
  const nameservers: string[] = [];
  if (nsRes.status === "fulfilled" && nsRes.value.Answer) {
    for (const rec of nsRes.value.Answer) {
      if (rec.type === 2 && typeof rec.data === "string" && rec.data.trim()) {
        nameservers.push(rec.data.trim().toLowerCase().replace(/\.$/, ""));
      }
    }
  }

  return {
    ipv4s,
    lowestTtl,
    lowTtl,
    paasProvider,
    hasMx,
    hasSpf,
    hasDmarc,
    hasWww,
    wwwNxdomain,
    nameservers,
  };
}
