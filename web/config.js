// ============================================================
// config.js – Single API base URL & affiliate config
// ============================================================

const CONFIG = {
  // --- PRODUCTION (Cloudflare Workers Free Tier) ---
  // For local dev, temporarily swap to "http://localhost:8787"
  API_BASE_URL: "https://storefront-xray.gigawerx.workers.dev",

  // --- AMAZON ASSOCIATES (Phase 2 Monetization) ---
  // Replace with your active Amazon Associates Store ID / Tracking ID
  AMAZON_ASSOCIATES_TAG: "primepicks00d-20",
  AMAZON_DISCLOSURE: "As an Amazon Associate, we earn from qualifying purchases.",

  // Safe-alternative retailers shown when score >= 50
  SAFE_RETAILERS: [
    { name: "Best Buy", url: "https://www.bestbuy.com", note: "In-store & online verified" },
    { name: "Walmart", url: "https://www.walmart.com", note: "Price-match guarantee" },
    { name: "Target", url: "https://www.target.com", note: "Easy returns, trusted brand" },
  ],
};
