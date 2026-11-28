// ============================================================
// config.js – Single API base URL toggle
// ============================================================
// For local development, use the Wrangler dev server URL.
// For production (GitHub Pages), change to your deployed workers.dev URL.
// ============================================================

const CONFIG = {
  // --- LOCAL DEV ---
  API_BASE_URL: "https://storefront-xray.gigawerx.workers.dev",

  // --- PRODUCTION (replace with your Cloudflare Workers URL) ---
  // API_BASE_URL: "https://storefront-xray.YOUR-SUBDOMAIN.workers.dev",

  // Safe-alternative retailers shown when score >= 50
  SAFE_RETAILERS: [
    { name: "Amazon", url: "https://www.amazon.com", note: "Buyer protection & returns" },
    { name: "Best Buy", url: "https://www.bestbuy.com", note: "In-store & online verified" },
    { name: "Walmart", url: "https://www.walmart.com", note: "Price-match guarantee" },
    { name: "Target", url: "https://www.target.com", note: "Easy returns, trusted brand" },
  ],
};
