// ============================================================
// checks/maildrop.ts – Mail-drop / registered-agent address matcher
// ============================================================

import type { MaildropResult } from "../types.js";
import MAILDROP_ADDRESSES from "../../../data/maildrop-addresses.json" with { type: "json" };

interface MaildropEntry {
  label: string;
  street: string;
  city: string;
  state: string;
  zip: string;
  note: string;
}

const ENTRIES = MAILDROP_ADDRESSES as MaildropEntry[];

// Street abbreviation expansion map (normalize variants -> canonical short form)
const ABBR: Record<string, string> = {
  street: "st",
  avenue: "ave",
  boulevard: "blvd",
  drive: "dr",
  road: "rd",
  highway: "hwy",
  place: "pl",
  court: "ct",
  lane: "ln",
  way: "way",
  north: "n",
  south: "s",
  east: "e",
  west: "w",
  northeast: "ne",
  northwest: "nw",
  southeast: "se",
  southwest: "sw",
  saint: "st",
};

export function normalizeAddress(raw: string): string {
  let s = raw.toLowerCase();
  // Remove punctuation except digits and letters and whitespace
  s = s.replace(/[.,#\-]/g, " ");
  // Expand abbreviations
  for (const [full, abbr] of Object.entries(ABBR)) {
    // Word-boundary replacement
    const re = new RegExp(`\\b${full}\\b`, "g");
    s = s.replace(re, abbr);
  }
  // Collapse whitespace
  s = s.replace(/\s+/g, " ").trim();
  return s;
}

// Pre-normalize all entries
const NORMALIZED_ENTRIES = ENTRIES.map((e) => ({
  ...e,
  normalizedStreet: normalizeAddress(e.street),
  normalizedCity: normalizeAddress(e.city),
  normalizedState: e.state.toLowerCase().trim(),
  fullNormalized: normalizeAddress(`${e.street} ${e.city} ${e.state}`),
}));

export function checkMaildrop(
  legalSnippets: string[]
): MaildropResult {
  if (!legalSnippets.length) {
    return { matched: false, matchedLabel: null, matchedAddress: null };
  }

  // Join all snippets and normalize
  const haystack = normalizeAddress(legalSnippets.join(" "));

  for (const entry of NORMALIZED_ENTRIES) {
    // Try to match street + city together
    if (
      haystack.includes(entry.normalizedStreet) &&
      haystack.includes(entry.normalizedCity)
    ) {
      return {
        matched: true,
        matchedLabel: entry.label,
        matchedAddress: `${entry.street}, ${entry.city}, ${entry.state} ${entry.zip}`,
      };
    }
    // Also try full normalized address string
    if (haystack.includes(entry.fullNormalized)) {
      return {
        matched: true,
        matchedLabel: entry.label,
        matchedAddress: `${entry.street}, ${entry.city}, ${entry.state} ${entry.zip}`,
      };
    }
  }

  return { matched: false, matchedLabel: null, matchedAddress: null };
}
