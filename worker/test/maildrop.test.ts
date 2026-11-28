// ============================================================
// test/maildrop.test.ts – Mail-drop address matcher tests
// ============================================================

import { describe, it, expect } from "vitest";
import { checkMaildrop, normalizeAddress } from "../src/checks/maildrop.js";

describe("normalizeAddress", () => {
  it("lowercases input", () => {
    expect(normalizeAddress("30 N GOULD ST")).toBe("30 n gould st");
  });

  it("expands 'street' to 'st'", () => {
    expect(normalizeAddress("30 Gould Street")).toBe("30 gould st");
  });

  it("expands 'avenue' to 'ave'", () => {
    expect(normalizeAddress("1309 Coffeen Avenue")).toBe("1309 coffeen ave");
  });

  it("expands 'highway' to 'hwy'", () => {
    expect(normalizeAddress("16192 Coastal Highway")).toBe("16192 coastal hwy");
  });

  it("expands 'north' to 'n'", () => {
    expect(normalizeAddress("30 North Gould St")).toBe("30 n gould st");
  });

  it("expands 'west' to 'w'", () => {
    expect(normalizeAddress("3140 West Main St")).toBe("3140 w main st");
  });

  it("expands 'east' to 'e'", () => {
    expect(normalizeAddress("5830 East 2nd St")).toBe("5830 e 2nd st");
  });

  it("expands 'drive' to 'dr'", () => {
    expect(normalizeAddress("251 Little Falls Drive")).toBe("251 little falls dr");
  });

  it("expands 'place' to 'pl'", () => {
    expect(normalizeAddress("1209 Mountain Rd Place NE")).toBe("1209 mountain rd pl ne");
  });

  it("strips punctuation", () => {
    expect(normalizeAddress("St. Petersburg, FL")).toBe("st petersburg fl");
  });

  it("collapses whitespace", () => {
    expect(normalizeAddress("  30   N   Gould  St  ")).toBe("30 n gould st");
  });
});

describe("checkMaildrop – matching", () => {
  it("matches Riverton WY address (3140 W Main St)", () => {
    const snippets = [
      "© 2024 QuickDrop LLC. Registered office: 3140 W Main St, Riverton, WY 82501",
    ];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("Riverton");
  });

  it("matches 30 N Gould St Sheridan WY", () => {
    const snippets = ["Operated by: Bright Deals Inc., 30 N Gould St, Sheridan WY 82801"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("Sheridan");
  });

  it("matches Coffeen Ave Sheridan WY (expanded form)", () => {
    const snippets = ["1309 Coffeen Avenue, Sheridan, WY"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
  });

  it("matches Lewes DE Coastal Hwy (expanded form)", () => {
    const snippets = ["16192 Coastal Highway, Lewes, DE 19958"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("Lewes");
  });

  it("matches Wilmington DE Little Falls Dr", () => {
    const snippets = ["251 Little Falls Drive, Wilmington, DE 19808. All rights reserved."];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("Wilmington");
  });

  it("matches Dover DE The Green", () => {
    const snippets = ["8 The Green, Dover, DE 19901 — Registered Agent Services"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("Dover");
  });

  it("matches St. Petersburg FL address", () => {
    const snippets = ["© Fast Goods LLC, 7901 4th St N, St. Petersburg, FL 33702"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
    expect(result.matchedLabel).toContain("St. Petersburg");
  });

  it("does not match a legitimate address (Apple HQ)", () => {
    const snippets = [
      "© Apple Inc. One Apple Park Way, Cupertino, California 95014",
    ];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(false);
  });

  it("does not match on empty snippets", () => {
    const result = checkMaildrop([]);
    expect(result.matched).toBe(false);
  });

  it("matches case-insensitively in mixed case snippet", () => {
    const snippets = ["OPERATED BY QUICK LLC, 3140 W MAIN ST, RIVERTON, WY"];
    const result = checkMaildrop(snippets);
    expect(result.matched).toBe(true);
  });
});
