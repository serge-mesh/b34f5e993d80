// Parameters typed by core's OpenAPI document.
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";
const q = (s = "") => new URLSearchParams(s);

describe("parameters typed by core's OpenAPI document", () => {
  it("checks every query value against the document's schema: enums, whole numbers, required ones (unit)", () => {
    // Enums the document carries now, also where the mocks never modelled one.
    expect(contractViolations("GET", "/feeds/x/entries", q("rule_type=cname"), undefined)).toEqual([expect.stringMatching(/rule_type=cname isn't one of dns, ip, browser/)]);
    expect(contractViolations("GET", "/alerts", q("kind=dnssec_bogus&limit=100&state=open"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/alerts", q("kind=bogus"), undefined)).toEqual([expect.stringMatching(/kind=bogus isn't one of/)]);
    expect(contractViolations("GET", "/alerts", q("limit=-1"), undefined)).toEqual([expect.stringMatching(/400 limit: a whole number/)]);
    expect(contractViolations("PUT", "/lookup-providers/p", q("clear_cached_verdicts=yes"), {})).toContainEqual(expect.stringMatching(/400 clear_cached_verdicts: true or false/));
    expect(contractViolations("GET", "/metrics", q("window=1h"), undefined)).toEqual([expect.stringMatching(/400 series is required/)]);
    expect(contractViolations("GET", "/metrics", q("series=x&window=2h"), undefined)).toEqual([expect.stringMatching(/window=2h isn't one of/)]);
    // The evidence's bounds (the document's, core 07acc1c) and its cursor, beyond the document (logs/api.rs).
    expect(contractViolations("GET", `/alerts/1/evidence`, q(`limit=2&cursor=${(W5["evidence cursors"] as { first: string }).first}`), undefined)).toEqual([]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("limit=0"), undefined)).toEqual([expect.stringMatching(/400 limit: 1 to 500/)]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("limit=501"), undefined)).toEqual([expect.stringMatching(/400 limit: 1 to 500/)]);
    expect(contractViolations("GET", `/alerts/1/evidence`, q("cursor=YQ"), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
  });

});
