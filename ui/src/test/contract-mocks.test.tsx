// Test mocks check what core accepts (test/contract.ts).
import { describe, expect, it } from "vitest";
import { contractViolations } from "@/test/contract";

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("test mocks check what core accepts", () => {
  it("flags bodies and queries core would refuse", () => {
    const q = (s = "") => new URLSearchParams(s);
    expect(contractViolations("POST", "/feeds", q(), { name: "x", provider: null, file: null })).toEqual([expect.stringMatching(/needs an id/)]);
    expect(contractViolations("POST", "/profiles", q(), { id: "kids-all", name: "x" })).toEqual([expect.stringMatching(/isn't a valid id/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=text"), "a", undefined, "text/plain")).toEqual([expect.stringMatching(/format=text/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), { text: "a" }).length).toBeGreaterThan(0);
    // #144: the file as it is, not JSON around it; a feed export as JSON, not as a file.
    expect(contractViolations("PUT", "/feeds/x/file", q(), { content: "a" }, undefined, "application/json")).toEqual([expect.stringMatching(/415/)]);
    expect(contractViolations("PUT", "/feeds/x/file", q("base_version=v"), "a", undefined, "text/plain;charset=utf-8")).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), { file: "a" }, undefined, "application/json")).toEqual([expect.stringMatching(/422 a JSON import body is a feed export/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), '{"picket_feed_export": 1}', undefined, "application/octet-stream")).toEqual([expect.stringMatching(/422 a feed export sent as a file/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x"), "a", undefined, "multipart/form-data")).toEqual([expect.stringMatching(/415/)]);
    expect(contractViolations("POST", "/feeds/x/file/lines", q(), { lines: ["a\nb"] })).toEqual([expect.stringMatching(/line break/)]);
    expect(contractViolations("POST", "/feeds/x/import", q("mode=merge&base=1"), "a", undefined, "text/plain")).toEqual([expect.stringMatching(/ignores the query parameter base/)]);
    expect(contractViolations("GET", "/feedz", q(), undefined)).toEqual([expect.stringMatching(/no such endpoint/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked"), undefined)).toEqual([]);
    expect(contractViolations("POST", "/feeds", q(), { id: "ok-id", name: "x", provider: null, file: null })).toEqual([]);
  });
});
