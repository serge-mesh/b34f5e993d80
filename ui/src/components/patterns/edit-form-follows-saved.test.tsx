// An edit form follows saved data and never reverts it.
import { describe, expect, it } from "vitest";
import { deepEqual, merge3 } from "@/lib/merge";

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("an edit form follows saved data and never reverts it", () => {
  it("merges three ways", () => {
    const base = { a: 1, b: { c: 1, d: [1] }, e: "x" };
    const mine = { a: 2, b: { c: 1, d: [1] }, e: "x" };
    const theirs = { a: 1, b: { c: 5, d: [2] }, e: "y" };
    expect(merge3(base, mine, theirs)).toEqual({ a: 2, b: { c: 5, d: [2] }, e: "y" });
    expect(merge3(base, { ...base, e: "mine" }, { ...base, e: "theirs" })).toEqual({ ...base, e: "mine" });
    expect(deepEqual({ a: null }, {})).toBe(true);
    expect(deepEqual({ a: [1, 2] }, { a: [2, 1] })).toBe(false);
  });
});
