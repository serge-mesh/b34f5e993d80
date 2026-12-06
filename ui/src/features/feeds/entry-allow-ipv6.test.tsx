// An entry's one-click Allow: none for an IPv6 address (rules.md §1).
import { describe, expect, it } from "vitest";
import { ruleSafe } from "@/features/bundles/append-rule";
import { entryName } from "@/features/feeds/data";

describe("no one-click Allow for an IPv6 address", () => {
  it("offers Allow for names and IPv4 addresses only", () => {
    expect(entryName({ kind: "ip_range", key: "2001:db8::1" })).toBeNull();
    expect(entryName({ kind: "ip_literal", key: "2001:db8::5" })).toBeNull();
    expect(entryName({ kind: "ip_range", key: "10.0.0.0/8" })).toBeNull();
    expect(entryName({ kind: "ip_literal", key: "10.1.2.3" })).toBe("10.1.2.3");
    expect(entryName({ kind: "name", key: "org.example" })).toBe("example.org");
    expect(ruleSafe("2001:db8::1")).toBe(false);
    expect(ruleSafe("10.1.2.3")).toBe(true);
  });
});
