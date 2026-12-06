// test/contract.ts checks GET query names too.
import { describe, expect, it } from "vitest";
import { contractViolations } from "@/test/contract";

describe("test/contract.ts checks GET query names too", () => {
  it("flags a query parameter core doesn't take on a read", () => {
    const q = (s = "") => new URLSearchParams(s);
    expect(contractViolations("GET", "/config/issues", q("limit=500"), undefined)).toEqual([expect.stringMatching(/ignores the query parameter limit/)]);
    expect(contractViolations("GET", "/feeds/x/runs", q("limit=20"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/feeds/x/runs", q("limt=20"), undefined)).toEqual([expect.stringMatching(/limt/)]);
  });
});
