// Test now while core reloads the provider (409).
import { describe, expect, it } from "vitest";
import { refusalViolations } from "@/test/contract";
import { ApiError } from "@/api/errors";
import { isReloading } from "@/features/lookup-providers/data";

describe("Test now while core reloads the provider (409)", () => {
  // The page's side (the callout and Retry): features/lookup-providers/pages.test.tsx.

  it("models Test now's refusals: 409 conflict, 422 invalid, 503 busy; nothing else (unit)", () => {
    expect(isReloading(new ApiError(409, "conflict", "provider is being reloaded"))).toBe(true);
    expect(isReloading(new ApiError(422, "invalid", "no self-test"))).toBe(false);
    expect(isReloading(new Error("x"))).toBe(false);
    const v = (status: number, code: string) => refusalViolations("POST", "/lookup-providers/q9/test", status, { error: { code, message: "" } });
    expect(v(409, "conflict")).toEqual([]);
    expect(v(422, "invalid")).toEqual([]);
    expect(v(503, "busy")).toEqual([]);
    expect(v(404, "not_found")).toEqual([]);
    expect(v(409, "busy")).toEqual([expect.stringMatching(/409 has code conflict, not "busy"/)]);
    expect(v(503, "unavailable")).toEqual([expect.stringMatching(/503 has code busy/)]);
    // A reverse proxy's plain-text 503 can come anywhere.
    expect(refusalViolations("POST", "/lookup-providers/q9/test", 503, "Service Unavailable")).toEqual([]);
  });
});
