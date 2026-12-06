
import { describe, expect, it } from "vitest";
import { toApiError } from "@/api/errors";

describe("answers without core's error body", () => {

  it("a 405 or 408 without core's JSON error body still says what it is (unit)", () => {
    expect(toApiError(new Response(null, { status: 408 }), null).message).toBe("The request took too long to reach core; nothing was changed. Try again.");
    expect(toApiError(new Response(null, { status: 405 }), null).message).toBe("Core doesn't take this request here.");
    // Core's own body (C3, C5) is what shows.
    expect(toApiError(new Response(null, { status: 408 }), { error: { code: "timeout", message: "the request body didn't arrive within 30 s" } }).code).toBe("timeout");
  });

});
