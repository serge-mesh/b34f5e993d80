// Alert evidence, newest stored first: old cursors are refused, older copies load, newer ones
// since the first page.
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import { contractViolations, isEvidenceCursor, refusalViolations } from "@/test/contract";
import type { Alert } from "@/api/types";
const q = (s = "") => new URLSearchParams(s);

describe("evidence newest stored first", () => {
  const detail = W5["/alerts/{paged}"] as { alert: Alert };
  const id = detail.alert.id;

  it("models core's cursors: its next_cursor passes, a cursor of core 720be97's form is 400 as captured (unit)", () => {
    const old = W5["/alerts/{paged}/evidence (old cursor)"] as { status: number; body: { error: { code: string } }; cursor: string };
    expect(old.status).toBe(400);
    expect(old.body.error.code).toBe("bad_request");
    expect(isEvidenceCursor(old.cursor)).toBe(false);
    expect(contractViolations("GET", `/alerts/${id}/evidence`, q(`limit=2&cursor=${old.cursor}`), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
    const next = (W5["evidence cursors"] as { first: string }).first;
    expect(isEvidenceCursor(next)).toBe(true);
    expect(contractViolations("GET", `/alerts/${id}/evidence`, q(`limit=2&cursor=${next}`), undefined)).toEqual([]);
    const cursor = (t: string) => Buffer.from(t).toString("base64url");
    expect(isEvidenceCursor(cursor("-7"))).toBe(true);
    expect(isEvidenceCursor(cursor("9223372036854775807"))).toBe(true);
    expect(isEvidenceCursor(cursor("9223372036854775808"))).toBe(false);
    expect(isEvidenceCursor(cursor("12 "))).toBe(false);
    expect(isEvidenceCursor(cursor(""))).toBe(false);
    // A refusal core doesn't give there is flagged.
    expect(refusalViolations("GET", `/alerts/${id}/evidence`, 400, old.body)).toEqual([]);
    expect(refusalViolations("GET", `/alerts/${id}/evidence`, 422, { error: { code: "invalid" } })).toEqual([expect.stringMatching(/never answers 422/)]);
  });
});
