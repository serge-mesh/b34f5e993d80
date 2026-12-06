// A query record's lookups as core sends them (LogDetail, LookupView): every field, a score and
// time of 0, and no detail for null.
import { describe, expect, it } from "vitest";
import { act, screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { checkSchema } from "@/test/contract";
import { W5, recordDetail } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

describe("a record's lookups as core sends them", () => {
  it("captured records match its LogDetail, each lookup with every field and a detail that is an object or null", () => {
    const records = Object.keys(W5).filter((k) => k.startsWith("/logs/{seq "));
    expect(records.length).toBeGreaterThan(3);
    for (const k of records) expect(checkSchema({ $ref: "#/components/schemas/LogDetail" }, W5[k], k)).toEqual([]);
    const lookup = (recordDetail(18).lookups as Rec[])[0]!;
    expect(checkSchema({ $ref: "#/components/schemas/LookupView" }, { ...lookup, detail: "text" })).toEqual([expect.stringMatching(/detail: is string/)]);
    const { ms: _ms, ...noMs } = lookup;
    expect(checkSchema({ $ref: "#/components/schemas/LookupView" }, noMs)).toEqual([expect.stringMatching(/\.ms: required/)]);
  });

  it("shows a lookup's score and time of 0, and no detail for null", async () => {
    const rec = recordDetail(9);
    const lookups = rec.lookups as Rec[];
    mockApi([{ method: "GET", path: /^\/logs\/[^/]+$/, body: { ...rec, lookups: [{ ...lookups[0], provider: "q0", score: 0, ms: 0, detail: null }] } }]);
    renderApp("/queries");
    const table = await screen.findByRole("table", { name: "Queries" }, T);
    act(() => (within(table).getAllByText("lookup.example")[0] as HTMLElement).click());
    const sheet = await screen.findByRole("dialog", undefined, T);
    expect(await within(sheet).findByText("q0", undefined, T)).toBeInTheDocument();
    expect(within(sheet).getByText("score 0")).toBeInTheDocument();
    expect(within(sheet).getByText("0 ms")).toBeInTheDocument();
    expect(within(sheet).queryByText("Detail:")).toBeNull();
  });

});
