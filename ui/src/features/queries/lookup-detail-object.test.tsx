// A lookup's detail is a JSON object in the record view too.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, recordDetail } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

describe("a lookup's detail is a JSON object in the record view too", () => {
  it("captured: the record's lookup detail is the object an alert's providers[] holds", () => {
    const lookup = (recordDetail(18).lookups as Rec[])[0]!;
    expect(lookup.detail).toEqual({ list: "malware", server: "9.9.9.9" });
    const alert = W5["/alerts/{lookup block}"] as { alert: { details: { providers: Rec[] } } };
    expect(alert.alert.details.providers[0]!.detail).toEqual(lookup.detail);
  });

  it("shows it as JSON text, never as markup", async () => {
    const user = userEvent.setup();
    const rec = recordDetail(9);
    const lookups = rec.lookups as Rec[];
    const detail = { server: "9.9.9.9", note: "<img src=x onerror=alert(1)>", nested: { list: ["a\u0007b"] } };
    mockApi([{ method: "GET", path: /^\/logs\/[^/]+$/, body: { ...rec, lookups: [{ ...lookups[0], detail }, { ...lookups[0], provider: "q8", detail: null }] } }]);
    renderApp("/queries");
    const table = await screen.findByRole("table", { name: "Queries" }, T);
    await user.click((await within(table).findAllByText("lookup.example", undefined, T))[0]!);
    const sheet = await screen.findByRole("dialog", undefined, T);
    expect(await within(sheet).findByText("q8", undefined, T)).toBeInTheDocument();
    const pre = within(sheet).getByText((_, el) => el?.tagName === "PRE" && el.textContent.includes("onerror"));
    expect(pre.textContent).toContain('"note": "<img src=x onerror=alert(1)>"');
    expect(pre.textContent).not.toContain("\u0007");
    expect(sheet.querySelector("img")).toBeNull();
    // One detail block: the lookup without a detail shows none.
    expect(within(sheet).getAllByText("Detail:")).toHaveLength(1);
  });
});
