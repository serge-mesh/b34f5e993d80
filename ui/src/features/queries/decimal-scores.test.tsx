// Decimal lookup scores.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

describe("decimal scores", () => {
  it("shows a lookup's score in the query log as core sends it (0.97)", async () => {
    const user = userEvent.setup();
    const rec = W5["/logs/{seq 18}"] as Rec & { id: string; lookups: { score: number }[] };
    expect(rec.lookups[0]!.score).toBe(0.97);
    mockApi([
      { method: "GET", path: "/logs", body: { items: [rec], next_cursor: null } },
      { method: "GET", path: `/logs/${rec.id}`, body: rec },
    ]);
    renderApp("/queries");
    const table = await screen.findByRole("table", { name: "Queries" }, T);
    await user.click(await within(table).findByText("lookup-block.example", undefined, T));
    const sheet = await screen.findByRole("dialog", undefined, T);
    expect(await within(sheet).findByText("score 0.97", undefined, T)).toBeInTheDocument();
  });
});
