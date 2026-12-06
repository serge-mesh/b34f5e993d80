// A bundle's detail: the tiering dry run and the stats layout.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

// Lookup providers (status, Test now, flush, presets, charts): features/lookup-providers/pages.test.tsx.

describe("bundle detail: the tiering dry run and the stats layout", () => {
  it("shows the dry run's count of blocks that would have come from cold, and puts long stats on their own row", async () => {
    const status = structuredClone(W5["/bundles/b1/status"]) as Rec;
    status.dry_run = {
      status: "done",
      definition_hash: "d1",
      started_at: "2026-11-24T02:00:00.000000Z",
      finished_at: "2026-11-24T02:01:00.000000Z",
      window_from: "2026-11-21T02:00:00.000000Z",
      window_to: "2026-11-24T02:00:00.000000Z",
      blocks: 200,
      cold_blocks: 50,
      proposed: { hot_max_mib: 64, tiers: { "f-sec": "cold" } },
      detail: { hot: 150, cold: 50, top_cold_keys: [["ads.example", 30]] },
      error: null,
    };
    mockApi([
      { method: "GET", path: "/bundles/b1", body: W5["/bundles/b1"] },
      { method: "GET", path: "/bundles/b1/status", body: status },
      { method: "GET", path: "/bundles/b1/versions", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles/b1/safety-findings", body: { items: [], next_cursor: null } },
    ]);
    renderApp("/bundles/b1?tab=advanced");
    const run = await screen.findByTestId("dry-run", undefined, T);
    expect(within(run).getByText("50 (25.0 %)")).toBeInTheDocument();
    expect(within(run).getByText("Complete")).toBeInTheDocument();
    const stats = screen.getByTestId("bundle-stats");
    const digest = within(stats).getByText("wide_digest").parentElement!;
    expect(digest.className).toMatch(/col-span-3/);
    expect(within(digest).getByText(String((status.stats as Rec).wide_digest)).className).toMatch(/break-all/);
    const keys = within(stats).getByText("hot_keys").parentElement!;
    expect(keys.className).not.toMatch(/col-span/);
    expect(screen.getByText("The last build's counts and sizes")).toBeInTheDocument();
  });
});
