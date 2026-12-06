// Safety findings and checks are paged (api.md §7 cursors).
import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("warnings are paged", () => {
  const w = (id: number, value: string) => ({ id, kind: "warninglist", value, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", status: "open" });
  const route = (bundle: string) => ({
    method: "GET",
    path: `/bundles/${bundle}/safety-findings`,
    body: (c: Call) =>
      c.query.get("cursor") === "MORE"
        ? { alerts: [], findings: { items: [w(2, "second.example")], next_cursor: null } }
        : { alerts: [], findings: { items: [w(1, "first.example")], next_cursor: "MORE" } },
  });

  it("loads the next page on a bundle's Safety findings tab", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([route("block-common")]);
    renderApp("/bundles/block-common?tab=warnings");
    await screen.findByText("first.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("second.example", undefined, T)).toBeInTheDocument();
    expect(screen.getByText("first.example")).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith("/safety-findings") && c.query.get("cursor") === "MORE")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Load more findings" })).toBeNull();
  });

  it("loads the next page on the Safety checks page", async () => {
    const user = userEvent.setup();
    mockApi([route("warn-common")]);
    renderApp("/safety-checks");
    await screen.findByText("first.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText("second.example", undefined, T)).toBeInTheDocument();
  });
});
