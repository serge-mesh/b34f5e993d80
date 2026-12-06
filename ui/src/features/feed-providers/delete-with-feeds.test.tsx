// A provider with feeds can't be deleted (providers.md §2).
import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("a provider with feeds can't be deleted", () => {
  it("offers no Delete while a feed uses it, and says why", async () => {
    const { fixtures } = mockApi();
    const feeds = structuredClone(fixtures["/feeds"]) as { items: Record<string, unknown>[] };
    feeds.items.push({ ...feeds.items[0], id: "hagezi-tif", provider: "hagezi", file: "adblock/tif.txt", system: false });
    mockApi([{ method: "GET", path: "/feeds", body: feeds }]);
    renderApp("/feed-providers/hagezi?tab=settings");
    expect(await screen.findByText(/cannot be deleted while it has feeds \(hagezi-tif\)/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete/ })).toBeNull();
  });
});
