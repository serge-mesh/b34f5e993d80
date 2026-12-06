// Live updates refresh the feed and provider lists (api.md §7).
import { describe, expect, it, vi } from "vitest";
import { act, screen } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { mockApi } from "@/test/mock-api";
import { alertFrame, feedRunFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent } from "@/api/events";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };


// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("live updates refresh the feed and provider lists", () => {
  it("invalidates the lists on feed_run and alert, and has no config event", () => {
    const qc = new QueryClient();
    const spy = vi.spyOn(qc, "invalidateQueries");
    const keys = () => spy.mock.calls.map((c) => JSON.stringify((c[0] as { queryKey?: unknown } | undefined)?.queryKey ?? null));
    for (const frame of [feedRunFrame([{ feed: "f", run: 1 }]), alertFrame([{ id: 1, kind: "feed_added" }])]) {
      spy.mockClear();
      applyEvent(qc, frame);
      expect(keys()).toEqual(expect.arrayContaining(['["config","feeds"]', '["config","feed-providers"]']));
    }
    spy.mockClear();
    applyEvent(qc, { type: "config", data: {} });
    expect(spy).not.toHaveBeenCalled();
  });

  it("shows a feed a provider check discovered on an open Feeds page", async () => {
    const { fixtures } = mockApi();
    const feeds = structuredClone(fixtures["/feeds"]) as { items: Record<string, unknown>[] };
    let discovered = false;
    mockApi([{ method: "GET", path: "/feeds", body: () => (discovered ? { ...feeds, items: [...feeds.items, { ...feeds.items[0], id: "hagezi-new", name: "new.txt", provider: "hagezi", system: false }] } : feeds) }]);
    renderApp("/feeds");
    await screen.findByRole("link", { name: (fixtures["/feeds"] as { items: { name: string }[] }).items[3]!.name }, T);
    discovered = true;
    act(() => socket().emit(alertFrame([{ id: 1, kind: "feed_added" }])));
    expect(await screen.findByText("new.txt", undefined, T)).toBeInTheDocument();
  });
});
