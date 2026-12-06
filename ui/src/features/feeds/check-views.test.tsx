// A feed's views that its provider's checks change (status, check history, learned schedule) are
// read again on every feed_run event.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { feedRunFrame, truncatedRunFrame } from "@/test/events";
import { applyEvent, feedRunsChanged } from "@/api/events";
import { qk } from "@/api/queries";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The keys of `keys` a query client marks stale. */
const staleOf = (qc: QueryClient, keys: (readonly unknown[])[]) => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));

describe("a feed's check-derived views read again on every feed_run", () => {
  it("marks every feed's status, checks and learned schedule stale; its runs, a run, its entries and its export size only for its listed runs (unit)", () => {
    const keys = [
      qk.feed("a", "runs"),
      qk.feed("a", "run:4"),
      qk.feed("a", "entries:dns:true"),
      qk.feed("a", "status"),
      qk.feed("b", "runs"),
      qk.feed("b", "run:9"),
      qk.feed("b", "entries:dns:true"),
      qk.feed("b", "status"),
      qk.feed("b", "checks"),
      qk.feed("b", "schedule"),
      qk.feed("b", "export-size"),
      qk.feedStatus,
      qk.feedStatusRead,
    ];
    const stale = (frame: unknown) => {
      const qc = new QueryClient();
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame as never);
      return staleOf(qc, keys);
    };
    const always = ["feeds/a/status", "feeds/b/status", "feeds/b/checks", "feeds/b/schedule", "feeds/status", "feeds/status/read"];
    expect(stale(feedRunFrame([{ feed: "a", run: 4 }]))).toEqual(["feeds/a/runs", "feeds/a/run:4", "feeds/a/entries:dns:true", ...always]);
    expect(stale(feedRunFrame([{ feed: "b", run: 9 }]))).toEqual(["feeds/a/status", "feeds/b/runs", "feeds/b/run:9", "feeds/b/entries:dns:true", "feeds/b/status", "feeds/b/checks", "feeds/b/schedule", "feeds/b/export-size", "feeds/status", "feeds/status/read"]);
    expect(stale(feedRunFrame([{ feed: "c", run: 5 }]))).toEqual(always);
    expect(stale(truncatedRunFrame([{ feed: "c", run: 5 }]))).toEqual(keys.map((k) => k.join("/")));
    expect(stale({ type: "feed_run", data: null })).toEqual(keys.map((k) => k.join("/")));
    expect(feedRunsChanged(["feeds"], [], false)).toBe(true);
  });

  /** A provider's feed (`hagezi-pro`) with its status, learned schedule and check history as core gives them. */
  function providerFeed() {
    const { calls, fixtures } = mockApi([
      { method: "GET", path: "/feeds/hagezi-pro", body: () => ({ ...(fixtures["/feeds/manual-block"] as Rec), id: "hagezi-pro", name: "HaGeZi PRO", provider: "hagezi", file: "adblock/pro.txt", system: false }) },
      { method: "GET", path: "/feeds/hagezi-pro/status", body: () => ({ ...(fixtures["/feeds/manual-block/status"] as Rec), feed: "hagezi-pro", provider: "hagezi", manual: false }) },
      { method: "GET", path: "/feeds/hagezi-pro/schedule", body: () => fixtures["/feeds/manual-block/schedule"] },
      { method: "GET", path: "/feeds/hagezi-pro/checks", body: () => fixtures["/feeds/manual-block/checks"] },
    ]);
    return calls;
  }

  it("an open feed's status and learned schedule read again on an event listing only another feed's run (its check found it unchanged)", async () => {
    const calls = providerFeed();
    const { queryClient } = renderApp("/feeds/hagezi-pro?tab=advanced");
    await waitFor(() => expect(gets(calls, "/feeds/hagezi-pro/schedule").length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const reads = (): [number, number] => [gets(calls, "/feeds/hagezi-pro/status").length, gets(calls, "/feeds/hagezi-pro/schedule").length];
    const [s, h] = reads();
    act(() => socket().emit(feedRunFrame([{ feed: "hagezi-tif", run: 60 }])));
    await waitFor(() => expect(reads()).toEqual([s + 1, h + 1]), T);
  });

  it("an open feed's check history reads again on an event listing only another feed's run", async () => {
    const calls = providerFeed();
    const { queryClient } = renderApp("/feeds/hagezi-pro?tab=checks");
    await screen.findByRole("heading", { name: "Check history" }, T);
    act(() => socket().open());
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const n = gets(calls, "/feeds/hagezi-pro/checks").length;
    act(() => socket().emit(feedRunFrame([{ feed: "hagezi-tif", run: 60 }])));
    await waitFor(() => expect(gets(calls, "/feeds/hagezi-pro/checks")).toHaveLength(n + 1), T);
    await pause(200);
    expect(gets(calls, "/feeds/hagezi-pro/checks")).toHaveLength(n + 1);
  });
});
