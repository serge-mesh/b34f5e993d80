// The coalesced `alert` and `feed_run` events: bounded lists of what changed.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent, capturedTruncated } from "@/test/core-w5";
import { alertFrame, feedRunFrame, truncatedRunFrame } from "@/test/events";
import { alertsOf, applyEvent, feedRunsOf } from "@/api/events";
import { qk } from "@/api/queries";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The keys of `keys` a query client marks stale. */
const staleOf = (qc: QueryClient, keys: (readonly unknown[])[]) => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));

const RAISED = capturedTruncated("raised");
const DELETED = capturedTruncated("deleted");

describe("the coalesced alert event", () => {
  it("captured: a burst of 100 alerts raised, then bulk-deleted, lists 64 in each event and says the rest went unlisted", () => {
    expect(W5["DELETE /alerts (burst)"]).toEqual({ deleted: 100 });
    for (const f of [RAISED, DELETED]) {
      expect(f.data.alerts).toHaveLength(64);
      expect(f.data.changes).toBe(100);
      expect(new Set(f.data.alerts.map((a) => a.id)).size).toBe(64);
    }
    expect(RAISED.data.alerts.every((a) => !a.deleted && a.state === "open" && a.kind === "category_blocked")).toBe(true);
    expect(DELETED.data.alerts.every((a) => a.deleted && a.state === null)).toBe(true);
    // Another of the captured events: some alerts, all listed.
    const first = capturedEvent("alert");
    expect(first.data.alerts_truncated).toBe(false);
    expect(first.data.alerts).toHaveLength(first.data.changes);
  });

  it("reads each alert list shown once per event, however many alerts it lists", async () => {
    const { calls } = mockApi();
    const { queryClient } = renderApp("/alerts");
    await screen.findByRole("heading", { name: "Alerts" }, T);
    act(() => socket().open());
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(0), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    // The lists the page shows (each its own read of GET alerts).
    const lists = new Set(gets(calls, "/alerts").map((c) => c.query.toString())).size;
    const reads = async (frame: unknown) => {
      const n = gets(calls, "/alerts").length;
      act(() => socket().emit(frame));
      await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(n), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      await pause(200);
      return gets(calls, "/alerts").length - n;
    };
    expect(await reads(RAISED)).toBe(lists);
    expect(await reads(alertFrame([{ id: 1 }]))).toBe(lists);
  });

  it("marks the alert views and the lists alerts change stale, never the DNSSEC queue (its changes send dnssec_queued)", () => {
    const keys = [["alerts", "list"], qk.review, qk.providerStatus, qk.feedStatus, qk.config("feeds"), qk.config("feed-providers"), qk.dnssecQueue];
    for (const frame of [alertFrame([{ id: 1, kind: "dnssec_bogus" }, { id: 2, kind: "upstream_disagrees" }]), RAISED, DELETED, { type: "alert", data: null }]) {
      const qc = new QueryClient();
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame);
      expect(staleOf(qc, keys)).toEqual(keys.slice(0, -1).map((k) => k.join("/")));
    }
  });

  it("reads its alerts defensively: an event whose list can't be read counts as truncated (unit)", () => {
    expect(alertsOf(RAISED.data)).toEqual({ alerts: RAISED.data.alerts, truncated: true });
    expect(alertsOf(alertFrame([{ id: 3 }]).data)).toEqual({ alerts: [expect.objectContaining({ id: 3 })], truncated: false });
    expect(alertsOf({ alerts: [{ id: "3" }, null, { id: 4.5 }, { id: 5, kind: "x" }], alerts_truncated: false })).toEqual({ alerts: [{ id: 5, kind: "x" }], truncated: false });
    expect(alertsOf({ alerts: "no", alerts_truncated: false }).truncated).toBe(true);
    expect(alertsOf({ alerts: [] }).truncated).toBe(true);
    expect(alertsOf(null)).toEqual({ alerts: [], truncated: true });
  });

});

describe("the coalesced feed_run event", () => {
  const T5 = "2026-11-23T10:00:05.000000Z";
  const T1 = "2026-11-23T10:00:01.000000Z";
  const T6 = "2026-11-23T10:00:06.000000Z";
  const file = (saved_at: string) => ({ version: "v", saved_at, content: "x", size: 1 });
  const cached = (qc: QueryClient, feeds: string[]) => {
    for (const f of feeds) qc.setQueryData(qk.manualFile(f), file(T5));
  };
  const staleFiles = (qc: QueryClient, feeds: string[]) => feeds.filter((f) => qc.getQueryState(qk.manualFile(f))?.isInvalidated);

  it("captured: each event lists every run stored since the previous one, several feeds' in one", () => {
    for (const f of W5.events.feed_run as ReturnType<typeof capturedEvent<"feed_run">>[]) {
      expect(f.data.runs_truncated).toBe(false);
      expect(f.data.runs).toHaveLength(f.data.stored);
    }
    expect(new Set(capturedEvent("feed_run").data.runs.map((r) => r.feed)).size).toBeGreaterThan(1);
  });

  it("checks each run against its feed's closed editor: a later save makes that file stale, its own or an earlier one doesn't", () => {
    const qc = new QueryClient();
    const feeds = ["a", "b", "c", "d"];
    cached(qc, feeds);
    applyEvent(
      qc,
      feedRunFrame([
        { feed: "a", run: 1, version: "w", saved_at: T6 },
        { feed: "b", run: 2, version: "v", saved_at: T5 },
        { feed: "c", run: 3, kind: "reingest", version: "u", saved_at: T1 },
        // Two runs of one feed: the later save counts, whichever comes first.
        { feed: "d", run: 4, version: "w", saved_at: T6 },
        { feed: "d", run: 5, version: "u", saved_at: T1 },
        // A run without a save time (another kind of feed, or not said): stale, as before.
        { feed: "e", run: 6 },
      ]),
    );
    expect(staleFiles(qc, feeds)).toEqual(["a", "d"]);
    const qc2 = new QueryClient();
    cached(qc2, ["a"]);
    applyEvent(qc2, feedRunFrame([{ feed: "a", run: 1 }]));
    expect(staleFiles(qc2, ["a"])).toEqual(["a"]);
  });

  it("marks every closed editor's file stale when the event lists only some runs (or can't be read), and an open editor's never", () => {
    for (const data of [truncatedRunFrame([{ feed: "b", run: 2, version: "v", saved_at: T5 }]).data, { runs: "no", runs_truncated: false }, { runs: [] }, null]) {
      const qc = new QueryClient();
      cached(qc, ["a", "b", "open"]);
      const stop = new QueryObserver(qc, { queryKey: qk.manualFile("open"), queryFn: () => new Promise<never>(() => {}), staleTime: Infinity }).subscribe(() => {});
      applyEvent(qc, { type: "feed_run", data });
      expect(staleFiles(qc, ["a", "b", "open"]), JSON.stringify(data)).toEqual(["a", "b"]);
      stop();
    }
  });

  it("reads an open feed's runs again for its own runs, not for other feeds'", async () => {
    const { calls, fixtures } = mockApi();
    const { queryClient } = renderApp("/feeds/manual-block?tab=runs");
    await waitFor(() => expect(gets(calls, "/feeds/manual-block/runs").length).toBeGreaterThan(0), T);
    act(() => socket().open());
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const reads = () => gets(calls, "/feeds/manual-block/runs").length;
    const n = reads();
    const other = (fixtures["/feeds"] as { items: { id: string }[] }).items.find((f) => f.id !== "manual-block")!.id;
    act(() => socket().emit(feedRunFrame([{ feed: other, run: 90 }])));
    await pause(300);
    expect(reads()).toBe(n);
    act(() => socket().emit(feedRunFrame([{ feed: other, run: 91 }, { feed: "manual-block", run: 92 }])));
    await waitFor(() => expect(reads()).toBe(n + 1), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => socket().emit(truncatedRunFrame([{ feed: other, run: 93 }])));
    await waitFor(() => expect(reads()).toBe(n + 2), T);
  });

  it("reads its runs defensively (unit)", () => {
    expect(feedRunsOf({ runs: [{ feed: "a", run: 1 }, { run: 2 }, null, "x"], runs_truncated: false })).toEqual({ runs: [{ feed: "a", run: 1 }], truncated: false });
    expect(feedRunsOf({ runs: [{ feed: "a", run: 1 }] }).truncated).toBe(true);
    expect(feedRunsOf(undefined)).toEqual({ runs: [], truncated: true });
  });
});
