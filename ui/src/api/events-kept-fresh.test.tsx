
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { alertFrame, feedRunFrame, jobFrame, truncatedAlertFrame, truncatedRunFrame } from "@/test/events";
import { applyEvent, keptByEvents, type UiEvent } from "@/api/events";
import { qk } from "@/api/queries";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const gets = (calls: Call[], path: string, limit?: string) => calls.filter((c) => c.method === "GET" && c.path === path && (limit === undefined || c.query.get("limit") === limit));


describe("views kept fresh only by events read once more when the event socket first opens", () => {
  /** Opens the socket once the page's reads have landed; each count's reads from then, once they settle. */
  async function openAfterReads(queryClient: QueryClient, counts: (() => number)[]) {
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const before = counts.map((n) => n());
    act(() => socket().open());
    await pause(300);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    return counts.map((n, i) => n() - before[i]!);
  }

  it("the open-alerts badge and the alert list: one more read each, then none (events keep them fresh)", async () => {
    const { calls } = mockApi();
    // Open alerts are listed from the badge's own read; resolved ones are a list of their own.
    const { queryClient } = renderApp("/alerts?state=resolved");
    await screen.findByRole("heading", { name: "Alerts" }, T);
    // The badge reads every open alert (500 a page); the list, its first 100.
    const badge = () => gets(calls, "/alerts", "500").length;
    const list = () => gets(calls, "/alerts", "100").length;
    await waitFor(() => expect([badge(), list()]).toEqual([1, 1]), T);
    expect(await openAfterReads(queryClient, [badge, list])).toEqual([1, 1]);
    await pause(300);
    expect([badge(), list()]).toEqual([2, 2]);
  });

  it("every feed's statuses (the feeds page): one more read, then none", async () => {
    const { calls } = mockApi();
    const { queryClient } = renderApp("/feeds");
    const statuses = () => gets(calls, "/feed-status").length;
    await waitFor(() => expect(statuses()).toBe(1), T);
    expect(await openAfterReads(queryClient, [statuses])).toEqual([1]);
    await pause(300);
    expect(statuses()).toBe(2);
  });

  it("an open manual feed: its definition and export size read once more; its file (the editor decides) doesn't", async () => {
    const { calls } = mockApi();
    // The export and its size are on the Overview tab; the file is the editor's, on the File tab.
    const { queryClient } = renderApp("/feeds/manual-block?tab=overview");
    await screen.findByRole("heading", { name: "Export" }, T);
    const reads = ["/feeds/manual-block", "/feeds/manual-block/export-size", "/feeds/manual-block/file"].map((p) => () => gets(calls, p).length);
    expect(await openAfterReads(queryClient, reads)).toEqual([1, 1, 0]);
  });

  it("names exactly the queries an event marks stale (unit)", () => {
    // A query of every shape the UI reads, by key.
    const keys: (readonly unknown[])[] = [
      qk.identity,
      qk.settings,
      qk.issues,
      qk.changes,
      qk.secrets,
      qk.config("feeds"),
      qk.config("feed-providers"),
      qk.config("bundles"),
      qk.config("profiles"),
      qk.entity("feeds", "manual-block"),
      qk.entity("profiles", "kids"),
      qk.edges,
      qk.edgeStatus("e1"),
      qk.edgeConfig("e1"),
      qk.pending,
      qk.alerts({ state: "open", all: true }),
      qk.alerts({ state: "open" }),
      qk.alert(7),
      qk.alertEvidence(7),
      [...qk.tempAllows, "active", "e1"],
      [...qk.querySummary, "device", "24h", "all"],
      [...qk.dnssecResults, "all"],
      qk.dnssecQueue,
      qk.metrics(["queries"], "24h", "all"),
      qk.jobs,
      qk.browserLists,
      qk.bundleStatus,
      qk.bundle("block-common", "status"),
      qk.bundle("block-common", "versions"),
      qk.downloadModules,
      qk.lookupModules,
      qk.presets,
      qk.providerStatus,
      qk.provider("hagezi", "status"),
      [...qk.provider("hagezi", "listing"), "prefix", "adblock/"],
      [...qk.provider("hagezi", "listing"), "q", "tif"],
      qk.provider("hagezi", "backtest"),
      qk.review,
      qk.feedStatus,
      qk.feedStatusRead,
      qk.feed("manual-block", "runs"),
      qk.feed("manual-block", "export-size"),
      qk.manualFile("manual-block"),
      qk.safety_findings_by_reference,
      ["browser-extension"],
      ["devices"],
      ["lookup-modules"],
      ["lookup-status", "p1"],
      ["logs", {}],
      ["top", "domains", "24h", "all"],
      ["trial-results", "kids", "block-common", "24h", "all"],
    ];
    // Every event type but `lagged` (it reads everything), each as widely as core
    // sends it: lists that say they are truncated, data that can't be read.
    const frames: UiEvent[] = [
      truncatedAlertFrame(),
      alertFrame([{ id: 7 }]),
      { type: "edge_status", data: { edge: "e1", event: "hello" } },
      { type: "temp_allow", data: { edges: [], edges_truncated: true } },
      { type: "dnssec", data: null },
      { type: "dnssec_queued", data: {} },
      { type: "lanca", data: { event: "rotated", root: "SHA256:b", previous: "SHA256:a", current: "SHA256:b" } },
      { type: "lanca_served", data: {} },
      jobFrame("bundle_build", "block-common", "end", { dropped: 3 }),
      truncatedRunFrame(),
      feedRunFrame([{ feed: "manual-block", run: 4 }]),
      { type: "bundle_version", data: {} },
    ];
    const marked = new Set<string>();
    for (const frame of frames) {
      const qc = new QueryClient();
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame);
      for (const k of keys) if (qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated) marked.add(JSON.stringify(k));
    }
    // A closed editor's file is marked stale, never read; an open one's editor decides.
    const file = JSON.stringify(qk.manualFile("manual-block"));
    expect(marked.has(file)).toBe(true);
    expect(keys.filter((k) => keptByEvents(k)).map((k) => JSON.stringify(k))).toEqual(keys.map((k) => JSON.stringify(k)).filter((k) => marked.has(k) && k !== file));
    // Not a backtest (read only when Run asks), a manual feed's file or an alert's evidence (their pages decide).
    expect([qk.provider("hagezi", "backtest"), qk.manualFile("manual-block"), qk.alertEvidence(7)].map((k) => keptByEvents(k))).toEqual([false, false, false]);
  });
});
