// A paged list joins a fresh first page to the pages loaded (withHead), and past its first page
// still shows new rows, reading only its first page.
import { describe, expect, it } from "vitest";
import type * as React from "react";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, QueryClient, QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { usePagedList, withHead } from "@/api/queries";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

/** The window losing and regaining focus. */
function refocus() {
  act(() => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
  });
  focusManager.setFocused(undefined);
}

// ---------------------------------------------------------------------------------------------
// G1

type P = { items: { id: string }[]; next_cursor: string | null };
const page = (ids: string[], next: string | null): P => ({ items: ids.map((id) => ({ id })), next_cursor: next });
const data = (...pages: P[]): InfiniteData<P, string | undefined> => ({ pages, pageParams: pages.map((_, i) => (i === 0 ? undefined : `c${i}`)) });
const rows = (d: InfiniteData<P, string | undefined>) => d.pages.flatMap((p) => p.items.map((r) => r.id));
const byId = (r: { id: string }) => r.id;

// ---------------------------------------------------------------------------------------------
// G2

describe("joining a fresh first page to the loaded pages (withHead)", () => {
  it("puts new rows first and keeps the rows they pushed out of the first page, then the older pages", () => {
    const d = withHead(data(page(["5", "4", "3"], "c1"), page(["2", "1"], "c2")), page(["7", "6", "5"], "x"), byId);
    expect(rows(d)).toEqual(["7", "6", "5", "4", "3", "2", "1"]);
    // The first page continues where the loaded first page did; the next pages stay as loaded.
    expect(d.pages.map((p) => p.next_cursor)).toEqual(["c1", "c2"]);
    expect(d.pageParams).toEqual([undefined, "c1"]);
  });

  it("drops a row the fresh page no longer has above its last row, and keeps changes to the rows it has", () => {
    const d = withHead(
      data(page(["5", "4", "3"], "c1"), page(["2", "1"], null)),
      { items: [{ id: "6" }, { id: "5", state: "x" } as never, { id: "3" }], next_cursor: "x" },
      byId,
    );
    expect(rows(d)).toEqual(["6", "5", "3", "2", "1"]);
    expect(d.pages[0]!.items[1]).toEqual({ id: "5", state: "x" });
  });

  it("joins at the last shared row in an older page: rows that left the list there are dropped, none twice", () => {
    // 5, 4 and 3 left the list (e.g. allows that ended); the fresh page reaches into page 2.
    const d = withHead(data(page(["5", "4", "3"], "c1"), page(["2", "1", "0"], "c2"), page(["-1"], null)), page(["6", "2", "1"], "x"), byId);
    expect(rows(d)).toEqual(["6", "2", "1", "0", "-1"]);
    expect(d.pages).toHaveLength(2);
    expect(d.pages[0]!.next_cursor).toBe("c2");
    expect(d.pageParams).toEqual([undefined, "c2"]);
    // Joined in the last page with rows after the shared one: Load more goes on after those.
    const e = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], "c2")), page(["5", "4", "2"], "after-2"), byId);
    expect(rows(e)).toEqual(["5", "4", "2", "1"]);
    expect(e.pages.map((p) => p.next_cursor)).toEqual(["c2"]);
  });

  it("goes on from the fresh page's cursor when it reaches the last loaded row (Load more reads nothing twice)", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2"], null)), page(["5", "4", "2"], "after-2"), byId);
    expect(rows(d)).toEqual(["5", "4", "2"]);
    expect(d.pages).toHaveLength(1);
    expect(d.pages[0]!.next_cursor).toBe("after-2");
  });

  it("takes a fresh page with nothing after it as the whole list", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], null)), page(["5", "3"], null), byId);
    expect(rows(d)).toEqual(["5", "3"]);
    expect(d.pages[0]!.next_cursor).toBeNull();
  });

  it("starts again from a fresh page that shares no row with the loaded ones (more new rows than a page)", () => {
    const d = withHead(data(page(["4", "3"], "c1"), page(["2", "1"], null)), page(["9", "8"], "after-8"), byId);
    expect(rows(d)).toEqual(["9", "8"]);
    expect(d.pages[0]!.next_cursor).toBe("after-8");
    expect(d.pageParams).toEqual([undefined]);
  });
});

describe("a paged list past its first page still shows new rows, reading only its first page", () => {

  it("and for the query log: the focus reads the newest records with older ones loaded, keeping them", async () => {
    const user = userEvent.setup();
    const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
    const all = (W5["/logs"] as { items: Rec[] }).items;
    const older = { items: [all.at(-1)], next_cursor: null };
    const newest = { ...all[0], id: "bmV3ZXN0", seq: 10, qname: "newest.example", ts: "2026-11-24T02:12:08.238000Z" };
    let withNew = false;
    const { calls } = mockApi([
      { method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : withNew ? { items: [newest, ...first.items.slice(0, 2)], next_cursor: first.next_cursor } : first) },
    ]);
    const { queryClient } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    withNew = true;
    const n = gets(calls, "/logs").length;
    refocus();
    expect(await screen.findByText("newest.example", undefined, T)).toBeInTheDocument();
    // The third record, pushed out of the newest page, and the older page stay.
    for (const r of [...first.items, ...older.items]) expect(screen.getAllByText(String((r as Rec).qname)).length).toBeGreaterThan(0);
    expect(gets(calls, "/logs").slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
  });

  it("reads the first page of the search shown, after the search changed", async () => {
    const user = userEvent.setup();
    const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
    const all = (W5["/logs"] as { items: Rec[] }).items;
    const older = { items: [all.at(-1)], next_cursor: null };
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : first) }]);
    const { queryClient, router } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await act(() => router.navigate({ to: "/query-log", search: { decision: "block" } as never }));
    await waitFor(() => expect(gets(calls, "/logs").at(-1)?.query.get("decision")).toBe("block"), T);
    await user.click(await screen.findByRole("button", { name: "Load older records" }, T));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    const n = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(gets(calls, "/logs")).toHaveLength(n + 1), T);
    expect(gets(calls, "/logs").slice(n).map((c) => [c.query.get("cursor"), c.query.get("decision")])).toEqual([[null, "block"]]);
  });

  it("cancels a first-page read still out when the list goes (usePagedList)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 15_000 } } });
    const signals: AbortSignal[] = [];
    const fetchPage = (cursor: string | undefined, signal: AbortSignal): Promise<P> => {
      if (cursor) return Promise.resolve(page(["1"], null));
      signals.push(signal);
      return signals.length === 1 ? Promise.resolve(page(["2"], "c1")) : new Promise<P>(() => undefined);
    };
    const wrapper = ({ children }: { children: React.ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
    const { result, unmount } = renderHook(() => usePagedList({ queryKey: ["list"], fetchPage, rowKey: byId }), { wrapper });
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1));
    await act(() => result.current.fetchNextPage());
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(2));
    act(() => void qc.invalidateQueries({ queryKey: ["list"], refetchType: "none" }));
    refocus();
    expect(signals).toHaveLength(2);
    expect(signals[1]!.aborted).toBe(false);
    unmount();
    expect(signals[1]!.aborted).toBe(true);
    qc.clear();
  });

});
