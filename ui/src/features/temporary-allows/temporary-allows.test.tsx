// Temporary allows (features/temporary-allows): the lists by core's states, the revoke, paging, and
// how the lists stay current (core's temp_allow events; polling only while the event socket is down).
// Tests that came from the old page's round-named files keep their describe titles (TEST-LEDGER.md).
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager, QueryClient, type QueryKey } from "@tanstack/react-query";
import { mockApi, reply, type Call, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { qk } from "@/api/queries";
import { parseAllowsSearch } from "./search";
import { allowStatus } from "./allow-state";

// An allow's state is in its column and, for phone width, once more under the allowed name; a
// stylesheet shows one of the two. These read the column's.
const COLUMN = { ignore: "script, style, [data-slot='state-under-name'] *" };

describe("temporary allows past their first page: only the first page is read again", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const coreError = (status: number, code: string, message: string) => reply(status, { error: { code, message } });

  /** A response the test holds back and sends when it chooses. */
  function held<V>() {
    let send!: (v: V) => void;
    const promise = new Promise<V>((resolve) => {
      send = resolve;
    });
    return { promise, send };
  }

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

  // ---------------------------------------------------------------------------------------------
  // G2

  describe("G1: a paged list past its first page still shows new rows, reading only its first page", () => {
    const allow = (W5["/temp-allows?state=active"] as { items: Rec[] }).items[0];
    const cursor = (W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor;
    const second = { ...allow, allow_id: "a-9", target: "second.example", created_at: "2026-11-24T01:00:00.000000Z" };
    const added = { ...allow, allow_id: "a-10", target: "new.example", created_at: "2026-11-24T02:30:00.000000Z" };

    /** Temporary allows: two pages of active ones; `state.first` decides the first page. */
    function allowsCore(state: { first: () => unknown }) {
      return mockApi([
        {
          method: "GET",
          path: "/temp-allows",
          body: (c: Call) => (c.query.get("state") === "recent" ? { items: [], next_cursor: null } : c.query.get("cursor") ? { items: [second], next_cursor: null } : state.first()),
        },
      ]);
    }
    const active = (calls: Call[]) => gets(calls, "/temp-allows").filter((c) => c.query.get("state") === "active");

    it("polls the first page of temporary allows with two pages loaded: a new allow from the extension shows, the older page stays", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        let withNew = false;
        const { calls } = allowsCore({ first: () => ({ items: withNew ? [added, allow] : [allow], next_cursor: cursor }) });
        const { queryClient } = renderApp("/temporary-allows");
        const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
        await within(table).findByText("ads.example", undefined, T);
        await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
        // One page: TanStack's poll reads it, once.
        let n = active(calls).length;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
        expect(active(calls).slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
        await user.click(screen.getAllByRole("button", { name: "Load more" })[0]!);
        expect(await within(table).findByText("second.example", undefined, T)).toBeInTheDocument();
        // Out of view, nothing is polled.
        n = active(calls).length;
        act(() => focusManager.setFocused(false));
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(active(calls)).toHaveLength(n);
        // Back in view with stale rows: the focus reads the first page.
        act(() => focusManager.setFocused(undefined));
        await waitFor(() => expect(active(calls).slice(n).map((c) => c.query.get("cursor"))).toEqual([null]), T);
        await act(() => vi.advanceTimersByTimeAsync(50));
        n = active(calls).length;
        withNew = true;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(await within(table).findByText("new.example", undefined, T)).toBeInTheDocument();
        expect(within(table).getByText("ads.example")).toBeInTheDocument();
        expect(within(table).getByText("second.example")).toBeInTheDocument();
        // One request per poll: the first page.
        expect(active(calls).slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
        expect(within(table).getAllByRole("row")).toHaveLength(4);
      } finally {
        vi.useRealTimers();
      }
    });

    it("refreshes the first page on focus with two pages loaded (when stale), not every page", async () => {
      const user = userEvent.setup();
      let withNew = false;
      const { calls } = allowsCore({ first: () => ({ items: withNew ? [added, allow] : [allow], next_cursor: cursor }) });
      const { queryClient } = renderApp("/temporary-allows");
      const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
      await within(table).findByText("ads.example", undefined, T);
      await user.click(screen.getAllByRole("button", { name: "Load more" })[0]!);
      await within(table).findByText("second.example", undefined, T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      // Fresh: the focus reads nothing.
      let n = active(calls).length;
      refocus();
      await new Promise((r) => setTimeout(r, 200));
      expect(active(calls)).toHaveLength(n);
      // Stale: leaving reads nothing, coming back reads the first page only.
      act(() => void queryClient.invalidateQueries({ queryKey: qk.tempAllows, refetchType: "none" }));
      withNew = true;
      n = active(calls).length;
      act(() => focusManager.setFocused(false));
      await new Promise((r) => setTimeout(r, 200));
      expect(active(calls)).toHaveLength(n);
      act(() => focusManager.setFocused(true));
      focusManager.setFocused(undefined);
      expect(await within(table).findByText("new.example", undefined, T)).toBeInTheDocument();
      expect(within(table).getByText("second.example")).toBeInTheDocument();
      expect(active(calls).slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
    });

    it("drops a first-page read that a refetch overtook: an allow that ended doesn't come back", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        let hold: ReturnType<typeof held<unknown>> | null = null;
        let ended = false;
        const now = () => ({ items: ended ? [added] : [added, allow], next_cursor: cursor });
        const { calls } = allowsCore({
          first: () => {
            if (!hold) return now();
            const h = hold;
            hold = null;
            return h.promise;
          },
        });
        const { queryClient } = renderApp("/temporary-allows");
        const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
        await within(table).findByText("ads.example", undefined, T);
        await user.click(screen.getAllByRole("button", { name: "Load more" })[0]!);
        await within(table).findByText("second.example", undefined, T);
        const late = held<unknown>();
        hold = late;
        const n = active(calls).length;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        await waitFor(() => expect(active(calls).length).toBe(n + 1), T);
        // The allow ends; an event reads every loaded page again while the poll's read is out.
        ended = true;
        act(() => void queryClient.invalidateQueries({ queryKey: qk.tempAllows }));
        await waitFor(() => expect(within(table).queryByText("ads.example")).toBeNull(), T);
        await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
        // The poll's read, sent before the allow ended, arrives last.
        await act(async () => late.send({ items: [added, allow], next_cursor: cursor }));
        await act(() => vi.advanceTimersByTimeAsync(100));
        expect(within(table).queryByText("ads.example")).toBeNull();
        expect(within(table).getByText("new.example")).toBeInTheDocument();
        expect(within(table).getByText("second.example")).toBeInTheDocument();
      } finally {
        vi.useRealTimers();
      }
    });

    it("sends no first-page read while Load more is out, and drops one that Load more overtakes (its pages replace the data)", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const coreCursor = (s: string) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        const c2 = coreCursor("2026-11-24T01:00:00.000000Z\u001fe-9dc7487d\u001fa-9");
        const c3 = coreCursor("2026-11-24T00:30:00.000000Z\u001fe-9dc7487d\u001fa-8");
        const third = { ...allow, allow_id: "a-8", target: "third.example", created_at: "2026-11-24T00:30:00.000000Z" };
        const fourth = { ...allow, allow_id: "a-7", target: "fourth.example", created_at: "2026-11-24T00:10:00.000000Z" };
        let withNew = false;
        const holds: Record<string, ReturnType<typeof held<unknown>> | undefined> = {};
        const answer = (key: string, value: unknown) => {
          const h = holds[key];
          holds[key] = undefined;
          return h ? h.promise.then(() => value) : value;
        };
        const { calls } = mockApi([
          {
            method: "GET",
            path: "/temp-allows",
            body: (c: Call) => {
              if (c.query.get("state") === "recent") return { items: [], next_cursor: null };
              const at = c.query.get("cursor");
              if (at === cursor) return { items: [second], next_cursor: c2 };
              if (at === c2) return answer("third", { items: [third], next_cursor: c3 });
              if (at === c3) return answer("fourth", { items: [fourth], next_cursor: null });
              return answer("first", { items: withNew ? [added, allow] : [allow], next_cursor: cursor });
            },
          },
        ]);
        const { queryClient } = renderApp("/temporary-allows");
        const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
        await within(table).findByText("ads.example", undefined, T);
        // Only the active allows have more pages.
        const loadMore = () => user.click(screen.getByRole("button", { name: "Load more" }));
        await loadMore();
        await within(table).findByText("second.example", undefined, T);
        await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
        // The poll's read is out when Load more starts; it arrives first.
        const first = held<unknown>();
        const page3 = held<unknown>();
        holds.first = first;
        holds.third = page3;
        withNew = true;
        let n = active(calls).length;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        await waitFor(() => expect(active(calls).length).toBe(n + 1), T);
        // Coming back to the page while it's out sends no second one.
        refocus();
        expect(active(calls)).toHaveLength(n + 1);
        await loadMore();
        await act(async () => first.send(null));
        await act(() => vi.advanceTimersByTimeAsync(100));
        expect(within(table).queryByText("new.example")).toBeNull();
        await act(async () => page3.send(null));
        expect(await within(table).findByText("third.example", undefined, T)).toBeInTheDocument();
        expect(within(table).queryByText("new.example")).toBeNull();
        // Load more is out when the poll comes: no first-page read.
        const page4 = held<unknown>();
        holds.fourth = page4;
        await loadMore();
        n = active(calls).length;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(active(calls)).toHaveLength(n);
        await act(async () => page4.send(null));
        expect(await within(table).findByText("fourth.example", undefined, T)).toBeInTheDocument();
        // The next poll reads the first page and shows the new allow above the four loaded.
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(await within(table).findByText("new.example", undefined, T)).toBeInTheDocument();
        expect(within(table).getAllByRole("row").slice(1).map((r) => (r as HTMLTableRowElement).cells[0]!.querySelector(".font-mono")?.textContent)).toEqual(["new.example", "ads.example", "second.example", "third.example", "fourth.example"]);
      } finally {
        vi.useRealTimers();
      }
    });

    it("shows a failed first-page refresh above the loaded rows, until a refresh succeeds", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        let fail = false;
        const c2 = btoa("2026-11-24T01:00:00.000000Z\u001fe-9dc7487d\u001fa-9").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        mockApi([
          {
            method: "GET",
            path: "/temp-allows",
            refuses: true,
            body: (c: Call) => {
              if (c.query.get("state") === "recent") return { items: [], next_cursor: null };
              if (c.query.get("cursor") === c2) return coreError(503, "unavailable", "the page is gone");
              if (c.query.get("cursor")) return { items: [second], next_cursor: c2 };
              return fail ? coreError(503, "unavailable", "core is busy") : { items: [allow], next_cursor: cursor };
            },
          },
        ]);
        renderApp("/temporary-allows");
        const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
        await within(table).findByText("ads.example", undefined, T);
        await user.click(screen.getByRole("button", { name: "Load more" }));
        await within(table).findByText("second.example", undefined, T);
        fail = true;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(await screen.findByTestId("refetch-error", undefined, T)).toHaveTextContent("core is busy");
        expect(within(table).getByText("ads.example")).toBeInTheDocument();
        expect(within(table).getByText("second.example")).toBeInTheDocument();
        // A failed Load more says its own error, with Retry for that page.
        await user.click(screen.getByRole("button", { name: "Load more" }));
        expect(await screen.findByTestId("next-page-error", undefined, T)).toHaveTextContent("the page is gone");
        expect(screen.getByTestId("next-page-error")).not.toHaveTextContent("core is busy");
        fail = false;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        await waitFor(() => expect(screen.queryByTestId("refetch-error")).toBeNull(), T);
        expect(within(table).getByText("second.example")).toBeInTheDocument();
      } finally {
        vi.useRealTimers();
      }
    });

    it("stops reading once the page is left", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const { calls } = allowsCore({ first: () => ({ items: [allow], next_cursor: cursor }) });
        const { queryClient, router } = renderApp("/temporary-allows");
        const table = await screen.findByRole("table", { name: "Active temporary allows" }, T);
        await within(table).findByText("ads.example", undefined, T);
        await user.click(screen.getByRole("button", { name: "Load more" }));
        await within(table).findByText("second.example", undefined, T);
        await act(() => router.navigate({ to: "/settings" }));
        await screen.findByRole("tab", { name: "Backup and recovery" }, T);
        act(() => void queryClient.invalidateQueries({ queryKey: qk.tempAllows, refetchType: "none" }));
        const n = active(calls).length;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        refocus();
        await act(() => vi.advanceTimersByTimeAsync(100));
        expect(active(calls)).toHaveLength(n);
      } finally {
        vi.useRealTimers();
      }
    });
  });
});

describe("temporary allows read once more when the event socket first opens", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
    onclose: (() => void) | null;
  }
  const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
  const socket = () => sockets().at(-1)!;

  describe("U1: a view that polls only while the event socket is down reads once more when it first opens (Codex UD1)", () => {
    /** Opens the socket once the page's reads have landed, and counts each path's reads from then. */
    async function openAfterReads(calls: Call[], queryClient: QueryClient, paths: string[]) {
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const before = paths.map((p) => gets(calls, p).length);
      act(() => socket().open());
      await pause(300);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      return paths.map((p, i) => gets(calls, p).length - before[i]!);
    }

    it("the temporary allows: one more read", async () => {
      const { calls } = mockApi();
      const { queryClient } = renderApp("/temporary-allows");
      await waitFor(() => expect(gets(calls, "/temp-allows").length).toBeGreaterThan(0), T);
      const lists = new Set(gets(calls, "/temp-allows").map((c) => c.query.toString())).size;
      expect(await openAfterReads(calls, queryClient, ["/temp-allows"])).toEqual([lists]);
    });

  });
});

describe("temporary allows poll only while the event socket is down, and keep their rows on an error", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  /** The refresh options a mounted query's observer resolves to now (functions evaluated against the query). */
  function refreshOf(qc: QueryClient, queryKey: QueryKey) {
    const q = qc.getQueryCache().find({ queryKey, exact: true });
    const o = q?.observers[0]?.options as { refetchInterval?: unknown; refetchOnWindowFocus?: unknown } | undefined;
    const val = (v: unknown) => (typeof v === "function" ? (v as (x: unknown) => unknown)(q) : v);
    return { interval: val(o?.refetchInterval), focus: val(o?.refetchOnWindowFocus) };
  }

  // Z6 (the trial graph charted every edge's would-blocks with a note) is replaced: core 720be97
  // counts them per edge, so the graph follows the edge selector (ui-cf2.test.tsx, P6).

  describe("Z2: temporary allows and DNSSEC results follow core", () => {
    // Core 720be97 sends `temp_allow` and `dnssec` events: the re-reads on edge_status and DNSSEC
    // alerts, and the revoked badge in the active list, are replaced (ui-cf2.test.tsx, P3 and P5).
    it("polls while the event socket isn't open (core's events say what changed once it is), while one page is loaded", async () => {
      mockApi();
      const { queryClient } = renderApp("/temporary-allows");
      await screen.findByRole("table", { name: "Active temporary allows" }, T);
      await waitFor(() => expect(refreshOf(queryClient, ["temp-allows", "active", "all"]).interval).toBe(60_000), T);
      expect(refreshOf(queryClient, ["temp-allows", "recent", "all"]).interval).toBe(60_000);
      act(() => socket().open());
      await waitFor(() => expect(refreshOf(queryClient, ["temp-allows", "active", "all"]).interval).toBe(false), T);
      expect(refreshOf(queryClient, ["temp-allows", "recent", "all"]).interval).toBe(false);
    });
  });

  describe("Z5: paged lists keep their rows on an error", () => {

    it("does the same for temporary allows and DNSSEC results: TanStack's refetch of every page is off past one page (G1 reads the first)", async () => {
      const user = userEvent.setup();
      const allow = { ...(W5["/temp-allows?state=active"] as { items: Rec[] }).items[0] };
      const cursor = (W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor;
      mockApi([
        {
          method: "GET",
          path: "/temp-allows",
          body: (c: Call) =>
            c.query.get("state") === "recent" ? { items: [], next_cursor: null } : c.query.get("cursor") ? { items: [{ ...allow, allow_id: "a-9", target: "second.example" }], next_cursor: null } : { items: [allow], next_cursor: cursor },
        },
      ]);
      const { queryClient } = renderApp("/temporary-allows");
      await screen.findByText("ads.example", undefined, T);
      const key = ["temp-allows", "active", "all"];
      expect(refreshOf(queryClient, key)).toEqual({ interval: 60_000, focus: true });
      await user.click(screen.getByRole("button", { name: "Load more" }));
      expect(await screen.findByText("second.example", undefined, T)).toBeInTheDocument();
      expect(refreshOf(queryClient, key)).toEqual({ interval: false, focus: false });
    });
  });
});

describe("temporary allows: core's events, the revoked state, and who an allow is for", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  /** The refresh interval a mounted query's observer resolves to now. */
  function intervalOf(qc: QueryClient, queryKey: QueryKey) {
    const query = qc.getQueryCache().find({ queryKey, exact: true });
    const v = (query?.observers[0]?.options as { refetchInterval?: unknown } | undefined)?.refetchInterval;
    return typeof v === "function" ? (v as (x: unknown) => unknown)(query) : v;
  }

  describe("live temp_allow events, and what still polls", () => {

    it("shows a revoke's acknowledgement when core's temp_allow event arrives, with no polling while the socket is open", async () => {
      let acked = false;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/temp-allows",
          body: (c: Call) => W5[`/temp-allows?state=${c.query.get("state")}${acked ? " (revoked)" : c.query.get("state") === "active" ? " (revoke pending)" : ""}`],
        },
      ]);
      const { queryClient } = renderApp("/temporary-allows");
      const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
      expect(await within(active).findByText("Revoke requested", COLUMN, T)).toBeInTheDocument();
      act(() => socket().open());
      await waitFor(() => expect(intervalOf(queryClient, ["temp-allows", "active", "all"])).toBe(false), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const n = gets(calls, "/temp-allows").length;
      acked = true;
      const frame = capturedEvent("temp_allow");
      act(() => socket().emit(W5.events.temp_allow!.find((f) => f.type === "temp_allow" && f.data.revoke_acked > 0) ?? frame));
      const recent = screen.getByRole("table", { name: "Recent temporary allows" });
      const row = (await within(recent).findByText("ads.example", undefined, T)).closest("tr")!;
      expect(within(row).getByText("Revoked", COLUMN)).toBeInTheDocument();
      expect(await screen.findByText("No temporary allow is in force.", undefined, T)).toBeInTheDocument();
      // Both lists (every edge's) read once each.
      expect(gets(calls, "/temp-allows").length).toBe(n + 2);
    });

  });

  describe("P5: temporary allows: the revoked state, who an allow is for, and the profile view's allows", () => {
    it("lists a revoked allow under Recent with when the edge acknowledged it, its id, device and address, and no Revoke", async () => {
      mockApi([{ method: "GET", path: "/temp-allows", body: (c: Call) => W5[`/temp-allows?state=${c.query.get("state")} (revoked)`] }]);
      renderApp("/temporary-allows");
      const recent = await screen.findByRole("table", { name: "Recent temporary allows" }, T);
      const row = (await within(recent).findByText("ads.example", undefined, T)).closest("tr")!;
      const badge = within(row).getByText("Revoked", COLUMN);
      expect(badge.closest("[title]")?.getAttribute("title")).toMatch(/confirmed the revoke/);
      expect(within(row).getByText("a-1")).toBeInTheDocument();
      // The device is under the target at phone width and in its own column from tablet width.
      expect(within(row).getAllByText("tablet").length).toBeGreaterThan(0);
      expect(within(row).getByText("192.0.2.10")).toBeInTheDocument();
      // Ended or revoked: the acknowledgement's time with the state, not a blank.
      expect(row.cells[1]!.textContent).toMatch(/^Revokedconfirmed /);
      expect(row.cells[1]!.textContent).not.toContain("—");
      expect(within(row).queryByRole("button", { name: /^Revoke/ })).toBeNull();
      // An expired allow made from an address no client names: the address alone.
      const expired = within(recent).getByText("198.51.100.7").closest("tr")!;
      expect(within(expired).getByText("Expired", COLUMN)).toBeInTheDocument();
      expect(within(expired).getAllByText("192.0.2.11").length).toBeGreaterThan(0);
      expect(within(expired).queryByText(/^from/)).toBeNull();
      // With no allow in force the panel says so in place of the table.
      expect(screen.queryByRole("table", { name: "Active temporary allows" })).toBeNull();
      expect(screen.getByText("No temporary allow is in force.")).toBeInTheDocument();
    });

    it("shows a pending revoke on an active allow, without Revoke; an active allow without one offers it", async () => {
      const pending = (W5["/temp-allows?state=active (revoke pending)"] as { items: Rec[] }).items[0];
      mockApi([{ method: "GET", path: "/temp-allows", body: (c: Call) => (c.query.get("state") === "active" ? { items: [pending, { ...pending, allow_id: "a-8", target: "other.example", revoke_pending: false, revoke_requested_at: null }], next_cursor: null } : { items: [], next_cursor: null }) }]);
      renderApp("/temporary-allows");
      const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
      const row = (await within(active).findByText("ads.example", undefined, T)).closest("tr")!;
      expect(within(row).getByText("Revoke requested", COLUMN)).toBeInTheDocument();
      expect(within(row).queryByRole("button", { name: /^Revoke/ })).toBeNull();
      const other = within(active).getByText("other.example").closest("tr")!;
      expect(within(other).getByRole("button", { name: /^Revoke/ })).toBeInTheDocument();
    });
  });
});

describe("temporary allows: core's state filter, the revoke and paging", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  describe("temporary allows (GET temp-allows)", () => {
    it("lists active and recent allows by core's state filter, and revokes an active one", async () => {
      const user = userEvent.setup();
      const { calls } = mockApi([{ method: "POST", path: /^\/edges\/[^/]+\/allows\/a-1\/revoke$/, body: {} }]);
      renderApp("/temporary-allows");
      const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
      expect(await within(active).findByText("ads.example", undefined, T)).toBeInTheDocument();
      const recent = screen.getByRole("table", { name: "Recent temporary allows" });
      expect(await within(recent).findByText("198.51.100.7", undefined, T)).toBeInTheDocument();
      expect(within(recent).getByText("Expired", COLUMN)).toBeInTheDocument();
      expect(gets(calls, "/temp-allows").map((c) => c.query.get("state")).sort()).toEqual(["active", "recent"]);
      const before = gets(calls, "/temp-allows").length;
      await user.click(within(active).getByRole("button", { name: /^Revoke/ }));
      await user.click(await screen.findByRole("button", { name: "Revoke" }));
      await waitFor(() => expect(mutations(calls).some((c) => /\/allows\/a-1\/revoke$/.test(c.path))).toBe(true), T);
      await waitFor(() => expect(gets(calls, "/temp-allows").length).toBeGreaterThan(before), T);
    });

    it("shows a pending revoke and pages with core's cursor", async () => {
      const user = userEvent.setup();
      const one = W5["/temp-allows?state=active"] as { items: Rec[] };
      const pending = { ...one.items[0], revoke_requested_at: "2026-11-24T02:20:00.000000Z", revoke_pending: true };
      const second = { ...one.items[0], allow_id: "a-9", target: "second.example" };
      // A cursor core gave (core refuses one it didn't: 400 bad cursor).
      const cursor = (W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/temp-allows",
          body: (c: Call) =>
            c.query.get("state") === "recent" ? { items: [], next_cursor: null } : c.query.get("cursor") === cursor ? { items: [second], next_cursor: null } : { items: [pending], next_cursor: cursor },
        },
      ]);
      renderApp("/temporary-allows");
      const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
      expect(await within(active).findByText("Revoke requested", COLUMN, T)).toBeInTheDocument();
      expect(within(active).queryByRole("button", { name: /^Revoke/ })).toBeNull();
      await user.click(screen.getByRole("button", { name: "Load more" }));
      expect(await within(active).findByText("second.example", undefined, T)).toBeInTheDocument();
      expect(gets(calls, "/temp-allows").some((c) => c.query.get("cursor") === cursor && c.query.get("state") === "active")).toBe(true);
    });
  });
});

// ---------------------------------------------------------------------------------------------
// The rebuilt page (DESIGN §11): what a temporary allow is and where one is made, the revoke with
// what it does and to whom, and the edge shown kept in the URL.

describe("the temporary allows page", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const one = (W5["/temp-allows?state=active"] as { items: Rec[] }).items[0]!;

  it("says what an allow does, where one is made, and that Picket can only revoke one from here", async () => {
    mockApi();
    renderApp("/temporary-allows");
    expect(await screen.findByRole("heading", { name: "Temporary allows" }, T)).toBeInTheDocument();
    expect(screen.getByText(/lets one device reach a blocked name or address for a limited time/)).toBeInTheDocument();
    expect(screen.getByText(/A device makes one for itself from the block page or the browser extension/)).toBeInTheDocument();
    expect(screen.getByText(/Picket cannot make one for a device from here yet; it can\s+revoke one\./)).toBeInTheDocument();
    // No control that would make one.
    expect(screen.queryByRole("button", { name: /^(Add|New|Create|Allow)/ })).toBeNull();
  });

  it("asks before a revoke, naming the device that loses the allow and when it takes effect, and says what was requested", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: /^\/edges\/[^/]+\/allows\/a-1\/revoke$/, body: {} }]);
    renderApp("/temporary-allows");
    const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
    await user.click(await within(active).findByRole("button", { name: "Revoke ads.example for tablet" }, T));
    const confirm = await screen.findByRole("alertdialog", { name: "Revoke the allow for ads.example?" }, T);
    expect(confirm).toHaveTextContent(/is blocked again for this device as soon as the edge .* applies the revoke/);
    expect(confirm).toHaveTextContent(/An edge that is offline applies it\s+when it reconnects; until then the allow stays in force and shows as Revoke requested/);
    expect(within(confirm).getByRole("link", { name: /tablet/ })).toHaveAttribute("href", "/devices/tablet");
    // Nothing is sent until the reader confirms.
    expect(mutations(calls)).toHaveLength(0);
    await user.click(within(confirm).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(mutations(calls)).toHaveLength(1), T);
    expect(await screen.findByText(/^Revoke requested: ads\.example for tablet\. It stays in force until .* confirms\.$/, undefined, T)).toBeInTheDocument();
  });

  it("says a revoke that failed was not requested, and keeps the allow as it was", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: /^\/edges\/[^/]+\/allows\/a-1\/revoke$/, status: 500, body: { error: { code: "internal", message: "store is busy" } } }]);
    renderApp("/temporary-allows");
    const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
    await user.click(await within(active).findByRole("button", { name: /^Revoke/ }, T));
    const reads = gets(calls, "/temp-allows").length;
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText(/The revoke of ads\.example for tablet was not requested/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/store is busy/)).toBeInTheDocument();
    expect(within(active).getByText("Active", COLUMN)).toBeInTheDocument();
    // Nothing says the row is out of date: the lists are not read again.
    expect(gets(calls, "/temp-allows")).toHaveLength(reads);
  });

  it("a revoke refused because the allow has ended reads the lists again: the row is not left Active with a Revoke button", async () => {
    const user = userEvent.setup();
    let ended = false;
    mockApi([
      {
        method: "GET",
        path: "/temp-allows",
        body: (c: Call) => ({ items: c.query.get("state") === "active" ? (ended ? [] : [one]) : ended ? [{ ...one, state: "expired" }] : [], next_cursor: null }),
      },
      { method: "POST", path: /^\/edges\/[^/]+\/allows\/a-1\/revoke$/, status: 409, body: () => ((ended = true), { error: { code: "conflict", message: "the allow has ended" } }) },
    ]);
    renderApp("/temporary-allows");
    const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
    await user.click(await within(active).findByRole("button", { name: /^Revoke/ }, T));
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText(/The revoke of ads\.example for tablet was not requested/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/the allow has ended/)).toBeInTheDocument();
    const recent = await screen.findByRole("table", { name: "Recent temporary allows" }, T);
    expect(await within(recent).findByText("Expired", COLUMN, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("table", { name: "Active temporary allows" })).toBeNull(), T);
    expect(screen.queryByRole("button", { name: /^Revoke/ })).toBeNull();
  });

  it("shows one edge's allows when the URL names an edge, and asks core for that edge", async () => {
    const { calls } = mockApi();
    renderApp(`/temporary-allows?edge=${String(one.edge)}`);
    await screen.findByRole("table", { name: "Active temporary allows" }, T);
    await waitFor(() => expect(gets(calls, "/temp-allows").length).toBeGreaterThanOrEqual(2), T);
    for (const c of gets(calls, "/temp-allows")) expect(c.query.get("edge")).toBe(one.edge);
  });

  it("links an allow's device to its page and to its queries for the allowed name; an address-only device by its key too", async () => {
    const byAddress = { ...one, allow_id: "a-2", device: null, source_addr: "192.0.2.77", target: "cdn.example" };
    mockApi([{ method: "GET", path: "/temp-allows", body: (c: Call) => (c.query.get("state") === "active" ? { items: [one, byAddress], next_cursor: null } : { items: [], next_cursor: null }) }]);
    renderApp("/temporary-allows");
    const active = await screen.findByRole("table", { name: "Active temporary allows" }, T);
    const rows = within(active).getAllByRole("row").slice(1);
    expect(within(rows[0]!).getByRole("link", { name: "tablet" })).toHaveAttribute("href", "/devices/tablet");
    const named = within(rows[0]!).getByRole("link", { name: "Its queries for this name and below" }).getAttribute("href")!;
    expect(named).toContain("device=tablet");
    expect(named).toContain("name=ads.example");
    expect(within(rows[1]!).getByText("Known by its source address")).toBeInTheDocument();
    // The address is the device's key: core's device filter matches it (A-60).
    const address = within(rows[1]!).getByRole("link", { name: "Its queries for this name and below" }).getAttribute("href")!;
    expect(address).toContain("device=192.0.2.77");
    expect(address).not.toContain("source=");
    // Nothing in force is said as that, not as an empty table.
    expect(screen.getByText("No temporary allow ended recently.")).toBeInTheDocument();
  });

  it("puts each state in words: a revoke not confirmed yet is still in force (unit)", () => {
    expect(allowStatus({ state: "active", revoke_pending: false })).toMatchObject({ label: "Active", tone: "ok" });
    expect(allowStatus({ state: "active", revoke_pending: true })).toMatchObject({ label: "Revoke requested", tone: "attention" });
    expect(allowStatus({ state: "active", revoke_pending: true }).help).toMatch(/^Still in force/);
    expect(allowStatus({ state: "revoked", revoke_pending: false }).label).toBe("Revoked");
    expect(allowStatus({ state: "expired", revoke_pending: false }).label).toBe("Expired");
    expect(allowStatus({ state: "ended", revoke_pending: false }).label).toBe("Ended");
    expect(parseAllowsSearch({ edge: "e-1", allow: "a-1", other: 1 })).toEqual({ edge: "e-1", allow: "a-1" });
  });
});
