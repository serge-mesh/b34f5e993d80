// DNSSEC audit (features/dnssec): results by outcome, the queue, paging, and how both stay current
// (core's dnssec and dnssec_queued events; polling only while the event socket is down).
// Tests that came from the old page's round-named files keep their describe titles (TEST-LEDGER.md).
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, type QueryKey } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { applyEvent } from "@/api/events";
import { qk, PAGED_EVENT_GAP_MS } from "@/api/queries";
import { alertFrame, truncatedAlertFrame } from "@/test/events";
import type { DnssecQueue } from "@/api/types";
import { OUTCOME } from "./dnssec-page";
import { OUTCOMES, parseDnssecSearch } from "./search";

describe("DNSSEC results past their first page: only the first page is read again", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  // ---------------------------------------------------------------------------------------------
  // G1

  // ---------------------------------------------------------------------------------------------
  // G2

  describe("G1: a paged list past its first page still shows new rows, reading only its first page", () => {

    it("does the same for DNSSEC results: a new result shows by polling with older results loaded", async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      try {
        const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
        const result = (id: number, name: string) => ({
          id,
          name,
          qtype: "A",
          outcome: "bogus",
          kind: "signature",
          zone: "example",
          ede: 6,
          ede_text: "DNSSEC Bogus",
          proof: null,
          group: "default",
          edges: [],
          clients: [],
          groups: [],
          answer_id: null,
          received_at: null,
          at: "2026-11-24T02:12:00.000000Z",
        });
        let withNew = false;
        const { calls } = mockApi([
          {
            method: "GET",
            path: "/dnssec/results",
            body: (c: Call) =>
              c.query.get("cursor") ? { items: [result(5, "older.example")], next_cursor: null } : { items: withNew ? [result(9, "fresh.example"), result(8, "first.example")] : [result(8, "first.example")], next_cursor: "8" },
          },
        ]);
        renderApp("/dnssec");
        await screen.findByText("first.example", undefined, T);
        await user.click(screen.getByRole("button", { name: "Load older results" }));
        await screen.findByText("older.example", undefined, T);
        const n = gets(calls, "/dnssec/results").length;
        withNew = true;
        await act(() => vi.advanceTimersByTimeAsync(61_000));
        expect(await screen.findByText("fresh.example", undefined, T)).toBeInTheDocument();
        expect(screen.getByText("older.example")).toBeInTheDocument();
        expect(gets(calls, "/dnssec/results").slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
      } finally {
        vi.useRealTimers();
      }
    });

  });
});

describe("the DNSSEC queue and results read once more when the event socket first opens", () => {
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

    it("the DNSSEC queue and results: one more read each, then none (events keep them fresh)", async () => {
      const { calls } = mockApi();
      const { queryClient } = renderApp("/dnssec");
      await screen.findByRole("table", { name: "DNSSEC queue" }, T);
      await waitFor(() => expect(gets(calls, "/dnssec/results").length).toBeGreaterThan(0), T);
      expect(await openAfterReads(calls, queryClient, ["/dnssec/queue", "/dnssec/results"])).toEqual([1, 1]);
      const reads = [gets(calls, "/dnssec/queue").length, gets(calls, "/dnssec/results").length];
      await pause(300);
      expect([gets(calls, "/dnssec/queue").length, gets(calls, "/dnssec/results").length]).toEqual(reads);
    });

    it("the queue's first read still out when the socket opens: it lands, then one more read follows", async () => {
      let release: () => void = () => {};
      const held = new Promise<void>((r) => (release = r));
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/dnssec/queue",
          body: async () => {
            if (gets(calls, "/dnssec/queue").length === 1) await held;
            return { depth: 0, items: [], crosscheck_depth: 0, crosscheck: [] };
          },
        },
      ]);
      const { queryClient } = renderApp("/dnssec");
      await waitFor(() => expect(gets(calls, "/dnssec/queue").length).toBe(1), T);
      act(() => socket().open());
      await pause(200);
      expect(gets(calls, "/dnssec/queue").length).toBe(1);
      release();
      await waitFor(() => expect(gets(calls, "/dnssec/queue").length).toBe(2), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      await pause(200);
      expect(gets(calls, "/dnssec/queue").length).toBe(2);
    });

  });
});

describe("DNSSEC events faster than one read of the queue", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
  const socket = () => sockets().at(-1)!;

  /** Renders the app at `path` and opens its event socket. */
  async function renderLive(path: string) {
    const before = sockets().length;
    const app = renderApp(path);
    await waitFor(() => expect(sockets().length).toBeGreaterThan(before), T);
    act(() => socket().open());
    return app;
  }

  /** Emits `frame()` every `ms` until the returned stop is called. */
  function stream(frame: () => unknown, ms: number): () => void {
    const timer = setInterval(() => act(() => socket().emit(frame())), ms);
    return () => clearInterval(timer);
  }

  describe("V1: a stream of events faster than one read", () => {
    it("DNSSEC events every 100 ms against 150 ms queue reads: the queue shows during the stream, and each later read lands too (Codex FC1, scaled)", async () => {
      const queue = W5["/dnssec/queue"] as { depth: number };
      let n = 0;
      let out = 0;
      let most = 0;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/dnssec/queue",
          body: async () => {
            most = Math.max(most, ++out);
            const answer = { ...queue, depth: 100 + ++n };
            await pause(150);
            out--;
            return answer;
          },
        },
      ]);
      const { queryClient } = await renderLive("/dnssec");
      let k = 0;
      const stop = stream(() => ({ type: "dnssec", data: { outcomes: { secure: 1 }, results: ++k } }), 100);
      try {
        // The first read's answer shows, not one replaced by the next event's read.
        expect(await screen.findByRole("table", { name: "DNSSEC queue" }, T)).toBeInTheDocument();
        expect(screen.getByText(/^101 queued/)).toBeInTheDocument();
        // Each event during a read reads once more after it: the reads that follow land as well.
        expect(await screen.findByText(/^103 queued/, undefined, T)).toBeInTheDocument();
      } finally {
        stop();
      }
      // One read at a time (none stacked on core), and none once the events end.
      expect(most).toBe(1);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const after = gets(calls, "/dnssec/queue").length;
      await pause(300);
      expect(gets(calls, "/dnssec/queue")).toHaveLength(after);
    });

  });
});

describe("a dnssec event reads only the results lists it concerns", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  describe("V3: a dnssec event reads only the results lists it concerns, the newest page alone past one page", () => {
    const row = (id: number, outcome = "bogus") => ({ id, name: `n${id}.example.`, qtype: "A", outcome, group: "default", at: "2026-11-24T00:00:00Z", edges: [], clients: [], groups: [] });
    /** Results newest first, 100 a page; `newest` is the id of the newest; `delay` holds each page back. */
    function results() {
      const s = { newest: 1000, delay: 0 };
      const route = {
        method: "GET",
        path: "/dnssec/results",
        body: async (c: Call) => {
          if (s.delay) await pause(s.delay);
          const top = c.query.get("cursor") ? Number(c.query.get("cursor")) : s.newest + 1;
          const items = Array.from({ length: 100 }, (_, i) => row(top - 1 - i, c.query.get("outcome") ?? "bogus"));
          return { items, next_cursor: String(top - 100) };
        },
      };
      return { s, route };
    }
    async function loadPages(calls: Call[], qc: QueryClient, n: number) {
      const user = userEvent.setup();
      await waitFor(() => expect(gets(calls, "/dnssec/results").length).toBeGreaterThan(0), T);
      await waitFor(() => expect(qc.isFetching()).toBe(0), T);
      for (let i = 1; i < n; i++) {
        await user.click(await screen.findByRole("button", { name: "Load older results" }, T));
        await waitFor(() => expect(qc.isFetching()).toBe(0), T);
      }
    }

    it("reads the newest page alone for a list with three pages loaded, and joins it to them", async () => {
      const { s, route } = results();
      const { calls } = mockApi([route]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 3);
      expect(screen.getByText("n701.example.")).toBeInTheDocument();
      const n = gets(calls, "/dnssec/results").length;
      s.newest = 1002;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 2, outcomes: { bogus: 2 } } }));
      expect(await screen.findByText("n1002.example.", undefined, T)).toBeInTheDocument();
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      expect(gets(calls, "/dnssec/results").slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
      // The older pages stay as loaded.
      expect(screen.getByText("n701.example.")).toBeInTheDocument();
    });

    it("reads nothing for outcomes the list doesn't show; every outcome's list reads", async () => {
      const user = userEvent.setup();
      const { route } = results();
      const { calls } = mockApi([route]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 1);
      const n = gets(calls, "/dnssec/results").length;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 3, outcomes: { secure: 2, insecure: 1 } } }));
      await pause(300);
      expect(gets(calls, "/dnssec/results").length).toBe(n);
      await user.click(screen.getByRole("combobox", { name: "Outcome" }));
      await user.click(await screen.findByRole("option", { name: "Every outcome" }, T));
      await waitFor(() => expect(gets(calls, "/dnssec/results").at(-1)!.query.get("outcome")).toBeNull(), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const m = gets(calls, "/dnssec/results").length;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 1, outcomes: { secure: 1 } } }));
      await waitFor(() => expect(gets(calls, "/dnssec/results").length).toBe(m + 1), T);
    });

    it("under an event a second and slow pages, reads don't cancel each other: the list updates during the burst, throttled", async () => {
      const { s, route } = results();
      const { calls } = mockApi([route]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 3);
      s.delay = 150;
      const n = gets(calls, "/dnssec/results").length;
      const t0 = Date.now();
      for (let i = 0; i < 8; i++) {
        s.newest++;
        act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 1, outcomes: { bogus: 1 } } }));
        await pause(400);
      }
      // Seen while the events still come (3.2 s of them).
      expect(screen.getAllByText(/^n100[4-8]\.example\.$/).length).toBeGreaterThan(0);
      const reads = gets(calls, "/dnssec/results").length - n;
      expect(reads).toBeGreaterThanOrEqual(2);
      // One read per gap at most (3.2 s of events: 2 reads, or more should the host stall).
      expect(reads).toBeLessThanOrEqual(Math.ceil((Date.now() - t0) / PAGED_EVENT_GAP_MS) + 1);
      // The last event's results show once the throttle lets the trailing read through.
      expect(await screen.findByText("n1008.example.", undefined, T)).toBeInTheDocument();
    }, 30_000);

    it("a newest-page read dropped because the list changed meanwhile is made again", async () => {
      const user = userEvent.setup();
      const { s, route } = results();
      let hold = false;
      let release: (() => void) | null = null;
      const held = {
        ...route,
        body: async (c: Call) => {
          if (hold && !c.query.get("cursor")) {
            hold = false;
            await new Promise<void>((ok) => (release = ok));
          }
          return route.body(c);
        },
      };
      const { calls } = mockApi([held]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 2);
      hold = true;
      s.newest = 1001;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 1, outcomes: { bogus: 1 } } }));
      await waitFor(() => expect(release).not.toBeNull(), T);
      // A third page lands while the newest page is out: that read no longer fits the list.
      await user.click(screen.getByRole("button", { name: "Load older results" }));
      expect(await screen.findByText("n701.example.", undefined, T)).toBeInTheDocument();
      act(() => release!());
      expect(await screen.findByText("n1001.example.", undefined, T)).toBeInTheDocument();
      expect(screen.getByText("n701.example.")).toBeInTheDocument();
    });

    it("events while a read is due add none: one read per gap, then quiet", async () => {
      const { s, route } = results();
      const { calls } = mockApi([route]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 3);
      const n = gets(calls, "/dnssec/results").length;
      const reads = () => gets(calls, "/dnssec/results").length - n;
      const event = () => {
        s.newest++;
        act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 1, outcomes: { bogus: 1 } } }));
      };
      // The throttle's clock stands still (its timers stay real): every later event falls within the
      // first read's gap, however slowly a loaded host renders that read.
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        event();
        await screen.findByText("n1001.example.", undefined, T);
        expect(reads()).toBe(1);
        for (let i = 0; i < 3; i++) {
          event();
          await pause(50);
        }
        expect(await screen.findByText("n1004.example.", undefined, { timeout: PAGED_EVENT_GAP_MS + T.timeout })).toBeInTheDocument();
        expect(reads()).toBe(2);
        await pause(PAGED_EVENT_GAP_MS + 500);
        expect(reads()).toBe(2);
      } finally {
        vi.useRealTimers();
      }
    }, 30_000);


    it("an event while older results are loading waits for them, and doesn't cancel the load", async () => {
      const user = userEvent.setup();
      const { s, route } = results();
      let release: (() => void) | null = null;
      const held = {
        ...route,
        body: async (c: Call) => {
          if (c.query.get("cursor")) await new Promise<void>((ok) => (release = ok));
          return route.body(c);
        },
      };
      const { calls } = mockApi([held]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 1);
      await user.click(screen.getByRole("button", { name: "Load older results" }));
      await waitFor(() => expect(release).not.toBeNull(), T);
      s.newest = 1001;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 1, outcomes: { bogus: 1 } } }));
      await pause(100);
      act(() => release!());
      expect(await screen.findByText("n801.example.", undefined, T)).toBeInTheDocument();
      expect(await screen.findByText("n1001.example.", undefined, T)).toBeInTheDocument();
      expect(screen.getByText("n801.example.")).toBeInTheDocument();
    });

    it("a list with one page loaded reads it again whole: rows pushed past the page leave", async () => {
      const { s, route } = results();
      const { calls } = mockApi([route]);
      const { queryClient } = renderApp("/dnssec");
      await loadPages(calls, queryClient, 1);
      expect(screen.getByText("n901.example.")).toBeInTheDocument();
      s.newest = 1002;
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 2, outcomes: { bogus: 2 } } }));
      expect(await screen.findByText("n1002.example.", undefined, T)).toBeInTheDocument();
      expect(screen.queryByText("n901.example.")).toBeNull();
      // The header and a page of 100.
      expect(within(screen.getByRole("table", { name: "DNSSEC results" })).getAllByRole("row")).toHaveLength(101);
    });
  });
});

describe("DNSSEC results and the queue follow core's events, and poll only without them", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

  describe("live dnssec events, and what still polls", () => {

    it("reads DNSSEC results and the queue again on a dnssec event; dnssec_queued reads the queue alone; alerts of any kind neither (core a3eb6d5)", async () => {
      const { calls } = mockApi();
      const { queryClient } = renderApp("/dnssec");
      await screen.findByRole("table", { name: "DNSSEC queue" }, T);
      await waitFor(() => expect(gets(calls, "/dnssec/results").length).toBeGreaterThan(0), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const results = () => gets(calls, "/dnssec/results").length;
      const queue = () => gets(calls, "/dnssec/queue").length;
      const [r0, q0] = [results(), queue()];
      act(() => applyEvent(queryClient, alertFrame([{ id: 99, kind: "edge_offline" }])));
      await pause(300);
      expect([results(), queue()]).toEqual([r0, q0]);
      act(() => applyEvent(queryClient, { type: "dnssec", data: { results: 2, outcomes: { bogus: 1, secure: 1 } } }));
      await waitFor(() => expect([results(), queue()]).toEqual([r0 + 1, q0 + 1]), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      // A cross-check that ends sends dnssec_queued (crosscheck_ended); its upstream_disagrees alert
      // and a bogus result's alert read neither list.
      act(() => applyEvent(queryClient, truncatedAlertFrame([{ id: 97, kind: "upstream_disagrees" }, { id: 98, kind: "dnssec_bogus" }])));
      await pause(300);
      expect([results(), queue()]).toEqual([r0 + 1, q0 + 1]);
      act(() => applyEvent(queryClient, { type: "dnssec_queued", data: { ...capturedEvent("dnssec_queued").data, crosscheck_ended: 1 } }));
      await waitFor(() => expect(queue()).toBe(q0 + 2), T);
      await pause(300);
      expect(results()).toBe(r0 + 1);
    });

    it("polls DNSSEC results and the queue only while the socket is down, even while the queue holds checks (every change to it sends an event: core a3eb6d5)", async () => {
      let queue = W5["/dnssec/queue"] as DnssecQueue;
      expect(queue.depth).toBeGreaterThan(0);
      mockApi([{ method: "GET", path: "/dnssec/queue", body: () => queue }]);
      const { queryClient } = renderApp("/dnssec");
      await screen.findByRole("table", { name: "DNSSEC queue" }, T);
      await waitFor(() => expect(intervalOf(queryClient, [...qk.dnssecResults, "bogus"])).toBe(60_000), T);
      expect(intervalOf(queryClient, qk.dnssecQueue)).toBe(60_000);
      act(() => socket().open());
      await waitFor(() => expect(intervalOf(queryClient, [...qk.dnssecResults, "bogus"])).toBe(false), T);
      // Checks queued: their retries, waits and ends send dnssec_queued now.
      expect(intervalOf(queryClient, qk.dnssecQueue)).toBe(false);
      queue = { ...queue, depth: 0, items: [], crosscheck_depth: 0, crosscheck_items: [] };
      await act(() => queryClient.invalidateQueries({ queryKey: qk.dnssecQueue }));
      await waitFor(() => expect(screen.getByText(/^0 queued/)).toBeInTheDocument(), T);
      expect(intervalOf(queryClient, qk.dnssecQueue)).toBe(false);
      // The socket closes: both poll again, whatever the queue holds.
      act(() => (socket() as unknown as { onclose: () => void }).onclose());
      await waitFor(() => expect(intervalOf(queryClient, qk.dnssecQueue)).toBe(60_000), T);
      expect(intervalOf(queryClient, [...qk.dnssecResults, "bogus"])).toBe(60_000);
    });

  });
});

describe("dnssec_queued reads the queue alone", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  interface FakeSocket {
    open(): void;
    emit(data: unknown): void;
  }
  const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;

  /** The keys of `keys` a query client marks stale. */
  const staleOf = (qc: QueryClient, keys: (readonly unknown[])[]) => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));

  describe("P4: dnssec_queued (coalesced)", () => {
    it("dnssec_queued reads the DNSSEC queue again, not the results", async () => {
      const { calls } = mockApi();
      const { queryClient } = renderApp("/dnssec");
      await screen.findByRole("table", { name: "DNSSEC queue" }, T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      act(() => socket().open());
      // The socket's first open reads both once more (events keep them fresh: api/events.ts keptByEvents).
      await waitFor(() => expect(gets(calls, "/dnssec/queue").length).toBeGreaterThan(1), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      const [r0, q0] = [gets(calls, "/dnssec/results").length, gets(calls, "/dnssec/queue").length];
      const frame = capturedEvent("dnssec_queued");
      // Core a3eb6d5 counts every change to the queue: here a check queued, then waiting for an
      // edge DoH listener (the capture's core has none).
      expect(frame.data).toEqual({ validation: 1, crosscheck: 0, joined: 0, retried: 0, waiting: 1, crosscheck_retried: 0, crosscheck_ended: 0, dropped: 0, stamped: 0 });
      act(() => socket().emit(frame));
      await waitFor(() => expect(gets(calls, "/dnssec/queue")).toHaveLength(q0 + 1), T);
      await pause(300);
      expect(gets(calls, "/dnssec/results")).toHaveLength(r0);
      const qc = new QueryClient();
      const keys = [qk.dnssecQueue, [...qk.dnssecResults, "all"], qk.settings];
      for (const k of keys) qc.setQueryData(k, {});
      applyEvent(qc, frame);
      expect(staleOf(qc, keys)).toEqual(["dnssec-queue"]);
    });
  });
});

describe("DNSSEC: the queue, results by outcome, and paging", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  describe("DNSSEC (GET dnssec/queue, GET dnssec/results)", () => {
    const bogus = {
      id: 41,
      name: "www.dnssec-failed.org",
      qtype: "A",
      outcome: "bogus",
      kind: "answer",
      zone: "dnssec-failed.org",
      ede: 6,
      ede_text: "DNSSEC Bogus",
      proof: "rrsig has expired",
      group: "cloudflare",
      edges: ["e-9dc7487d"],
      clients: ["tablet"],
      groups: ["cloudflare"],
      answer_id: "4575132879dd0098",
      received_at: "2026-11-24T02:12:01.238000Z",
      at: "2026-11-24T02:13:30.000000Z",
    };

    it("shows the queue with its depth and what shares each check", async () => {
      mockApi();
      renderApp("/dnssec");
      const q = await screen.findByRole("table", { name: "DNSSEC queue" }, T);
      expect(within(q).getByText("www.example.com")).toBeInTheDocument();
      expect(within(q).getByText("Logged answer")).toBeInTheDocument();
      expect(within(q).getByText("tablet")).toBeInTheDocument();
      expect(screen.getByText("1 queued.")).toBeInTheDocument();
    });

    it("shows Bogus results by default, every outcome on request, and pages with core's cursor", async () => {
      const user = userEvent.setup();
      const secure = { ...bogus, id: 40, name: "secure.example", outcome: "secure", zone: null, ede: null, ede_text: null, proof: null };
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/dnssec/results",
          body: (c: Call) => (c.query.get("outcome") === "bogus" ? { items: [bogus], next_cursor: null } : c.query.get("cursor") === "41" ? { items: [secure], next_cursor: null } : { items: [bogus], next_cursor: "41" }),
        },
      ]);
      renderApp("/dnssec");
      const results = await screen.findByRole("table", { name: "DNSSEC results" }, T);
      expect(within(results).getByText("EDE 6 DNSSEC Bogus")).toBeInTheDocument();
      expect(within(results).getByText("dnssec-failed.org")).toBeInTheDocument();
      expect(within(results).getByText("rrsig has expired")).toBeInTheDocument();
      expect(gets(calls, "/dnssec/results")[0]!.query.get("outcome")).toBe("bogus");
      await user.click(screen.getByLabelText("Outcome"));
      await user.click(await screen.findByRole("option", { name: "Every outcome" }));
      await user.click(await screen.findByRole("button", { name: "Load older results" }, T));
      expect(await screen.findByText("secure.example", undefined, T)).toBeInTheDocument();
      const last = gets(calls, "/dnssec/results").at(-1)!.query;
      expect(last.get("cursor")).toBe("41");
      expect(last.has("outcome")).toBe(false);
    });
  });
});

// ---------------------------------------------------------------------------------------------
// The rebuilt page (DESIGN §11): what the audit is and whether it runs, results in the reader's
// words with the validator's beside them, one result opened by its id in the URL.

describe("the DNSSEC audit page", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const result = (id: number, outcome: string, more: Record<string, unknown> = {}) => ({ id, name: `n${id}.example.`, qtype: "A", outcome, kind: "answer", zone: null, ede: null, ede_text: null, proof: null, group: "default", edges: ["e-1"], clients: ["tablet"], groups: ["default"], received_at: "2026-11-24T02:12:01Z", at: "2026-11-24T02:13:30Z", ...more });
  const results = (items: unknown[]) => ({ method: "GET", path: "/dnssec/results", body: { items, next_cursor: null } });
  const alert = (id: number, kind: string, title: string) => ({ id, type: "operational", severity: "warning", kind, area: areaOfKind(kind), dedupe_key: String(id), title, state: "open", count: 1, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", details: {} });

  it("says it observes and changes no reply, and that nothing fails validation now when no alert is open", async () => {
    mockApi([results([])]);
    renderApp("/dnssec");
    expect(await screen.findByRole("heading", { name: "DNSSEC audit" }, T)).toBeInTheDocument();
    expect(screen.getByText(/It changes no reply: edges never validate/)).toBeInTheDocument();
    const now = screen.getByRole("heading", { name: "Now" }).closest("section") as HTMLElement;
    expect(within(now).getByRole("link", { name: "Audit settings" }).getAttribute("href")).toContain("/settings");
    expect(await screen.findByText('No result is "Failed validation".', undefined, T)).toBeInTheDocument();
  });

  it("names the open alerts about failed validation, and counts those about resolvers that disagree, as links", async () => {
    mockApi([results([]), { method: "GET", path: "/alerts", body: { items: [alert(7, "dnssec_bogus", "www.dnssec-failed.org fails DNSSEC validation"), alert(8, "upstream_disagrees", "Resolvers disagree about x.example"), alert(9, "feed_down", "Feed down")], next_cursor: null } }]);
    renderApp("/dnssec");
    const now = (await screen.findByRole("heading", { name: "Now" }, T)).closest("section") as HTMLElement;
    expect(await within(now).findByRole("link", { name: "www.dnssec-failed.org fails DNSSEC validation" }, T)).toHaveAttribute("href", "/alerts/7");
    // The resolvers that disagree are counted, with a link to those alerts.
    const differ = within(now).getByText("Answers that differ from other resolvers, open alerts", { selector: "dt" }).nextElementSibling as HTMLElement;
    expect(within(differ).getByRole("link", { name: "1" }).getAttribute("href")).toContain("kind=upstream_disagrees");
    expect(within(now).queryByRole("link", { name: "Feed down" })).toBeNull();
  });

  it("says the audit is off when Settings turn it off, so an empty list is not read as 'all valid'", async () => {
    const { fixtures } = mockApi();
    const s = fixtures["/settings"] as { settings: Record<string, unknown> & { dnssec: Record<string, unknown> } };
    mockApi([results([]), { method: "GET", path: "/settings", body: { ...s, settings: { ...s.settings, dnssec: { ...s.settings.dnssec, audit: { enabled: false } } } } }]);
    renderApp("/dnssec");
    expect(await screen.findByText("The audit is off: answers are not checked, and no DNSSEC alert can open. Results below are from before.", undefined, T)).toBeInTheDocument();
  });

  it("puts each outcome in words with the validator's detail, and keeps the outcome shown in the URL", async () => {
    const user = userEvent.setup();
    const all = [result(4, "bogus", { zone: "dnssec-failed.org", ede: 6, ede_text: "DNSSEC Bogus", proof: "rrsig has expired" }), result(3, "indeterminate"), result(2, "insecure"), result(1, "secure")];
    const { calls } = mockApi([{ method: "GET", path: "/dnssec/results", body: (c: Call) => ({ items: all.filter((r) => !c.query.get("outcome") || r.outcome === c.query.get("outcome")), next_cursor: null }) }]);
    const { router } = renderApp("/dnssec");
    const table = await screen.findByRole("table", { name: "DNSSEC results" }, T);
    // Failed validation first: it is what needs acting on.
    expect(gets(calls, "/dnssec/results")[0]!.query.get("outcome")).toBe("bogus");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(table).getByText("Failed validation")).toBeInTheDocument();
    expect(within(table).getByText("EDE 6 DNSSEC Bogus")).toBeInTheDocument();
    expect(within(table).getByText("rrsig has expired")).toBeInTheDocument();
    await user.click(screen.getByRole("combobox", { name: "Outcome" }));
    await user.click(screen.getByRole("option", { name: "Every outcome" }));
    await waitFor(() => expect(within(screen.getByRole("table", { name: "DNSSEC results" })).getAllByRole("row")).toHaveLength(5), T);
    expect(router.state.location.search).toMatchObject({ outcome: "all" });
    const words = within(screen.getByRole("table", { name: "DNSSEC results" }));
    for (const w of ["Failed validation", "Could not be checked", "Not signed", "Valid"]) expect(words.getByText(w)).toBeInTheDocument();
    expect(gets(calls, "/dnssec/results").at(-1)!.query.get("outcome")).toBeNull();
  });

  it("opens one result over the list by its id in the URL, with what the outcome means and where to look next", async () => {
    const user = userEvent.setup();
    mockApi([results([result(41, "bogus", { name: "www.dnssec-failed.org.", zone: "dnssec-failed.org", proof: "rrsig has expired" })])]);
    const { router } = renderApp("/dnssec");
    await user.click(await screen.findByRole("link", { name: /www\.dnssec-failed\.org\./ }, T));
    const sheet = await screen.findByRole("dialog", { name: "www.dnssec-failed.org. A" }, T);
    expect(router.state.location.search).toMatchObject({ result: "41" });
    expect(within(sheet).getByText("The answer is signed and the signatures do not check out (Bogus). A validating resolver would refuse it.")).toBeInTheDocument();
    expect(within(sheet).getByText("dnssec-failed.org")).toBeInTheDocument();
    expect(within(sheet).getByRole("link", { name: "Queries for this name" }).getAttribute("href")).toContain("name=www.dnssec-failed.org");
    expect(within(sheet).getByRole("link", { name: "Alerts about failed validation" }).getAttribute("href")).toContain("kind=dnssec_bogus");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(router.state.location.search).not.toHaveProperty("result");
  });

  it("says a result named in a link is not among those loaded, instead of showing nothing", async () => {
    mockApi([results([result(1, "bogus")])]);
    renderApp("/dnssec?result=999");
    const sheet = await screen.findByRole("dialog", { name: "DNSSEC result" }, T);
    expect(within(sheet).getByText("This result is not among those loaded: it may be older, of another outcome, or no longer kept.")).toBeInTheDocument();
  });

  it("reads the page's state from the URL, dropping what is no outcome (unit)", () => {
    expect(parseDnssecSearch({ outcome: "all", result: "41" })).toMatchObject({ outcome: "all", result: "41" });
    expect(parseDnssecSearch({ outcome: "secure" }).outcome).toBe("secure");
    // Failed validation is the bare address.
    expect(parseDnssecSearch({ outcome: "bogus" }).outcome).toBeUndefined();
    expect(parseDnssecSearch({ outcome: "nonsense" }).outcome).toBeUndefined();
    expect(Object.keys(OUTCOME).sort()).toEqual([...OUTCOMES].sort());
  });
});
