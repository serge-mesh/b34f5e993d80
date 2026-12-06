// An event during a read in flight never cancels it: the read lands and one more read follows,
// so a stream of events faster than one read never starves a page.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { InfiniteQueryObserver, QueryClient, QueryObserver } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5, capturedEvent } from "@/test/core-w5";
import { alertFrame, type AlertLike } from "@/test/events";
import { applyEvent, invalidateAll, invalidateFresh } from "@/api/events";
import { qk } from "@/api/queries";
import type { UiEventFrame } from "@/api/types";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const later = <V,>(v: V, ms: number) => pause(ms).then(() => v);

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

const ALERT = (W5["/alerts/{paged}"] as { alert: AlertLike }).alert;

describe("a stream of events faster than one read", () => {

  it("alert events every 50 ms against a 150 ms feeds read: the feeds list shows during the burst (Opus FO1)", async () => {
    const { calls, fixtures } = mockApi([{ method: "GET", path: "/feeds", body: () => later(fixtures["/feeds"], 150) }]);
    const name = ((fixtures["/feeds"] as { items: { name?: string; id: string }[] }).items[0]!.name ?? "") || (fixtures["/feeds"] as { items: { id: string }[] }).items[0]!.id;
    await renderLive("/feeds");
    let count = 1;
    const stop = stream(() => alertFrame([{ ...ALERT, count: ++count }]), 50);
    try {
      expect(await screen.findByRole("link", { name }, T)).toBeInTheDocument();
    } finally {
      stop();
    }
    expect(gets(calls, "/feeds").length).toBeGreaterThan(1);
  });

});

describe("invalidateFresh (unit)", () => {
  const until = (check: () => void) => waitFor(check, T);
  const client = () => new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });

  /** An active query whose reads the test answers (`answers[i]` for the i-th read). */
  function observe(qc: QueryClient, key: readonly unknown[]) {
    const answers: ((v: string) => void)[] = [];
    const failures: ((e: Error) => void)[] = [];
    const observer = new QueryObserver(qc, {
      queryKey: key,
      queryFn: () =>
        new Promise<string>((r, f) => {
          answers.push(r);
          failures.push(f);
        }),
    });
    const stop = observer.subscribe(() => {});
    return { answers, failures, stop };
  }

  it("a read in flight, a first one or a refetch, isn't cancelled: it lands, then one more read follows however many events came", async () => {
    const qc = client();
    const key = ["dnssec-queue"];
    const { answers, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    for (let i = 0; i < 3; i++) invalidateFresh(qc, { queryKey: key });
    await pause(20);
    expect(answers).toHaveLength(1);
    answers[0]!("first");
    await until(() => expect(qc.getQueryData(key)).toBe("first"));
    await until(() => expect(answers).toHaveLength(2));
    // A refetch with data the same: its answer lands, then one more read.
    invalidateFresh(qc, { queryKey: key });
    invalidateFresh(qc, { queryKey: key });
    await pause(20);
    expect(answers).toHaveLength(2);
    answers[1]!("second");
    await until(() => expect(qc.getQueryData(key)).toBe("second"));
    await until(() => expect(answers).toHaveLength(3));
    answers[2]!("third");
    await until(() => expect(qc.getQueryData(key)).toBe("third"));
    await pause(20);
    expect(answers).toHaveLength(3);
    expect(qc.getQueryState(key)?.isInvalidated).toBe(false);
    // Nothing in flight: read at once, as an invalidation does.
    invalidateFresh(qc, { queryKey: key });
    await until(() => expect(answers).toHaveLength(4));
    stop();
  });

  it("one event reads each query it changed once, however many of its invalidations match it (edge_status, feed_run)", async () => {
    const cases: [UiEventFrame, (readonly unknown[])[]][] = [
      [{ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }, [qk.edges, qk.edgeStatus("e1")]],
      [capturedEvent("feed_run"), [qk.review, qk.providerStatus, qk.config("feed-providers")]],
    ];
    for (const [frame, keys] of cases) {
      const qc = client();
      const shown = keys.map((key) => ({ key, ...observe(qc, key) }));
      for (const s of shown) await until(() => expect(s.answers).toHaveLength(1));
      for (const s of shown) s.answers[0]!("first");
      for (const s of shown) await until(() => expect(qc.getQueryData(s.key)).toBe("first"));
      applyEvent(qc, frame);
      for (const s of shown) await until(() => expect(s.answers).toHaveLength(2));
      for (const s of shown) s.answers[1]!("second");
      for (const s of shown) await until(() => expect(qc.getQueryData(s.key)).toBe("second"));
      await pause(20);
      for (const s of shown) expect(s.answers.length, `${frame.type} → ${s.key.join("/")}`).toBe(2);
      for (const s of shown) s.stop();
    }
  });

  it("a Load more in flight isn't lost: its page lands, then every loaded page is read again", async () => {
    const qc = client();
    const key = qk.alertEvidence(4);
    const reads: { cursor: string | undefined; answer: (p: { items: string[]; next_cursor: string | null }) => void }[] = [];
    const observer = new InfiniteQueryObserver(qc, {
      queryKey: key,
      queryFn: ({ pageParam }) => new Promise<{ items: string[]; next_cursor: string | null }>((r) => reads.push({ cursor: pageParam, answer: r })),
      initialPageParam: undefined as string | undefined,
      getNextPageParam: (p) => p.next_cursor ?? undefined,
    });
    const stop = observer.subscribe(() => {});
    await until(() => expect(reads).toHaveLength(1));
    reads[0]!.answer({ items: ["a"], next_cursor: "c1" });
    await until(() => expect(qc.getQueryState(key)?.fetchStatus).toBe("idle"));
    void observer.fetchNextPage();
    await until(() => expect(reads).toHaveLength(2));
    invalidateFresh(qc, { queryKey: key, exact: true });
    await pause(20);
    expect(reads).toHaveLength(2);
    reads[1]!.answer({ items: ["b"], next_cursor: null });
    // The read after it covers both pages loaded, each from the page before's fresh cursor.
    await until(() => expect(reads).toHaveLength(3));
    expect(reads[2]!.cursor).toBeUndefined();
    reads[2]!.answer({ items: ["new", "a"], next_cursor: "c2" });
    await until(() => expect(reads).toHaveLength(4));
    expect(reads[3]!.cursor).toBe("c2");
    reads[3]!.answer({ items: ["b"], next_cursor: null });
    await until(() => expect((qc.getQueryData(key) as { pages: { items: string[] }[] }).pages.map((p) => p.items)).toEqual([["new", "a"], ["b"]]));
    stop();
  });

  it("a read that fails is followed by one more read too", async () => {
    const qc = client();
    const key = ["settings"];
    const { answers, failures, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    invalidateFresh(qc, { queryKey: key });
    failures[0]!(new Error("Failed to fetch"));
    await until(() => expect(answers).toHaveLength(2));
    answers[1]!("after");
    await until(() => expect(qc.getQueryData(key)).toBe("after"));
    stop();
  });

  it("a read sent after the event (one replacing the read it came during) covers it: nothing more is read", async () => {
    const qc = client();
    const key = ["settings"];
    const { answers, stop } = observe(qc, key);
    await until(() => expect(answers).toHaveLength(1));
    answers[0]!("first");
    await until(() => expect(qc.getQueryData(key)).toBe("first"));
    void qc.refetchQueries({ queryKey: key });
    await until(() => expect(answers).toHaveLength(2));
    invalidateFresh(qc, { queryKey: key });
    // A reconnect replaces it (invalidateAll), as a Retry would: that read is sent after the event.
    invalidateAll(qc);
    await until(() => expect(answers).toHaveLength(3));
    answers[2]!("newest");
    await until(() => expect(qc.getQueryData(key)).toBe("newest"));
    await pause(20);
    expect(answers).toHaveLength(3);
    expect(qc.getQueryState(key)?.isInvalidated).toBe(false);
    stop();
  });
});
