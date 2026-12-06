// A missed job end never leaves progress running (api.md §7 JobEvent).
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { EditorView } from "@codemirror/view";
import { mockApi } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { jobFrame } from "@/test/events";
import { applyEvent } from "@/api/events";
import { qk } from "@/api/queries";
import { socket, openSocket, sleep, reconnect } from "@/test/sockets";
import { buildCore } from "@/test/build-core";
// The pages these tests open (routes load them lazily), loaded with the file: vitest transforms a
// page's module on its first use, which took most of a first test's 8 s step (T, J1's "Build now")
// on a loaded machine. T then bounds the page's own rendering and reads, not that.
import "@/features/bundles/bundle-page";
import "@/features/feeds/feed-page";
import "@/features/feed-providers/provider-page";
import "@/features/feeds/feeds-page";
import "@/features/feeds/new-feed";

const T = { timeout: 8000 };

/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

const progress = () => screen.getByLabelText("Build progress");

describe("a missed job end never leaves progress running", () => {
  it("Build now: an end lost to a reconnect ends once a status read after it says no build runs", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Building now", undefined, T)).toBeInTheDocument();
    // The build ends while the socket is down; its end event is never sent to this page.
    await reconnect(() => b.finish());
    expect(await within(progress()).findByText("Finished", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("Build now: an end dropped past core's bound (the next event's `dropped`) ends the same way", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Building now", undefined, T)).toBeInTheDocument();
    b.finish();
    act(() => socket().emit(job("feed_ingest", "other", "end", { dropped: 1 })));
    expect(await within(progress()).findByText("Finished", undefined, T)).toBeInTheDocument();
  }, 20000);

  it("Build now: a result seen while polling stays after the socket opens", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    mockApi(b.routes);
    renderApp("/bundles/block-common");
    // The event socket isn't open: the page polls the status.
    await user.click(await screen.findByRole("button", { name: /Build now/ }, T));
    expect(await within(await screen.findByLabelText("Build progress", undefined, T)).findByText("Waiting for its turn", undefined, T)).toBeInTheDocument();
    b.finish();
    expect(await within(progress()).findByText("Finished", undefined, { timeout: 6000 })).toBeInTheDocument();
    openSocket();
    await sleep(300);
    expect(within(progress()).getByText("Finished")).toBeInTheDocument();
  }, 20000);

  it("a running report isn't ended by a status read sent before it arrived", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const b = buildCore(fixtures);
    // Core as the routes model it (fix-95e: not the fixtures alone, which never show a build).
    const { fetchMock } = mockApi(b.routes);
    renderApp("/bundles/block-common");
    const buildNow = await screen.findByRole("button", { name: /Build now/ }, T);
    openSocket();
    await user.click(buildNow);
    await screen.findByLabelText("Build progress", undefined, T);
    await sleep(200);
    // A status read is sent, then the build starts and its report arrives, then the read's answer
    // (taken before the build ran: no build) lands. The read after it (the report's event came
    // while the first was out) is held, so the first one's answer is what shows.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let answer: Promise<Response> | null = null;
    let next: (() => void) | null = null;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "GET" && new URL(req.url).pathname.endsWith("/bundles/block-common/status")) {
        if (!answer) {
          b.st.building = false;
          answer = fetchMock(req);
          await gate;
          return answer;
        }
        const later = fetchMock(req);
        await new Promise<void>((r) => (next = r));
        return later;
      }
      return fetchMock(req);
    });
    act(() => socket().emit(job("feed_ingest", "other", "end", { dropped: 1 })));
    await waitFor(() => expect(answer).not.toBeNull(), T);
    b.st.building = true;
    act(() => socket().emit(job("bundle_build", "block-common", "start")));
    await act(async () => release());
    await waitFor(() => expect(next).not.toBeNull(), T);
    await sleep(100);
    expect(within(progress()).getByText("Building now")).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
    await act(async () => next!());
    await sleep(100);
    expect(within(progress()).getByText("Building now")).toBeInTheDocument();
  }, 20000);

  it("a `job` event with dropped > 0 re-reads the bundle, feed and provider statuses and runs", () => {
    const qc = new QueryClient();
    const keys = [qk.bundle("other", "status"), qk.bundleStatus, qk.feedStatus, qk.feed("f", "status"), qk.feed("f", "runs"), qk.providerStatus, qk.provider("p", "status")];
    for (const k of keys) qc.setQueryData(k, { x: 1 });
    // Not what no job changes: a bundle's versions, an edge's status.
    const others = [qk.bundle("other", "versions"), qk.edgeStatus("e1")];
    for (const k of others) qc.setQueryData(k, { x: 1 });
    applyEvent(qc, job("feed_ingest", "x", "end"));
    expect(keys.some((k) => qc.getQueryState(k)?.isInvalidated)).toBe(false);
    applyEvent(qc, job("feed_ingest", "x", "end", { dropped: 1 }));
    for (const k of keys) expect(qc.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(true);
    for (const k of others) expect(qc.getQueryState(k)?.isInvalidated, JSON.stringify(k)).toBe(false);
  });

  it("Check now: a feed's run whose end was missed ends once the feed's status says it isn't busy", async () => {
    const user = userEvent.setup();
    let tifBusy = false;
    const { fixtures } = mockApi();
    const statuses = fixtures["/feed-status"] as { items: object[] };
    mockApi([
      { method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } },
      { method: "GET", path: "/feed-providers/hagezi/status", body: () => ({ ...(fixtures["/feed-providers/hagezi/status"] as object), checking: false }) },
      {
        method: "GET",
        path: "/feeds",
        body: () => ({
          items: [
            ...(fixtures["/feeds"] as { items: object[] }).items,
            { ...(fixtures["/feeds/manual-block"] as object), id: "hagezi-tif", name: "HaGeZi TIF", provider: "hagezi", file: "adblock/tif.txt", system: false },
            { ...(fixtures["/feeds/manual-block"] as object), id: "hagezi-new", name: "HaGeZi new", provider: "hagezi", file: "adblock/new.txt", system: false },
          ],
          next_cursor: null,
        }),
      },
      {
        method: "GET",
        path: "/feed-status",
        body: () => ({ items: [...statuses.items, { ...(statuses.items[3] as object), feed: "hagezi-tif", name: "HaGeZi TIF", provider: "hagezi", manual: false, busy: tifBusy }], next_cursor: null }),
      },
    ]);
    renderApp("/feed-providers/hagezi");
    const checkNow = await screen.findByRole("button", { name: /Check now/ }, T);
    openSocket();
    await user.click(checkNow);
    const check = await screen.findByLabelText("Check progress", undefined, T);
    tifBusy = true;
    act(() => socket().emit(job("feed_ingest", "hagezi-tif", "start")));
    // A feed the status list doesn't hold yet (just discovered): nothing says its run ended.
    act(() => socket().emit(job("feed_ingest", "hagezi-new", "start")));
    const run = (name: string) => within(within(screen.getByLabelText("Check progress")).getByText(name).parentElement!);
    expect(await within(check).findByText("HaGeZi new", undefined, T)).toBeInTheDocument();
    expect(run("HaGeZi TIF").getByText("updating")).toBeInTheDocument();
    await reconnect(() => (tifBusy = false));
    await waitFor(() => expect(run("HaGeZi TIF").queryByText("updating")).toBeNull(), T);
    expect(run("HaGeZi TIF").getByText("ended")).toBeInTheDocument();
    expect(run("HaGeZi new").getByText("updating")).toBeInTheDocument();
    // An end that came stays as reported (its outcome and time), whatever a later read says.
    act(() => socket().emit(job("feed_ingest", "hagezi-tif", "end", { ms: 800 })));
    expect(await run("HaGeZi TIF").findByText("finished in 800 ms", undefined, T)).toBeInTheDocument();
    act(() => socket().emit(job("feed_ingest", "other", "end", { dropped: 1 })));
    await sleep(500);
    expect(run("HaGeZi TIF").getByText("finished in 800 ms")).toBeInTheDocument();
  }, 20000);

  it("the editor's 'running now' note ends once a status read after the run's start says the feed isn't busy", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    const view = EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!;
    act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: "||one.example^\n" } }));
    openSocket();
    const reads = core.st.statusReads;
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // Past the backoff's second poll: the next is 4 s away, so only what's tested reads the status.
    await waitFor(() => expect(core.st.statusReads).toBe(reads + 2), { timeout: 4000 });
    // A re-ingest of the feed runs (the save's run waits behind it).
    act(() => socket().emit(job("feed_reingest", "manual-block", "start")));
    expect(await screen.findByText(/An update of this feed is running now/, undefined, T)).toBeInTheDocument();
    // A reconnect while it still runs: the status read after it says busy, so it shows on.
    await reconnect(() => undefined);
    await waitFor(() => expect(core.st.statusReads).toBe(reads + 3), T);
    await sleep(100);
    expect(screen.getByText(/An update of this feed is running now/)).toBeInTheDocument();
    // It ends while the socket is down (its end is never sent); core frees the feed just before
    // the save's run starts.
    await reconnect(() => (core.st.busy = false));
    await waitFor(() => expect(screen.queryByText(/An update of this feed is running now/)).toBeNull(), { timeout: 1500 });
    // The same after an end dropped past core's bound.
    core.st.busy = true;
    act(() => socket().emit(job("feed_reingest", "manual-block", "start")));
    expect(await screen.findByText(/An update of this feed is running now/, undefined, T)).toBeInTheDocument();
    core.st.busy = false;
    act(() => socket().emit(job("bundle_build", "block-common", "end", { dropped: 1 })));
    await waitFor(() => expect(screen.queryByText(/An update of this feed is running now/)).toBeNull(), { timeout: 1500 });
  }, 20000);

  it("the editor's note isn't ended by a status read sent before the run's start arrived", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    const view = EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!;
    act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: "||one.example^\n" } }));
    openSocket();
    // The save's first poll reads the status as core answers it then (the feed freed for a moment),
    // but the answer lands after a run's start arrived.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (!held && req.method === "GET" && new URL(req.url).pathname.endsWith("/feeds/manual-block/status")) {
        held = true;
        core.st.busy = false;
        const answer = await fetchMock(req);
        core.st.busy = true;
        await gate;
        return answer;
      }
      return fetchMock(req);
    });
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(held).toBe(true), T);
    act(() => socket().emit(job("feed_ingest", "manual-block", "start")));
    expect(await screen.findByText(/An update of this feed is running now/, undefined, T)).toBeInTheDocument();
    await act(async () => release());
    await sleep(300);
    expect(screen.getByText(/An update of this feed is running now/)).toBeInTheDocument();
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);
});
