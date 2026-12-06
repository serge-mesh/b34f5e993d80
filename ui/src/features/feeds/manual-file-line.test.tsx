
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { invalidateAll } from "@/api/events";
import { qk } from "@/api/queries";
import { createLine, learn, movedPast, pageWrite, placeable, recordSave } from "@/features/feeds/manual-line";

const T = { timeout: 8000 };

interface FakeSocket {
  open: () => void;
  emit: (d: unknown) => void;
}
const socket = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances.at(-1)!;
/** The `feed_run` event core sends for a stored run of the mock (its version and save time). */
const runEvent = (core: ReturnType<typeof manualCore>, run: number) => act(() => socket().emit({ type: "feed_run", data: core.event(run) }));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const t = (s: number) => `2026-11-23T10:00:${String(s).padStart(2, "0")}.000000Z`;

function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}
async function typeAtEnd(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
}
/** Holds the first request `match` takes until `release()`; the rest go through. */
function holdFirst(fetchMock: (req: Request) => Promise<Response>, match: (req: Request) => boolean, answer?: () => Response) {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let held = false;
  vi.stubGlobal("fetch", async (req: Request) => {
    if (!held && match(req)) {
      held = true;
      await gate;
      if (answer) return answer();
    }
    return fetchMock(req);
  });
  return { release: () => release(), held: () => held };
}

describe("the page's line of saves stays small and lives with the page", () => {
  it("holds only the newest save, however many saves get no run (e.g. a disabled feed's)", () => {
    const l = createLine();
    learn(l, { version: "v0", at: t(0) });
    for (let i = 1; i <= 40; i++) recordSave(l, { version: `v${i}`, at: t(i), content: null });
    expect(l.newest).toEqual({ version: "v40", at: t(40) });
    // Older saves still read as older: the known time decides.
    expect(learn(l, { version: "x", at: t(0) })).toBe(false);
    expect(Object.keys(l).sort()).toEqual(["era", "listeners", "newest", "rechecks", "recorded", "replacements", "writes"]);
    expect(l.recorded).toBe(40);
  });

  it("starts a new line for each page (no state shared between pages or tests)", () => {
    const a = createLine();
    learn(a, { version: "a", at: t(1) });
    expect(createLine().newest).toBeNull();
  });
});

describe("a save that lands after its editor closed reaches the editor open then", () => {
  it("picks up a manual save run from the feed_run event", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||saved.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||saved.example^"), T);
    const run = core.finishRun(core.st.version, { kind: "save" });
    runEvent(core, run);
    expect(await screen.findByText(`Update ${run}`, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Core made no new run/)).toBeNull();
  });

  it("shows the saved text, its version and run, and the next save is based on it", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v0 = core.st.version;
    const { fetchMock, calls } = mockApi(core.routes);
    const hold = holdFirst(fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/file"));
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(hold.held()).toBe(true), T);
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await sleep(100);
    await user.click(screen.getByRole("tab", { name: /^File/ }));
    await screen.findByTestId("code-editor", undefined, T);
    await act(async () => hold.release());
    await waitFor(() => expect(core.st.content).toContain("||mine.example^"), T);
    const v1 = core.st.version;
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||mine.example^"), T);
    expect(screen.getByText(v1)).toBeInTheDocument();
    // The save's text came with it: the file isn't read again.
    expect(core.st.fileReads).toBe(1);
    expect(await screen.findByText(/Waiting for the update's result/, undefined, T)).toBeInTheDocument();
    const run = core.finishRun();
    runEvent(core, run);
    expect(await screen.findByText(`Update ${run}`, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Core made no new run/)).toBeNull();
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    await typeAtEnd("||more.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||more.example^"), T);
    expect(mutations(calls).filter((c) => c.method === "PUT").map((c) => c.query.get("base_version"))).toEqual([v0, v1]);
    expect(screen.queryByText("The file changed since you opened it")).toBeNull();
  }, 20000);

  it("an editor whose save is out stays open over a tab switch (its draft: polish V1): the save lands as its own, and text typed after it stays", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    const hold = holdFirst(fetchMock, (req) => req.method === "PUT" && new URL(req.url).pathname.endsWith("/file"));
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(hold.held()).toBe(true), T);
    const editor = editorView();
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await sleep(100);
    await user.click(screen.getByRole("tab", { name: /^File/ }));
    expect(editorView()).toBe(editor);
    await typeAtEnd("||typed-after.example^\n");
    await act(async () => hold.release());
    await waitFor(() => expect(screen.getByText(core.st.version)).toBeInTheDocument(), T);
    expect(core.st.fileReads).toBe(1);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    expect(editorView().state.doc.toString()).toContain("||typed-after.example^");
  }, 20000);
});

describe("the page's writes in flight", () => {
  /** Answers the first request `match` takes at once (core's state changes then) but delivers it on `release()`. */
  function delayFirst(fetchMock: (req: Request) => Promise<Response>, match: (req: Request) => boolean) {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (held || !match(req)) return fetchMock(req);
      held = true;
      const res = await fetchMock(req);
      await gate;
      return res;
    });
    return { release: () => release(), held: () => held };
  }
  const isFile = (method: string) => (req: Request) => req.method === method && new URL(req.url).pathname.endsWith("/file");

  it("doesn't take a run of a save still in flight as another writer's", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await sleep(50);
    const put = delayFirst(fetchMock, isFile("PUT"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(put.held()).toBe(true), T);
    // core stored the save and its run ended before the save's answer reached the page.
    const run = core.finishRun();
    runEvent(core, run);
    await sleep(300);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    await act(async () => put.release());
    expect(await screen.findByText(`Update ${run}`, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    expect(screen.queryByText(/changed again/)).toBeNull();
  });

  it("doesn't take a file read that overlapped a save as another writer's save", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock, calls } = mockApi(core.routes);
    const { queryClient } = renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const v1 = core.st.version;
    await typeAtEnd("||two.example^\n");
    const put = delayFirst(fetchMock, isFile("PUT"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(put.held()).toBe(true), T);
    // A read of the file starts while the save is in flight, answered before core stored it (v1)
    // and delivered after the save landed.
    vi.stubGlobal("fetch", async (req: Request) => {
      if (isFile("GET")(req)) {
        const res = new Response(JSON.stringify({ version: v1, content: "||original.example^\n||one.example^\n", saved_at: core.st.saves[1]!.at, size: 1 }), { headers: { "content-type": "application/json" } });
        await sleep(300);
        return res;
      }
      return fetchMock(req);
    });
    void queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block") });
    await sleep(50);
    await act(async () => put.release());
    await sleep(600);
    vi.stubGlobal("fetch", fetchMock);
    expect(editorView().state.doc.toString()).toContain("||two.example^");
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    await typeAtEnd("||three.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||three.example^"), T);
    expect(screen.queryByText("The file changed since you opened it")).toBeNull();
    expect(mutations(calls).filter((c) => c.method === "PUT")).toHaveLength(3);
  });

  it("doesn't take a file read that a save started during as another writer's save", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    const { queryClient } = renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // A read starts (no write in flight) and core answers it with v1 at once; it is delivered
    // after the next save, started meanwhile, landed.
    const answer = JSON.stringify({ version: core.st.version, content: core.st.content, saved_at: core.st.savedAt, size: 1 });
    let deliver!: () => void;
    const delivered = new Promise<void>((r) => (deliver = r));
    vi.stubGlobal("fetch", async (req: Request) => {
      if (isFile("GET")(req)) {
        await delivered;
        return new Response(answer, { headers: { "content-type": "application/json" } });
      }
      return fetchMock(req);
    });
    void queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block") });
    await sleep(50);
    await typeAtEnd("||two.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||two.example^"), T);
    await sleep(100);
    await act(async () => deliver());
    await sleep(300);
    vi.stubGlobal("fetch", fetchMock);
    expect(editorView().state.doc.toString()).toContain("||two.example^");
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
  });

  it("keeps text typed while its save is in flight, unsaved", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||sent.example^\n");
    const hold = holdFirst(fetchMock, isFile("PUT"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(hold.held()).toBe(true), T);
    await typeAtEnd("||typed-meanwhile.example^\n");
    await act(async () => hold.release());
    await waitFor(() => expect(core.st.content).toContain("||sent.example^"), T);
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    expect(editorView().state.doc.toString()).toContain("||typed-meanwhile.example^");
    expect(core.st.content).not.toContain("||typed-meanwhile.example^");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
  });
});

describe("what an editor opens on", () => {
  it("opens on a file whose run hasn't ended without reading it again or calling it another writer's", async () => {
    const core = manualCore();
    // Saved elsewhere; its run hasn't ended, so the newest run is of an earlier text.
    core.append("||saved.example^");
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(500);
    expect(core.st.fileReads).toBe(1);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
  });

  it("takes the file when its cache is older than a save the page saw", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(50);
    await typeAtEnd("||draft.example^\n");
    const v = core.append("||elsewhere.example^");
    runEvent(core, core.finishRun(v));
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    // The draft dropped, another tab and back: the editor opens on the cached (older) file, then
    // takes the new one. (A draft keeps the editor open over a tab switch: polish V1.)
    await user.click(screen.getByRole("button", { name: "Discard" }));
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await user.click(screen.getByRole("tab", { name: /^File/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||mine.example^"), T);
    expect(mutations(calls).filter((c) => c.method === "PUT").at(-1)!.query.get("base_version")).toBe(v);
  });

  it("doesn't show the banner again after Keep editing", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(50);
    await typeAtEnd("||draft.example^\n");
    const run = core.finishRun(core.append("||elsewhere.example^"));
    runEvent(core, run);
    await user.click(await screen.findByRole("button", { name: "Keep editing" }, T));
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    // The runs are read again (another event): the same save isn't news.
    runEvent(core, run);
    act(() => socket().emit({ type: "lagged", data: null }));
    await sleep(500);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    expect(editorView().state.doc.toString()).toContain("||draft.example^");
  });
});

describe("another writer's save of an earlier text of the page isn't taken as the page's", () => {
  it("ends the wait with that run, reloads the clean editor, and the next save is based on the file", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const v1text = core.st.content;
    await typeAtEnd("||two.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||two.example^"), T);
    // Another writer puts the first save's text back before any run starts; the queued run reads it.
    const v1 = core.save(v1text);
    const run = core.finishRun(v1);
    runEvent(core, run);
    expect(await screen.findByText(/changed again before this save's run started/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(`Update ${run}`)).toBeInTheDocument();
    expect(screen.queryByText(/Core is idle and has stored no run/)).toBeNull();
    await waitFor(() => expect(editorView().state.doc.toString()).toBe(v1text), T);
    await typeAtEnd("||three.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||three.example^"), T);
    expect(mutations(calls).filter((c) => c.method === "PUT").at(-1)!.query.get("base_version")).toBe(v1);
  }, 20000);

  it("tells a run of the page's own earlier save by its time, without reading the file (F3)", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const v1 = core.st.version;
    await typeAtEnd("||two.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.content).toContain("||two.example^"), T);
    // v1's run was in flight; v2's couldn't start yet (the heavy lane was full).
    const early = core.finishRun(v1);
    core.st.busy = false;
    core.st.retryAt = "2026-11-23T10:01:30.000000Z";
    runEvent(core, early);
    expect(await screen.findByText(/Core tries it again at/, undefined, T)).toBeInTheDocument();
    // The save time told whose run it was: no file read.
    expect(core.st.fileReads).toBe(1);
    expect(screen.queryByText(`Update ${early}`)).toBeNull();
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    const mine = core.finishRun();
    runEvent(core, mine);
    expect(await screen.findByText(`Update ${mine}`, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/changed again/)).toBeNull();
  }, 20000);

  it("places a run or read that may be of a write in flight only once the write landed", async () => {
    const l = createLine();
    learn(l, { version: "a", at: t(1) });
    let land!: (r: { version: string; at: string }) => void;
    const write = pageWrite(
      l,
      () => new Promise<{ version: string; at: string }>((r) => (land = r)),
      (r) => recordSave(l, { version: r.version, at: r.at, content: null }),
    );
    // While it is in flight, a read showing its save can't be told from another writer's.
    expect(placeable(l)).toBe(false);
    land({ version: "b", at: t(2) });
    await write;
    expect(placeable(l)).toBe(true);
    // Placed afterwards by time: the write's own save, or an older one, moves nothing.
    expect(learn(l, { version: "b", at: t(2) })).toBe(false);
    expect(learn(l, { version: "a", at: t(1) })).toBe(false);
    expect(movedPast(l, t(2))).toBe(false);
  });
});

describe("a missed or one-click change marks a closed editor's file stale", () => {
  it("marks it stale on a reconnect or lagged stream, without reading it; an open one isn't touched", () => {
    const qc = new QueryClient();
    qc.setQueryData(qk.manualFile("closed"), { version: "a" });
    qc.setQueryData(qk.manualFile("open"), { version: "b" });
    const read = vi.fn(() => new Promise<never>(() => {}));
    const stop = new QueryObserver(qc, { queryKey: qk.manualFile("open"), queryFn: read, staleTime: Infinity }).subscribe(() => {});
    invalidateAll(qc);
    expect(qc.getQueryState(qk.manualFile("closed"))).toMatchObject({ isInvalidated: true, fetchStatus: "idle" });
    expect(qc.getQueryState(qk.manualFile("open"))?.isInvalidated).toBe(false);
    expect(read).not.toHaveBeenCalled();
    stop();
  });

});
