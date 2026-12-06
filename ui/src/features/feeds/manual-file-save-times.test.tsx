// A manual feed's saves are matched to their runs by core's save time alone (feeds.md §1): the
// page's writes in flight, what the editor learns saves from, and a feed_run marking a closed
// editor's file stale only for a later save.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { EditorView } from "@codemirror/view";
import { mockApi, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { feedRunFrame, jobFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent } from "@/api/events";
import { qk } from "@/api/queries";
import { socket, openSocket, sleep } from "@/test/sockets";

const T = { timeout: 8000 };

/** Opens the page's event socket: call once the page shows (the app creates it as it mounts). */
const runEvent = (core: ReturnType<typeof manualCore>, run: number) => act(() => socket().emit({ type: "feed_run", data: core.event(run) }));
const runsReads = (calls: Call[]) => calls.filter((c) => c.method === "GET" && c.path === "/feeds/manual-block/runs").length;

function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}
async function typeAtEnd(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
}

/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("a save's run is matched by core's save time alone", () => {
  it("takes the save time from the save's answer, ignores an older run's event without reading, and reads the runs on its own run's event", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    // An earlier save whose run is still in flight when the editor opens and saves.
    const v1 = core.append("||first.example^");
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    await sleep(300);
    const before = runsReads(calls);
    runEvent(core, core.finishRun(v1));
    await sleep(300);
    // An earlier save's run: placed from the event alone.
    expect(runsReads(calls)).toBe(before);
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();
    const mine = core.finishRun();
    runEvent(core, mine);
    // On its event, before the poll's next read (2 s after the save).
    expect(await screen.findByText(`Update ${mine}`, undefined, { timeout: 800 })).toBeInTheDocument();
    expect(runsReads(calls)).toBe(before + 1);
    expect(screen.queryByText(/changed again/)).toBeNull();
    expect(core.st.fileReads).toBe(1);
  });

  it("takes another writer's save from its feed_run event: a clean editor reloads, without reading the runs", async () => {
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(300);
    const before = runsReads(calls);
    const v = core.append("||elsewhere.example^");
    runEvent(core, core.finishRun(v));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
    expect(screen.getByText(v)).toBeInTheDocument();
    expect(runsReads(calls)).toBe(before);
    expect(core.st.fileReads).toBe(2);
  });

  it("ignores events of runs that read no save (a re-ingest, a confirmation) and of other feeds", async () => {
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(300);
    const before = runsReads(calls);
    const v = core.append("||elsewhere.example^");
    // One coalesced event (core a3eb6d5) or one each: none of them places a save.
    const runs = [
      { feed: "manual-block", run: 9, kind: "reingest", version: v, saved_at: core.st.savedAt },
      { feed: "manual-block", run: 10, kind: "save", version: v, saved_at: core.st.savedAt, source_run: 7 },
      { feed: "manual-allow", run: 11, kind: "save", version: v, saved_at: core.st.savedAt },
    ];
    act(() => socket().emit(feedRunFrame(runs)));
    for (const r of runs) act(() => socket().emit(feedRunFrame([r])));
    await sleep(500);
    expect(editorView().state.doc.toString()).not.toContain("||elsewhere.example^");
    expect(core.st.fileReads).toBe(1);
    expect(runsReads(calls)).toBe(before);
  });
});

describe("the page's writes in flight", () => {
  it("doesn't take a file read that shows a save still in flight as another writer's", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    const { queryClient } = renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await sleep(50);
    // core stores the save at once; its answer reaches the page on release.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (held || req.method !== "PUT") return fetchMock(req);
      held = true;
      const res = await fetchMock(req);
      await gate;
      return res;
    });
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(held).toBe(true), T);
    // A read of the file now shows that save, before its answer arrived.
    await act(async () => {
      await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block") });
    });
    await sleep(200);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    await act(async () => release());
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    await sleep(300);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    vi.stubGlobal("fetch", fetchMock);
  });

  it("doesn't wait for a run after an import that changed nothing", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi([...core.routes, core.importRoute(core.st.content)]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File([core.st.content], "same.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
    expect(calls.some((c) => c.method === "POST" && c.path === "/feeds/manual-block/import")).toBe(true);
    await sleep(300);
    expect(screen.queryByText(/Waiting for the update's result/)).toBeNull();
    expect(screen.queryByText(/Core made no new run/)).toBeNull();
    // Nor is the run of the file it left unchanged taken as its run.
    expect(screen.queryByText("Update 7")).toBeNull();
    expect(core.st.saves).toHaveLength(1);
  });
});

describe("what the editor learns saves from", () => {
  it("takes another writer's save from the runs read after a reconnect (events missed)", async () => {
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    openSocket();
    await sleep(100);
    const reads = core.st.fileReads;
    // The socket drops; meanwhile another writer saves and its run ends; the socket comes back.
    act(() => (socket() as unknown as { onclose: () => void }).onclose());
    const v = core.append("||missed.example^");
    core.finishRun(v);
    await sleep(1200);
    openSocket();
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||missed.example^"), T);
    expect(core.st.fileReads).toBe(reads + 1);
  });

  it("takes a newer file a refetch brings (e.g. Retry after a failed read)", async () => {
    const core = manualCore();
    mockApi(core.routes);
    const { queryClient } = renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(100);
    core.append("||elsewhere.example^");
    await act(async () => {
      await queryClient.refetchQueries({ queryKey: qk.manualFile("manual-block") });
    });
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
    expect(screen.getByText(core.st.version)).toBeInTheDocument();
  });

  it("places neither the status nor the runs a poll reads while a save is in flight", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    openSocket();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    await typeAtEnd("||two.example^\n");
    // core stores the second save and ends its run at once; its answer reaches the page on release.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (held || req.method !== "PUT") return fetchMock(req);
      held = true;
      const res = await fetchMock(req);
      core.finishRun();
      await gate;
      return res;
    });
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(held).toBe(true), T);
    await sleep(50);
    // A job of the feed ends: the poll reads the status and runs now, during the save.
    const reads = core.st.statusReads;
    act(() => socket().emit(job("feed_ingest", "manual-block", "end")));
    await waitFor(() => expect(core.st.statusReads).toBe(reads + 1), T);
    await sleep(300);
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    expect(screen.queryByText(/changed again/)).toBeNull();
    await act(async () => release());
    expect(await screen.findByText(/^Update \d+$/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/changed again/)).toBeNull();
    expect(screen.queryByText("The file changed elsewhere")).toBeNull();
    vi.stubGlobal("fetch", fetchMock);
  });

  it("says no run comes when the feed was disabled elsewhere after the save", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    core.st.enabled = false;
    core.st.busy = false;
    expect(await screen.findByText(/The feed is off, so the file is not read into entries/, undefined, T)).toBeInTheDocument();
  }, 15000);
});

describe("a feed_run marks a closed editor's file stale only for a later save", () => {
  it("keeps the cached file for a run of its own save or an earlier one", () => {
    const qc = new QueryClient();
    const at = "2026-11-23T10:00:05.000000Z";
    const stale = () => qc.getQueryState(qk.manualFile("manual-block"))?.isInvalidated;
    qc.setQueryData(qk.manualFile("manual-block"), { version: "a", saved_at: at, content: "x", size: 1 });
    applyEvent(qc, feedRunFrame([{ feed: "manual-block", run: 8, kind: "save", version: "a", saved_at: at }]));
    applyEvent(qc, feedRunFrame([{ feed: "manual-block", run: 9, kind: "reingest", version: "z", saved_at: "2026-11-23T10:00:01.000000Z" }]));
    expect(stale()).toBe(false);
    applyEvent(qc, feedRunFrame([{ feed: "manual-block", run: 10, kind: "save", version: "b", saved_at: "2026-11-23T10:00:06.000000Z" }]));
    expect(stale()).toBe(true);
  });
});
