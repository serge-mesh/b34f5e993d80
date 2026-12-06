// A manual feed's editor and its saves: a clean editor's automatic reload applies only to the text
// it started from, the wait ends with this save's run or a later save's (core's save time), never
// waits for ever when core makes no run, and a reconnect never downloads an open file again.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { EditorView } from "@codemirror/view";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { feedRunFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { applyEvent, invalidateAll } from "@/api/events";
import { qk } from "@/api/queries";
import { createLine, learn, movedPast, recordSave, timeOrder } from "@/features/feeds/manual-line";
import { socket, sleep } from "@/test/sockets";

const T = { timeout: 8000 };

/** The `feed_run` event core sends for a stored run of the mock (its version and save time). */
const runEvent = (core: ReturnType<typeof manualCore>, run: number) => act(() => socket().emit({ type: "feed_run", data: core.event(run) }));

function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}
async function typeAtEnd(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
}
function replaceText(text: string) {
  const view = editorView();
  act(() => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } }));
}

/** Holds the first request `match` takes until `release()`; the rest go through. */
function holdFirst(fetchMock: (req: Request) => Promise<Response>, match: (req: Request) => boolean) {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let held = false;
  vi.stubGlobal("fetch", async (req: Request) => {
    if (!held && match(req)) {
      held = true;
      await gate;
    }
    return fetchMock(req);
  });
  return { release: () => release(), held: () => held };
}

describe("a clean editor's automatic reload applies only to the text it started from", () => {
  it("keeps text typed while the reload downloads, and says the file changed", async () => {
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(50);
    const hold = holdFirst(fetchMock, (req) => req.method === "GET" && new URL(req.url).pathname.endsWith("/file"));
    const v = core.append("||elsewhere.example^");
    runEvent(core, core.finishRun(v));
    await waitFor(() => expect(hold.held()).toBe(true), T);
    await typeAtEnd("||draft-during-download.example^\n");
    await act(async () => hold.release());
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(v)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toContain("||draft-during-download.example^");
    expect(editorView().state.doc.toString()).not.toContain("||elsewhere.example^");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });
});

describe("the wait ends with this save's run or a later save's, by core's save time", () => {
  it("keeps waiting when a run of an older save, in flight before this save, ends after it", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    // v1 and v2 were saved; v1's run is still in flight, and the editor opens on v2.
    const v1 = core.append("||first.example^");
    core.append("||already-saved.example^");
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const v3 = core.st.version;
    const old = core.finishRun(v1);
    runEvent(core, old);
    await sleep(300);
    expect(screen.queryByText(`Update ${old}`)).toBeNull();
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();
    const mine = core.finishRun(v3);
    runEvent(core, mine);
    expect(await screen.findByText(`Update ${mine}`, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/changed again before this save's run/)).toBeNull();
  });

  it("doesn't take an earlier run of a text that comes back as this save's run", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const x0 = core.st.version;
    // One read of the runs fails (a blip) when the revert is saved: nothing may depend on it.
    let failRuns = false;
    mockApi([
      {
        method: "GET",
        path: "/feeds/manual-block/runs",
        body: (c: Call) => {
          if (failRuns) {
            failRuns = false;
            return reply(503, { error: { code: "busy", message: "try again later" } });
          }
          return { items: core.st.runs.slice(0, Number(c.query.get("limit") ?? 50)), next_cursor: null };
        },
      },
      ...core.routes,
    ]);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const r1 = core.finishRun();
    runEvent(core, r1);
    expect(await screen.findByText(`Update ${r1}`, undefined, T)).toBeInTheDocument();
    // Back to the original text: version x0 again, whose earlier run (7) is in the list.
    replaceText("||original.example^\n");
    failRuns = true;
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).toBe(x0), T);
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    runEvent(core, 7);
    await sleep(300);
    expect(screen.queryByText("Update 7")).toBeNull();
    const r2 = core.finishRun(x0);
    runEvent(core, r2);
    expect(await screen.findByText(`Update ${r2}`, undefined, T)).toBeInTheDocument();
  });

  it("notices another writer's save of a text the editor saw before", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const x0 = core.st.version;
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    runEvent(core, core.finishRun());
    await screen.findByText(/^Update \d+$/, undefined, T);
    // Another writer puts the original text back after the editor's save.
    core.save("||original.example^\n");
    runEvent(core, core.finishRun(x0));
    await waitFor(() => expect(editorView().state.doc.toString()).toBe("||original.example^\n"), T);
    expect(screen.getByText(x0)).toBeInTheDocument();
  });

  it("places saves by time, not by version (learn)", () => {
    const t = (s: number) => `2026-11-23T10:00:0${s}.000000Z`;
    // Read a at t1, then the page saved b and a again (manual-line.ts).
    const line = createLine();
    learn(line, { version: "a", at: t(1) });
    recordSave(line, { version: "b", at: t(2), content: null });
    recordSave(line, { version: "a", at: t(3), content: null });
    // A run of the first a: the same text, an earlier save.
    expect(learn(line, { version: "a", at: t(1) })).toBe(false);
    expect(learn(line, { version: "b", at: t(2) })).toBe(false);
    expect(line.newest).toEqual({ version: "a", at: t(3) });
    expect(movedPast(line, t(3))).toBe(false);
    // Another writer's save of b after the page's newest.
    expect(learn(line, { version: "b", at: t(4) })).toBe(true);
    expect(movedPast(line, t(3))).toBe(true);
    expect(timeOrder("2026-11-23T10:00:00.000001Z", "2026-11-23T10:00:00.000002Z")).toBe(-1);
    expect(timeOrder(null, "2026-11-23T10:00:00Z")).toBe(-1);
  });
});

describe("no endless wait when core makes no run", () => {
  it("doesn't wait after an import into a disabled feed", async () => {
    const user = userEvent.setup();
    const core = manualCore("manual-block", { enabled: false });
    const { fixtures } = mockApi([
      ...core.routes,
      { method: "GET", path: "/feeds/manual-block", body: () => ({ ...(fixtures["/feeds/manual-block"] as object), enabled: false }) },
      core.importRoute("ads.example\n"),
    ]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\n"], "l.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("ads.example"), T);
    expect(await screen.findByText(/The feed is off, so the file is not read into entries/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for the update's result/)).toBeNull();
  }, 20000);

  it("stops waiting when the newest run already read the saved text, and says so", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const x0 = core.st.version;
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // Back to X0 before X1's run started (a re-ingest of X0 held the feed).
    replaceText("||original.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).toBe(x0), T);
    // The re-ingest of X0 ends; core then skips the save's run: the newest run with a blob read X0.
    const reingest = core.finishRun(x0, { kind: "reingest", updated_at: core.st.saves[0]!.at });
    expect(await screen.findByText(/Core made no new run: run \d+ already read this text/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(`Update ${reingest}`)).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for the update's result/)).toBeNull();
  }, 15000);

  it("says when core tries the run again (manual_retry_at), and still shows that run", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // The heavy lane was full: core freed the feed and tries the run again in a minute.
    core.st.busy = false;
    core.st.retryAt = "2026-11-23T10:01:30.000000Z";
    expect(await screen.findByText(/its update could not start .* Core tries it again at/, undefined, T)).toBeInTheDocument();
    const id = core.finishRun();
    runEvent(core, id);
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
  }, 15000);
});

describe("a reconnect or lagged stream never downloads an open manual file again", () => {
  it("refetches everything else; a feed_run marks only a closed editor's file stale", () => {
    const qc = new QueryClient();
    // An open editor observes its file (round 3: a closed one's is marked stale by a reconnect too, W7).
    qc.setQueryData(qk.manualFile("manual-block"), { version: "a" });
    const read = vi.fn(() => new Promise<never>(() => {}));
    const stop = new QueryObserver(qc, { queryKey: qk.manualFile("manual-block"), queryFn: read, staleTime: Infinity }).subscribe(() => {});
    qc.setQueryData(qk.config("feeds"), []);
    invalidateAll(qc);
    expect(qc.getQueryState(qk.manualFile("manual-block"))?.isInvalidated).toBe(false);
    expect(qc.getQueryState(qk.config("feeds"))?.isInvalidated).toBe(true);
    applyEvent(qc, { type: "lagged", data: null });
    expect(qc.getQueryState(qk.manualFile("manual-block"))?.isInvalidated).toBe(false);
    expect(read).not.toHaveBeenCalled();
    stop();
    // No editor observes it: a feed_run marks it stale, so the next read takes the new file.
    applyEvent(qc, feedRunFrame([{ feed: "manual-block", run: 9 }]));
    expect(qc.getQueryState(qk.manualFile("manual-block"))?.isInvalidated).toBe(true);
  });

  it("an open editor reads its runs after a reconnect instead of the file", async () => {
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(50);
    const reads = core.st.fileReads;
    const runsBefore = calls.filter((c) => c.path === "/feeds/manual-block/runs").length;
    act(() => {
      const s = socket() as unknown as { open: () => void; close?: () => void; onclose?: () => void };
      s.open();
      s.onclose?.();
    });
    await sleep(1500);
    act(() => socket().open());
    await waitFor(() => expect(calls.filter((c) => c.path === "/feeds/manual-block/runs").length).toBeGreaterThan(runsBefore), T);
    expect(core.st.fileReads).toBe(reads);
  });
});
