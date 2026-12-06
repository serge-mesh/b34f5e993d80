// A feed's status says whether a run is coming.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { jobFrame } from "@/test/events";
import { renderApp } from "@/test/render";
import { socket, openSocket, sleep } from "@/test/sockets";

const T = { timeout: 8000 };

/** Opens the page's event socket: call once the page shows (the app creates it as it mounts). */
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

/** A job event as core sends it (test/events.ts `jobFrame`: JobEvent with its `run` and `dropped`). */
const job = jobFrame;

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("the feed's status says whether a run is coming", () => {
  it("keeps waiting, saying nothing, while core is idle with nothing to retry but no run read the file yet", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // core frees the feed just before it starts a save queued behind its run.
    core.st.busy = false;
    await sleep(2600);
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();
    expect(screen.queryByText(/Core made no new run|tries it again/)).toBeNull();
    const id = core.finishRun();
    runEvent(core, id);
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
  }, 15000);

  it("says core made no run when the file changed again and the newest run already read the newer text", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    // Another writer puts the original text back before the save's run started: core skips it.
    core.save("||original.example^\n");
    core.st.busy = false;
    expect(await screen.findByText(/changed again before this save's run started, and run 7 already read the newer text/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText("Update 7")).toBeInTheDocument();
    // The status told the clean editor of the other writer's save (no run, no event): it takes it.
    await waitFor(() => expect(editorView().state.doc.toString()).toBe("||original.example^\n"), T);
  }, 15000);

  it("shows a manual feed's file version and pending retry on its Status tab", async () => {
    const { fixtures } = mockApi([
      {
        method: "GET",
        path: "/feeds/manual-block/status",
        body: () => ({ ...(fixtures["/feeds/manual-block/status"] as object), manual_retry_at: "2026-11-23T10:42:00.000000Z" }),
      },
    ]);
    renderApp("/feeds/manual-block?tab=overview");
    expect(await screen.findByText("406dfda686b20c67", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Core tries again at/)).toBeInTheDocument();
  });

  it("polls at once when a job of the feed ends (job event), e.g. a run that failed and is retried", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||one.example^\n");
    openSocket();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    act(() => socket().emit(job("feed_ingest", "manual-block", "start")));
    expect(await screen.findByText(/An update of this feed is running now/, undefined, T)).toBeInTheDocument();
    // Another feed's job isn't this one's.
    act(() => socket().emit(job("feed_ingest", "manual-allow", "end")));
    expect(screen.getByText(/An update of this feed is running now/)).toBeInTheDocument();
    // A re-ingest that held the feed ends too: any run of the feed counts.
    act(() => socket().emit(job("feed_reingest", "manual-block", "end")));
    await waitFor(() => expect(screen.queryByText(/An update of this feed is running now/)).toBeNull(), T);
    await sleep(300);
    core.st.busy = false;
    core.st.retryAt = "2026-11-23T10:01:30.000000Z";
    const reads = core.st.statusReads;
    act(() => socket().emit(job("feed_ingest", "manual-block", "end", { outcome: "failed" })));
    // Before the next poll of the backoff (2 s).
    await waitFor(() => expect(core.st.statusReads).toBe(reads + 1), { timeout: 1000 });
    expect(await screen.findByText(/Core tries it again at/, undefined, { timeout: 1000 })).toBeInTheDocument();
  });
});
