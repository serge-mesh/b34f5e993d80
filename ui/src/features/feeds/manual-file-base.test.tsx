// A manual feed's editor: its base is the version its save returned, the post-save result is the
// run of the saved version, and large files stay cheap to edit and import.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Text } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };


function editorView(): EditorView {
  const host = screen.getByTestId("code-editor");
  return EditorView.findFromDOM(host.querySelector(".cm-editor") as HTMLElement)!;
}
async function typeAtEnd(text: string) {
  await screen.findByTestId("code-editor", undefined, T);
  const view = editorView();
  act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
}

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("the editor's base is the version its save returned", () => {
  it("never reads the file after a save, so a later append makes the next save a 409, not a silent overwrite", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).not.toBe(v1), T);
    const v2 = core.st.version;
    // Another writer appends right after the save.
    core.append("||concurrent.example^");
    await screen.findByText(v2, undefined, T);
    expect(core.st.fileReads).toBe(1);
    await typeAtEnd("||more.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("The file changed since you opened it", undefined, T)).toBeInTheDocument();
    const puts = mutations(calls).filter((c) => c.method === "PUT");
    expect(puts.map((c) => c.query.get("base_version"))).toEqual([v1, v2]);
    expect(core.st.content).toContain("||concurrent.example^");
    // Reload shows the other writer's line.
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||concurrent.example^"), T);
  });

  it("reloads a clean editor when a run of another version arrives, and warns a dirty one", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await waitFor(() => expect(screen.getByText(core.st.version)).toBeInTheDocument(), T);
    // Let the editor note the newest run before the other writer's.
    await new Promise((r) => setTimeout(r, 50));
    const v = core.append("||elsewhere.example^");
    const r8 = core.finishRun(v);
    act(() => socket().emit({ type: "feed_run", data: core.event(r8) }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
    expect(screen.getByText(v)).toBeInTheDocument();
    // Now with edits: the text stays and the page says the file changed.
    await typeAtEnd("||draft.example^\n");
    const v3 = core.append("||third.example^");
    const r9 = core.finishRun(v3);
    act(() => socket().emit({ type: "feed_run", data: core.event(r9) }));
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(editorView().state.doc.toString()).toContain("||draft.example^");
    expect(editorView().state.doc.toString()).not.toContain("||third.example^");
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||third.example^"), T);
  });
});

describe("the post-save result is the run of the saved version", () => {
  it("keeps waiting past 4 s instead of showing the previous run, then shows the matching run", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    await new Promise((r) => setTimeout(r, 4500));
    expect(screen.queryByText("Update 7")).toBeNull();
    expect(screen.getByText(/Waiting for the update's result/)).toBeInTheDocument();
    const id = core.finishRun(core.st.version, { status: "rejected", gate: "parse_errors", error: "1 of 3 rule lines can't be read" });
    act(() => socket().emit({ type: "feed_run", data: core.event(id) }));
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/^Rejected by the update gate/)).toBeInTheDocument();
    expect(calls.filter((c) => c.path.endsWith("/runs")).length).toBeGreaterThan(1);
  }, 15000);

  it("finds the run by polling when no event comes", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const id = core.finishRun(core.st.version);
    expect(await screen.findByText(`Update ${id}`, undefined, T)).toBeInTheDocument();
  });

  it("says so when a newer save took the run, and when the feed is disabled", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    const other = core.append("||newer.example^");
    const id = core.finishRun(other);
    act(() => socket().emit({ type: "feed_run", data: core.event(id) }));
    expect(await screen.findByText(/changed again before this save's run started/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(`Update ${id}`)).toBeInTheDocument();
  });

  it("doesn't wait for a run of a disabled feed", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fixtures } = mockApi([...core.routes, { method: "GET", path: "/feeds/manual-block", body: () => ({ ...(fixtures["/feeds/manual-block"] as object), enabled: false }) }]);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/The feed is off, so the file is not read into entries/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for the update's result/)).toBeNull();
  });
});

describe("large files", () => {
  it("tracks the editor's dirtiness without turning the document into a string per keystroke", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    core.st.content = "||line.example^\n".repeat(20000);
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    const spy = vi.spyOn(Text.prototype, "toString");
    for (let i = 0; i < 30; i++) await typeAtEnd("x");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    // Typing the same text back makes it clean again (Text.eq on shared subtrees).
    const view = editorView();
    act(() => view.dispatch({ changes: { from: view.state.doc.length - 30, to: view.state.doc.length } }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeDisabled());
    expect(spy).not.toHaveBeenCalled();
    await typeAtEnd("||new.example^\n");
    const v1 = core.st.version;
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(core.st.version).not.toBe(v1), T);
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });

  it("imports into a manual feed with the editor's version, without reading the file again", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v1 = core.st.version;
    let readsBefore = -1;
    let statusBefore = -1;
    const { calls } = mockApi([
      ...core.routes,
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        body: () => {
          readsBefore = core.st.fileReads;
          statusBefore = core.st.statusReads;
          return { feed: "manual-block", created: false, version: core.append("ads.example"), saved_at: core.st.savedAt, changed: true, run_queued: false, entries: null };
        },
      },
    ]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\n"], "l.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/manual-block/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/manual-block/import")!;
    // A plain list is read in the feed's format: the dialog pins the one it showed (F1).
    expect(Object.fromEntries(post.query)).toEqual({ mode: "replace", base_version: v1, format: "adblock", strict_hostnames: "false" });
    expect(post.body).toBe("ads.example\n");
    expect(post.headers.get("content-type")).toBe("application/octet-stream");
    expect(readsBefore).toBe(1);
    expect(statusBefore).toBe(0);
    // The import changed the file: the clean editor reads it again and waits for its run.
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("ads.example"), T);
    expect(await screen.findByText(/Waiting for the update's result/, undefined, T)).toBeInTheDocument();
  });

});
