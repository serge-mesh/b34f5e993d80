// The open editor takes each of its feed's runs from a coalesced event.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { manualCore } from "@/test/manual-core";
import { feedRunFrame, truncatedRunFrame } from "@/test/events";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));


describe("the open editor takes each of its feed's runs from a coalesced event", () => {
  const runsReads = (calls: Call[]) => gets(calls, "/feeds/manual-block/runs").length;
  const editorText = () => EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!.state.doc.toString();
  async function typeAtEnd(text: string) {
    await screen.findByTestId("code-editor", undefined, T);
    const view = EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!;
    act(() => view.dispatch({ changes: { from: view.state.doc.length, insert: text } }));
  }

  it("shows its save's run from an event listing other feeds' runs too, on that event", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    act(() => socket().open());
    await pause(300);
    const before = runsReads(calls);
    const mine = core.finishRun();
    act(() => socket().emit(feedRunFrame([{ feed: "manual-allow", run: 40, saved_at: core.st.savedAt, version: "x" }, core.item(mine), { feed: "hagezi-tif", run: 41 }])));
    // On its event, before the poll's next read (2 s after the save).
    expect(await screen.findByText(`Update ${mine}`, undefined, { timeout: 800 })).toBeInTheDocument();
    expect(runsReads(calls)).toBe(before + 1);
  });

  it("takes another writer's save from its run in a coalesced event without reading the runs; another feed's run of a later save changes nothing", async () => {
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    act(() => socket().open());
    await pause(300);
    const before = runsReads(calls);
    const v = core.append("||elsewhere.example^");
    const run = core.finishRun(v);
    const later = "2026-11-23T11:00:00.000000Z";
    act(() => socket().emit(feedRunFrame([{ feed: "manual-allow", run: 40, version: "zz", saved_at: later }])));
    await pause(300);
    expect(editorText()).not.toContain("||elsewhere.example^");
    act(() => socket().emit(feedRunFrame([{ feed: "manual-allow", run: 40, version: "zz", saved_at: later }, core.item(run)])));
    await waitFor(() => expect(editorText()).toContain("||elsewhere.example^"), T);
    expect(runsReads(calls)).toBe(before);
    expect(core.st.fileReads).toBe(2);
  });

  it("reads its runs when an event lists only some, so a save it left out is placed", async () => {
    const core = manualCore();
    const { calls } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    act(() => socket().open());
    await pause(300);
    const before = runsReads(calls);
    core.finishRun(core.append("||elsewhere.example^"));
    act(() => socket().emit(truncatedRunFrame([{ feed: "manual-allow", run: 40 }])));
    await waitFor(() => expect(runsReads(calls)).toBe(before + 1), T);
    await waitFor(() => expect(editorText()).toContain("||elsewhere.example^"), T);
  });

  it("finds its save's run on an event that lists only some, before the poll's next read", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await typeAtEnd("||mine.example^\n");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Waiting for the update's result/, undefined, T);
    act(() => socket().open());
    await pause(300);
    const mine = core.finishRun();
    act(() => socket().emit(truncatedRunFrame()));
    expect(await screen.findByText(`Update ${mine}`, undefined, { timeout: 800 })).toBeInTheDocument();
  });
});
