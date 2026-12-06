// A manual feed's open editor when an instance recovery replaced core's data (decision record
// 0240; api/events.ts `resync` as replaced, which app-shell.tsx calls once core's identity names
// another dataset): the editor forgets the saves it knew, reads the file once and takes it; a
// dirty editor keeps its text and says the file changed.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { feedRunFrame, truncatedRunFrame } from "@/test/events";
import { resync } from "@/api/events";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));


/** The backup's save time: older than every save the page saw (core keeps a recovered file's own). */
const BACKED_UP_AT = "2026-11-20T08:00:00.000000Z";
const RECOVERED = "||recovered.example^\n";
const TOAST = "An instance recovery replaced the file: reloaded.";
/** The dataset the page loaded with (test/fixtures/core.json `/identity`). */
const LOADED_WITH = "d-0000000000000001";
const editorView = () => EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!;
const editorText = () => editorView().state.doc.toString();
const typeAtEnd = (text: string) => act(() => editorView().dispatch({ changes: { from: editorView().state.doc.length, insert: text } }));

/**
 * The feed's page with its editor open on the socket, after another writer's save the editor took
 * from its run's event (so the page knows a save later than the backup's).
 */
async function editorAfterSaves() {
  const core = manualCore();
  const { calls } = mockApi(core.routes);
  const rendered = renderApp("/feeds/manual-block");
  await screen.findByTestId("code-editor", undefined, T);
  act(() => socket().open());
  await pause(300);
  const run = core.finishRun(core.append("||elsewhere.example^"));
  act(() => socket().emit(feedRunFrame([core.item(run)])));
  await waitFor(() => expect(editorText()).toContain("||elsewhere.example^"), T);
  await waitFor(() => expect(core.st.fileReads).toBe(2), T);
  return { core, calls, ...rendered };
}

/**
 * After the replacement: the editor's next save is built on the recovered file, and carries the
 * dataset the page loaded with, which core refuses from now on (`409 dataset_replaced`,
 * web/protect.rs): the page saves again once reloaded. This mock core doesn't refuse it, so later
 * runs' reads can be counted too: they download nothing.
 */
async function savesOnRecovered(core: ReturnType<typeof manualCore>, calls: Call[], reads: number) {
  const user = userEvent.setup();
  typeAtEnd("||mine.example^\n");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(mutations(calls).filter((c) => c.method === "PUT")).toHaveLength(1), T);
  expect(mutations(calls)[0]!.body).toBe(`${RECOVERED}||mine.example^\n`);
  expect(mutations(calls)[0]!.headers.get("x-picket-dataset")).toBe(LOADED_WITH);
  expect(mutations(calls)[0]!.query.get("base_version")).toEqual(expect.any(String));
  await screen.findByText(/Waiting for the update's result/, undefined, T);
  expect(screen.queryByText("The file changed since you opened it")).toBeNull();
  act(() => socket().emit(truncatedRunFrame()));
  await pause(500);
  expect(core.st.fileReads).toBe(reads);
}

describe("a manual feed's editor when a recovery replaced core's data", () => {
  it("a clean editor reads the file once and takes it, older save time and all", async () => {
    const { core, calls, queryClient } = await editorAfterSaves();
    core.replace(RECOVERED, BACKED_UP_AT);
    act(() => resync(queryClient, true));
    await waitFor(() => expect(editorText()).toBe(RECOVERED), T);
    expect(screen.getAllByText(TOAST)).toHaveLength(1);
    await pause(300);
    expect(core.st.fileReads).toBe(3);
    await savesOnRecovered(core, calls, 3);
  });

  it("a read out when the replacement is seen (it read the file before it) is sent again", async () => {
    const core = manualCore();
    let hold: Promise<void> | null = null;
    const file = core.routes.find((r) => r.method === "GET" && r.path === "/feeds/manual-block/file")!;
    // The answer is the file as the read finds it; it arrives when `hold` lets it.
    const { calls, queryClient } = (() => {
      const m = mockApi([
        {
          method: "GET",
          path: "/feeds/manual-block/file",
          body: async (c: Call) => {
            const answer = (file.body as (c: Call) => unknown)(c);
            if (hold) await hold;
            return answer;
          },
        },
        ...core.routes,
      ]);
      const r = renderApp("/feeds/manual-block");
      return { calls: m.calls, queryClient: r.queryClient };
    })();
    await screen.findByTestId("code-editor", undefined, T);
    act(() => socket().open());
    await pause(300);
    let release: () => void = () => {};
    hold = new Promise<void>((r) => (release = r));
    const run = core.finishRun(core.append("||elsewhere.example^"));
    act(() => socket().emit(feedRunFrame([core.item(run)])));
    await waitFor(() => expect(core.st.fileReads).toBe(2), T);
    core.replace(RECOVERED, BACKED_UP_AT);
    act(() => resync(queryClient, true));
    await pause(200);
    hold = null;
    release();
    await waitFor(() => expect(editorText()).toBe(RECOVERED), T);
    await pause(300);
    expect(core.st.fileReads).toBe(3);
    await savesOnRecovered(core, calls, 3);
  });

  it("a dirty editor keeps its text and says the file changed; Reload takes the recovered file", async () => {
    const user = userEvent.setup();
    const { core, queryClient } = await editorAfterSaves();
    typeAtEnd("||draft.example^\n");
    core.replace(RECOVERED, BACKED_UP_AT);
    act(() => resync(queryClient, true));
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(editorText()).toContain("||draft.example^");
    await user.click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorText()).toBe(RECOVERED), T);
  });

  it("an editor closed at the time (another tab of the page) opens on the recovered file, read once", async () => {
    const user = userEvent.setup();
    const { core, calls, queryClient } = await editorAfterSaves();
    await user.click(screen.getByRole("tab", { name: "Updates" }));
    await waitFor(() => expect(screen.queryByTestId("code-editor")).toBeNull(), T);
    core.replace(RECOVERED, BACKED_UP_AT);
    act(() => resync(queryClient, true));
    await pause(300);
    await user.click(screen.getByRole("tab", { name: "File" }));
    await screen.findByTestId("code-editor", undefined, T);
    await waitFor(() => expect(editorText()).toBe(RECOVERED), T);
    await pause(300);
    expect(editorText()).toBe(RECOVERED);
    expect(core.st.fileReads).toBe(3);
    await savesOnRecovered(core, calls, 3);
  });
});
