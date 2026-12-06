// An editor re-reads the runs after a page write that starts no wait.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { createLine, pageWrite, recordSave } from "@/features/feeds/manual-line";
import { socket, openSocket, sleep } from "@/test/sockets";
// The pages these tests open (routes load them lazily), loaded with the file: vitest transforms a
// page's module on its first use, which took most of a first test's 8 s step (T, J1's "Build now")
// on a loaded machine. T then bounds the page's own rendering and reads, not that.
import "@/features/bundles/bundle-page";
import "@/features/feeds/feed-page";
import "@/features/feed-providers/provider-page";
import "@/features/feeds/feeds-page";
import "@/features/feeds/new-feed";

const T = { timeout: 8000 };


describe("an editor re-reads the runs after a page write that starts no wait", () => {
  const editorText = () => EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!.state.doc.toString();

  async function importHeld(core: ReturnType<typeof manualCore>, lines: string, during: () => void, afterCore: boolean) {
    const user = userEvent.setup();
    const { fetchMock, calls } = mockApi([...core.routes, core.importRoute(lines)]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    openSocket();
    await sleep(100);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File([lines], "l.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method === "POST" && new URL(req.url).pathname.endsWith("/import") && !held) {
        held = true;
        // Held before core takes it (it then sees the other writer's save), or after (its answer is delayed).
        if (afterCore) {
          const answer = await fetchMock(req);
          await gate;
          return answer;
        }
        await gate;
      }
      return fetchMock(req);
    });
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(held).toBe(true), T);
    await sleep(50);
    during();
    await sleep(100);
    await act(async () => release());
    return { calls, fetchMock };
  }

  it("a failed import: another writer's append whose run arrived meanwhile shows", async () => {
    const core = manualCore();
    const { fetchMock } = await importHeld(
      core,
      "||imported.example^\n",
      () => {
        const run = core.finishRun(core.append("||other.example^"));
        act(() => socket().emit({ type: "feed_run", data: core.event(run) }));
      },
      false,
    );
    expect(await screen.findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(editorText()).toContain("||other.example^"), T);
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("an unchanged import: the same", async () => {
    const core = manualCore();
    const { fetchMock } = await importHeld(
      core,
      core.st.content,
      () => {
        const run = core.finishRun(core.append("||other.example^"));
        act(() => socket().emit({ type: "feed_run", data: core.event(run) }));
      },
      true,
    );
    expect(await screen.findByText(/Nothing changed/, undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(editorText()).toContain("||other.example^"), T);
    vi.stubGlobal("fetch", fetchMock);
  }, 20000);

  it("pageWrite tells the editors when a write ends without a save to wait for", async () => {
    const l = createLine();
    let rechecks = 0;
    l.rechecks.add(() => rechecks++);
    // A save that changed the file: its run is waited for.
    await pageWrite(l, async () => 1, () => recordSave(l, { version: "a", at: "2026-11-24T00:00:01Z", content: null }));
    expect(rechecks).toBe(0);
    // An unchanged one, a failed one, one whose answer can't be taken.
    await pageWrite(l, async () => 1, () => null);
    expect(rechecks).toBe(1);
    await expect(pageWrite(l, () => Promise.reject(new Error("409")), () => null)).rejects.toThrow("409");
    expect(rechecks).toBe(2);
    await expect(
      pageWrite(
        l,
        async () => 1,
        () => {
          throw new Error("bad");
        },
      ),
    ).rejects.toThrow("bad");
    expect(rechecks).toBe(3);
    // Told after the line counts the write done, so the runs it reads are placed.
    let writesThen = -1;
    l.rechecks.clear();
    l.rechecks.add(() => (writesThen = l.writes));
    await pageWrite(l, async () => 1, () => null);
    expect(writesThen).toBe(0);
    writesThen = -1;
    await expect(pageWrite(l, () => Promise.reject(new Error("409")), () => null)).rejects.toThrow("409");
    expect(writesThen).toBe(0);
  });
});
