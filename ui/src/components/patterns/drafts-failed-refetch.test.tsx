
import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi, reply } from "@/test/mock-api";
import { resolveIntent } from "@/test/lookup-core";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { qk } from "@/api/queries";
import { QueryView } from "@/components/common/states";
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
const busy = () => new Response(JSON.stringify({ error: { code: "busy", message: "temporary failure" } }), { status: 503, headers: { "content-type": "application/json" } });

describe("a failed refetch never takes away a draft", () => {
  it("keeps text typed while a clean editor's reload downloads when the reload fails, and offers Reload", async () => {
    const core = manualCore();
    const { fetchMock } = mockApi(core.routes);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await sleep(100);
    const hold = holdFirst(fetchMock, (req) => req.method === "GET" && new URL(req.url).pathname.endsWith("/file"), busy);
    const v = core.append("||elsewhere.example^");
    runEvent(core, core.finishRun(v));
    await waitFor(() => expect(hold.held()).toBe(true), T);
    await typeAtEnd("||my-draft.example^\n");
    await act(async () => hold.release());
    expect(await screen.findByText("The file changed elsewhere", undefined, T)).toBeInTheDocument();
    expect(screen.getByTestId("refetch-error")).toHaveTextContent("temporary failure");
    expect(editorView().state.doc.toString()).toContain("||my-draft.example^");
    // Reload (the admin's choice) takes the other writer's file.
    vi.stubGlobal("fetch", fetchMock);
    await userEvent.setup().click(screen.getByRole("button", { name: /Reload the file/ }));
    await waitFor(() => expect(editorView().state.doc.toString()).toContain("||elsewhere.example^"), T);
  });

  it("keeps the editor's text when the feed's own refetch fails", async () => {
    const core = manualCore();
    let failing = false;
    const { fixtures } = mockApi([...core.routes, { method: "GET", path: "/feeds/manual-block", body: () => (failing ? reply(503, { error: { code: "busy", message: "temporary failure" } }) : fixtures["/feeds/manual-block"]) }]);
    const { queryClient } = renderApp("/feeds/manual-block");
    await typeAtEnd("||draft.example^\n");
    failing = true;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: qk.entity("feeds", "manual-block") });
    });
    await sleep(100);
    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(editorView().state.doc.toString()).toContain("||draft.example^");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });

  const LOOKUP_PROVIDER = { id: "q9", name: "Quad9", module: "dns", category: "security", config: {} };
  it.each([
    { name: "a feed provider", path: "/feed-providers/hagezi?tab=settings", api: "/feed-providers/hagezi", key: qk.entity("feed-providers", "hagezi") },
    { name: "a bundle", path: "/bundles/block-common?tab=settings", api: "/bundles/block-common", key: qk.entity("bundles", "block-common") },
    // A lookup provider's form is its resolved view (#12), read with it and read again with it.
    { name: "a lookup provider", path: "/lookup-providers/q9?tab=settings", api: "/lookup-providers/q9", key: qk.entity("lookup-providers", "q9"), body: LOOKUP_PROVIDER, also: { path: "/lookup-providers/q9/resolved", body: resolveIntent(LOOKUP_PROVIDER) } },
    { name: "an edge", path: "/edges/e-cacc845b?tab=settings", api: "/edges", key: qk.edges },
  ])("keeps $name's form draft when its page's refetch fails", async ({ path, api, key, body, also }) => {
    const user = userEvent.setup();
    let failing = false;
    const fail = () => reply(503, { error: { code: "busy", message: "temporary failure" } });
    const { fixtures } = mockApi([
      { method: "GET", path: api, body: () => (failing ? fail() : (body ?? fixtures[api])) },
      ...(also ? [{ method: "GET", path: also.path, body: () => (failing ? fail() : also.body) }] : []),
    ]);
    const { queryClient } = renderApp(path);
    const name = await screen.findByLabelText("Name", undefined, T);
    await user.clear(name);
    await user.type(name, "Draft name");
    failing = true;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: key });
    });
    await waitFor(() => expect(queryClient.getQueryState(key)?.status).toBe("error"), T);
    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(screen.getByLabelText("Name")).toHaveValue("Draft name");
  });

  it("QueryView keeps what it shows on a failed refetch", () => {
    const refetch = vi.fn();
    render(
      <QueryView query={{ data: "shown", error: new Error("boom"), isPending: false, refetch }}>
        {(d) => <p>{d}</p>}
      </QueryView>,
    );
    expect(screen.getByText("shown")).toBeInTheDocument();
    expect(screen.getByTestId("refetch-error")).toHaveTextContent("boom");
    act(() => screen.getByRole("button", { name: "Retry" }).click());
    expect(refetch).toHaveBeenCalled();
  });
});
