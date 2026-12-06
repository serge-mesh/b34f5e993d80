// Importing into a feed: never a setting a file might declare past its head, a fresh base_version
// for a manual feed, and a JSON document without a UTF-8 BOM.
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { TopLevelKeys, importBody, inspectFile } from "@/lib/import-file";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };

/** The `feed_run` event core sends for a stored run of the mock (its version and save time). */
const runEvent = (core: ReturnType<typeof manualCore>, run: number) => act(() => socket().emit({ type: "feed_run", data: core.event(run) }));

describe("an import never sends a setting a file might declare past its head", () => {
  const list = Array.from({ length: 22000 }, (_, i) => `name${i}.example`);
  const misp = (extra: Record<string, unknown> = {}) => new File([JSON.stringify({ name: "Threats", type: "hostname", list, ...extra })], "threats.json");
  const importRoute = { method: "POST", path: "/feeds/import", status: 201, body: (c: Call) => ({ feed: c.query.get("id"), created: true, version: "x", changed: true, run_queued: false, entries: null }) };

  async function importNew(file: File) {
    const user = userEvent.setup();
    const { calls } = mockApi([importRoute]);
    renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), file);
    await within(dialog).findByText(/Only the file's first/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    return Object.fromEntries(mutations(calls).find((c) => c.path === "/feeds/import")!.query);
  }

  it("reads a picket_feed after a long list while sending, and sends none of the export's settings", async () => {
    const file = misp({ picket_feed: { id: "threats", format: "misp-warninglist", category: "security", name: "Threats" } });
    expect((await inspectFile(file)).kind).toBe("misp-list");
    expect(await importNew(file)).toEqual({ id: "threats" });
  });

  it("still sends the category for a long MISP list without picket_feed", async () => {
    expect(await importNew(misp())).toEqual({ id: "threats", category: "mixed" });
  });

  it("reads top-level keys across chunks, escapes and nesting", async () => {
    const k = new TopLevelKeys();
    for (const c of ['{"list":["picket_feed",{"picket_feed":1}],"na', 'me":"x","pi', "cket\\u005ffe", 'ed":{"a":"}"}}']) k.push(c);
    // Only what tells the kind is kept (J3): the first key, then picket_feed and list as they appear.
    expect(k.keys).toEqual(["list", "picket_feed"]);
    expect(k.kind()).toBe("misp-export");
    const split = new TopLevelKeys();
    for (const c of ['{"picket_f', "eed\u005fexp", 'ort":1,"list":[]}']) split.push(c);
    expect(split.kind()).toBe("json-export");
    const small = new File([JSON.stringify({ list: ["a"], picket_feed: { category: "security" } })], "s.json");
    const info = await inspectFile(small);
    expect(info).toMatchObject({ kind: "misp-export" });
    expect(info.partial).toBeUndefined();
    expect((await importBody({ file: small, text: "", info })).kind).toBe("misp-export");
  });
});

describe("an import into a manual feed sends a fresh base_version", () => {
  async function importOnce(user: ReturnType<typeof userEvent.setup>) {
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\n"], "l.txt"));
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
  }
  const posts = (calls: Call[]) => mutations(calls).filter((c) => c.path === "/feeds/manual-block/import");

  it("reads the version from the feed's status after a feed_run while the editor was closed", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { calls } = mockApi([...core.routes, core.importRoute("ads.example\n")]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(screen.queryByTestId("code-editor")).toBeNull(), T);
    const v = core.append("||elsewhere.example^");
    runEvent(core, core.finishRun(v));
    await importOnce(user);
    await waitFor(() => expect(posts(calls)).toHaveLength(1), T);
    expect(posts(calls)[0]!.query.get("base_version")).toBe(v);
    // The version came without the file's content (F4).
    expect(core.st.fileReads).toBe(1);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
  }, 20000);

  it("reads the version again after a 409, so the next try goes through", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const v0 = core.st.version;
    const { calls } = mockApi([...core.routes, core.importRoute("ads.example\n")]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(screen.queryByTestId("code-editor")).toBeNull(), T);
    // Another writer appends while this page's event stream is down: no feed_run arrives.
    const v1 = core.append("||missed.example^");
    await importOnce(user);
    expect(await screen.findByText(/The file changed since this page read it/, undefined, T)).toBeInTheDocument();
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(posts(calls)).toHaveLength(2), T);
    expect(posts(calls).map((p) => p.query.get("base_version"))).toEqual([v0, v1]);
    expect(core.st.fileReads).toBe(1);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
  }, 20000);
});

describe("a JSON document is sent without a UTF-8 BOM", () => {
  const BOM = new Uint8Array([0xef, 0xbb, 0xbf]);
  async function rawBodies(run: () => Promise<void>, routes: Parameters<typeof mockApi>[0]) {
    const { fetchMock } = mockApi(routes);
    const raw: Uint8Array[] = [];
    vi.stubGlobal("fetch", async (req: Request) => {
      if (req.method !== "GET") raw.push(new Uint8Array(await req.clone().arrayBuffer()));
      return fetchMock(req);
    });
    await run();
    return raw;
  }

  it("imports a JSON export saved with a BOM", async () => {
    const user = userEvent.setup();
    const exp = { picket_feed_export: 1, feed: { id: "x", name: "X", format: "adblock", category: "security" }, entries: [] };
    const raw = await rawBodies(
      async () => {
        renderApp("/new/feed?start=import");
        const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
        await user.upload(within(dialog).getByLabelText("File"), new File([BOM, JSON.stringify(exp)], "x.json"));
        await within(dialog).findByText(/x\.json: a JSON export/, undefined, T);
        await user.click(within(dialog).getByRole("button", { name: "Import" }));
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull(), T);
      },
      [{ method: "POST", path: "/feeds/import", status: 201, body: { feed: "x", created: true, version: "v", changed: true, run_queued: false, entries: 0 } }],
    );
    expect(raw).toHaveLength(1);
    expect(raw[0]![0]).toBe("{".charCodeAt(0));
    expect(JSON.parse(new TextDecoder().decode(raw[0]))).toEqual(exp);
  });

});
