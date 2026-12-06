// Importing an export into a new feed keeps the export's settings (feeds.md §4).
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { importNewQuery } from "@/features/feeds/data";

const T = { timeout: 8000 };

/**
 * The import leads to the new feed's page: the test ends once the router has settled there, so no
 * pending transition of it runs after the test's environment is gone.
 */
async function landed(router: ReturnType<typeof renderApp>["router"], path: string) {
  await waitFor(() => {
    expect(router.state.location.pathname).toBe(path);
    expect(router.state.status).toBe("idle");
  }, T);
}

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("importing an export into a new feed keeps the export's settings", () => {
  const header = [
    "! picket-feed-export: 1",
    "! feed: sec-a",
    "! name: Sec A",
    "! provider: ",
    "! exported_at: 2026-11-23T11:15:56Z",
    "! format: adblock",
    "! format_options: {}",
    '! rule_policy: {"redirects":"keep","client_rules":"keep","browser_changes":"keep"}',
    "! category: security",
    "! safety_check_against: null",
    "! picket-first-seen: 2026-11-23T11:15:54Z",
    "||evil.example^",
    "||bad.example^",
    "! picket-first-seen: none",
    "",
  ].join("\n");

  /** core's `POST feeds/import` for a file export: the query's format and category win over the header (feeds/transfer.rs). */
  const created: Record<string, unknown>[] = [];
  const importRoute = {
    method: "POST",
    path: "/feeds/import",
    status: 201,
    body: (c: Call) => {
      const file = typeof c.body === "string" ? c.body : "";
      const h = Object.fromEntries(
        file
          .split("\n")
          .filter((l) => l.startsWith("! ") && l.includes(": "))
          .map((l) => [l.slice(2, l.indexOf(":")), l.slice(l.indexOf(":") + 2)]),
      );
      const feed = {
        id: c.query.get("id") ?? h.feed,
        format: c.query.get("format") ?? h.format ?? "adblock",
        category: c.query.get("category") ?? h.category ?? "mixed",
      };
      created.push(feed);
      return { feed: feed.id, created: true, version: "x", changed: true, run_queued: false, entries: null };
    },
  };

  it("sends no format or category for a text file export, and shows what it declares", async () => {
    const user = userEvent.setup();
    created.length = 0;
    const { calls } = mockApi([importRoute]);
    const { router } = renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), new File([header], "sec-a.txt", { type: "text/plain" }));
    const declared = await within(dialog).findByLabelText("What the file declares", undefined, T);
    expect(within(declared).getByText("Security")).toBeInTheDocument();
    expect(within(declared).getByText("Adblock")).toBeInTheDocument();
    // The file isn't put into the paste box, and no format or category picker is offered.
    expect(within(dialog).queryByLabelText("…or paste")).toBeNull();
    expect(within(dialog).queryByLabelText("Format")).toBeNull();
    const id = within(dialog).getByLabelText("New feed id");
    expect(id).toHaveValue("sec-a");
    await user.clear(id);
    await user.type(id, "sec-b");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/import")!;
    expect([...post.query.keys()].sort()).toEqual(["id"]);
    expect(post.query.get("id")).toBe("sec-b");
    expect(post.body).toBe(header);
    expect(post.headers.get("content-type")).toBe("application/octet-stream");
    expect(created.at(-1)).toEqual({ id: "sec-b", format: "adblock", category: "security" });
    await landed(router, "/feeds/sec-b");
  });

  it("sends the picked format, category and domains_as for a plain list", async () => {
    const user = userEvent.setup();
    created.length = 0;
    const { calls } = mockApi([importRoute]);
    const { router } = renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\ntracker.example\n"], "my list.txt", { type: "text/plain" }));
    expect(await within(dialog).findByText(/a plain list file/, undefined, T)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("New feed id")).toHaveValue("my-list");
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    const post = mutations(calls).find((c) => c.path === "/feeds/import")!;
    expect(Object.fromEntries(post.query)).toEqual({ id: "my-list", format: "plain", category: "mixed", domains_as: "exact" });
    await landed(router, "/feeds/my-list");
  });

  it("builds the query from the file's kind", () => {
    const v = { id: "x", name: "", format: "hosts", category: "privacy", domainsAs: "exact" };
    expect(importNewQuery("json-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("file-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("misp-export", v)).toEqual({ id: "x", name: undefined });
    expect(importNewQuery("misp-list", v)).toEqual({ id: "x", name: undefined, category: "privacy" });
    expect(importNewQuery("list", v)).toEqual({ id: "x", name: undefined, format: "hosts", category: "privacy", domains_as: undefined });
  });
});
