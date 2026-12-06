// Create dialogs derive the id from the name and show it.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { profileIdFromName, slugFromName } from "@/lib/ids";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("create dialogs derive the id from the name and show it", () => {
  it("rules", () => {
    expect(slugFromName("HaGeZi  Pro++ list!")).toBe("hagezi-pro-list");
    expect(slugFromName("x".repeat(80))).toHaveLength(64);
    expect(slugFromName("Ünïcode")).toBe("n-code");
    expect(profileIdFromName("Kids all")).toBe("kids");
    expect(profileIdFromName("Kids' tablet")).toBe("kids-tablet");
  });

  it("creates a manual feed from a name alone", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feeds", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, warnings: [] }) }]);
    renderApp("/new/feed");
    const dialog = await screen.findByRole("form", { name: "New manual list" }, T);
    await user.type(within(dialog).getByLabelText("Name"), "My Allow List");
    expect(within(dialog).getByLabelText("Id")).toHaveValue("my-allow-list");
    await user.click(within(dialog).getByRole("button", { name: "Create manual list" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "my-allow-list", name: "My Allow List" });
  });

  // A new feed provider's id: features/feed-providers/new-provider.test.tsx.

  // A lookup provider from a name alone: features/lookup-providers/pages.test.tsx.

  it("gives a new profile a DNS-label id from its name", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      { method: "POST", path: "/profiles", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, entity: c.body, warnings: [] }) },
      { method: "GET", path: "/profiles/kids-tablet", body: { id: "kids-tablet", name: "Kids' Tablet", allow: [], block: [], upstream_group: "cloudflare" } },
    ]);
    renderApp("/new/profile");
    await user.type(await screen.findByLabelText("Name", undefined, T), "Kids' Tablet");
    expect(screen.getByLabelText("Id")).toHaveValue("kids-tablet");
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/profiles")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "kids-tablet", name: "Kids' Tablet" });
  });
});
