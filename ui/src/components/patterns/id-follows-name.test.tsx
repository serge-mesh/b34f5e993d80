// A create dialog's id follows the name again once cleared.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

describe("a cleared id follows the name again", () => {
  it("in a create dialog", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feeds", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, warnings: [] }) }]);
    renderApp("/new/feed");
    const dialog = await screen.findByRole("form", { name: "New manual list" }, T);
    const name = within(dialog).getByLabelText("Name");
    await user.type(name, "My List");
    const id = within(dialog).getByLabelText("Id");
    await user.clear(id);
    expect(id).toHaveValue("");
    expect(id).toHaveAttribute("placeholder", "my-list");
    await user.type(name, " Two");
    expect(id).toHaveAttribute("placeholder", "my-list-two");
    expect(within(dialog).getByText(/From the name; edit it if you like/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Create manual list" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "my-list-two", name: "My List Two" });
  });

  it("in an entity create form", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      { method: "POST", path: "/profiles", status: 201, body: (c: Call) => ({ id: (c.body as { id: string }).id, entity: c.body, warnings: [] }) },
      { method: "GET", path: /^\/profiles\/[a-z-]+$/, body: { id: "kids-tablet", name: "Kids Tablet", allow: [], block: [], upstream_group: "cloudflare" } },
    ]);
    renderApp("/new/profile");
    await user.type(await screen.findByLabelText("Name", undefined, T), "Kids");
    const id = screen.getByLabelText("Id");
    await user.clear(id);
    expect(id).toHaveAttribute("placeholder", "kids");
    await user.type(screen.getByLabelText("Name"), " Tablet");
    expect(id).toHaveValue("kids-tablet");
    await user.clear(id);
    await user.click(screen.getByRole("button", { name: "Create profile" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/profiles")).toBe(true), T);
    expect(mutations(calls)[0]!.body).toMatchObject({ id: "kids-tablet", name: "Kids Tablet" });
  });
});
