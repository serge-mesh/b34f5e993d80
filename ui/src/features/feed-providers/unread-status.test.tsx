
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

describe("a provider whose status can't be read isn't shown as healthy", () => {
  it("shows its health as unknown and the read's error with Retry; Retry shows the status", async () => {
    const user = userEvent.setup();
    let fail = true;
    const { fixtures } = mockApi();
    // A provider that is on: one that is off reads "Off" whatever its status.
    const on = { items: (fixtures["/feed-providers"] as { items: object[] }).items.map((p) => ({ ...p, enabled: true })), next_cursor: null };
    mockApi([
      { method: "GET", path: "/feed-providers", body: on },
      { method: "GET", path: "/feed-provider-status", body: () => (fail ? reply(500, { error: { code: "internal", message: "database is locked" } }) : fixtures["/feed-provider-status"]) },
    ]);
    renderApp("/feed-providers");
    const table = await screen.findByRole("table", { name: "Feed providers" }, T);
    const error = await screen.findByText(/database is locked/, undefined, T);
    const row = within(table).getAllByRole("row")[1]!;
    expect(within(row).queryByText("Checks working")).toBeNull();
    expect(within(row).getAllByText("Not known").length).toBeGreaterThan(0);
    fail = false;
    await user.click(within(error.closest("[role=alert]") as HTMLElement).getByRole("button", { name: /Retry/ }));
    await waitFor(() => expect(within(within(table).getAllByRole("row")[1]!).getByText("Checks working")).toBeInTheDocument(), T);
    expect(screen.queryByText(/database is locked/)).toBeNull();
  });
});
