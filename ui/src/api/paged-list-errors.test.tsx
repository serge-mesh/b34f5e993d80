// Paged lists keep their rows on an error.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager } from "@tanstack/react-query";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const coreError = (status: number, code: string, message: string) => reply(status, { error: { code, message } });
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The window losing and regaining focus (TanStack's focus refetch). */
function refocus() {
  act(() => {
    focusManager.setFocused(false);
    focusManager.setFocused(true);
  });
  focusManager.setFocused(undefined);
}

// Z6 (the trial graph charted every edge's would-blocks with a note) is replaced: core 720be97
// counts them per edge, so the graph follows the edge selector (ui-cf2.test.tsx, P6).

describe("paged lists keep their rows on an error", () => {
  const first = W5["/logs?limit=3"] as { items: Rec[]; next_cursor: string };
  const older = { items: [(W5["/logs"] as { items: Rec[] }).items.at(-1)], next_cursor: null };

  it("shows the loaded records with an inline error when Load older fails, and retries that page", async () => {
    const user = userEvent.setup();
    let fail = true;
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? (fail ? coreError(503, "unavailable", "core is busy") : older) : first) }]);
    renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    const error = await screen.findByTestId("next-page-error", undefined, T);
    expect(error).toHaveTextContent("Couldn't load older records: core is busy");
    expect(screen.getByText("lookup.example")).toBeInTheDocument();
    fail = false;
    const n = gets(calls, "/logs").length;
    await user.click(within(error).getByRole("button", { name: /Retry/ }));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    expect(screen.queryByTestId("next-page-error")).toBeNull();
    // Only the failed page was asked for again.
    expect(gets(calls, "/logs").slice(n).map((c) => c.query.get("cursor"))).toEqual([first.next_cursor]);
  });

  it("keeps the records when a background refetch fails", async () => {
    let fail = false;
    mockApi([{ method: "GET", path: "/logs", body: () => (fail ? coreError(503, "unavailable", "core is busy") : first) }]);
    const { queryClient } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    fail = true;
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"] }));
    expect(await screen.findByTestId("refetch-error", undefined, T)).toHaveTextContent("core is busy");
    expect(screen.getByText("lookup.example")).toBeInTheDocument();
  });

  it("keeps a record's detail when reading it again fails", async () => {
    const user = userEvent.setup();
    let fail = false;
    const id = (first.items[0] as { id: string }).id;
    mockApi([
      { method: "GET", path: "/logs", body: first },
      { method: "GET", path: `/logs/${id}`, body: () => (fail ? coreError(503, "unavailable", "core is busy") : W5["/logs/{seq 9}"]) },
    ]);
    const { queryClient } = renderApp("/queries");
    await user.click(await screen.findByText("lookup.example", undefined, T));
    const sheet = await screen.findByRole("dialog", undefined, T);
    await within(sheet).findByText("Rules that matched", undefined, T);
    fail = true;
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs", "item", id] }));
    expect(await within(sheet).findByTestId("refetch-error", undefined, T)).toHaveTextContent("core is busy");
    expect(within(sheet).getByText("Rules that matched")).toBeInTheDocument();
  });

  it("doesn't retry core's refusal of a search (4xx), with the app's own retry rule", async () => {
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: () => coreError(400, "bad_request", "from: an RFC 3339 time") }]);
    renderApp("/query-log", { retry: true });
    expect(await screen.findByText(/from: an RFC 3339 time/, undefined, T)).toBeInTheDocument();
    await pause(1500);
    expect(gets(calls, "/logs")).toHaveLength(1);
  });

  it("refetches on focus while one page is loaded; once older pages are, reads the newest page alone (G1), not each page", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/logs", body: (c: Call) => (c.query.get("cursor") ? older : first) }]);
    const { queryClient } = renderApp("/query-log");
    await screen.findByText("lookup.example", undefined, T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    // Stale without a refetch of its own, so only the focus can read it again.
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    let n = gets(calls, "/logs").length;
    refocus();
    await waitFor(() => expect(gets(calls, "/logs")).toHaveLength(n + 1), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    await user.click(screen.getByRole("button", { name: "Load older records" }));
    expect(await screen.findByText("ads.example", undefined, T)).toBeInTheDocument();
    act(() => void queryClient.invalidateQueries({ queryKey: ["logs"], refetchType: "none" }));
    n = gets(calls, "/logs").length;
    refocus();
    await pause(300);
    expect(gets(calls, "/logs").slice(n).map((c) => c.query.get("cursor"))).toEqual([null]);
    expect(screen.getByText("ads.example")).toBeInTheDocument();
  });

});
