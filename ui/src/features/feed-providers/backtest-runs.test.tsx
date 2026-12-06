// A provider's backtest: Run is off while one is out (core computes each in full), and the
// backtest is read only when shown and when Run asks.
import { describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { focusManager } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { capturedEvent } from "@/test/core-w5";
import { qk } from "@/api/queries";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));


/** Emits `frame()` every `ms` until the returned stop is called. */
function stream(frame: () => unknown, ms: number): () => void {
  const timer = setInterval(() => act(() => socket().emit(frame())), ms);
  return () => clearInterval(timer);
}

describe("Run while a backtest is out", () => {
  it("is off and shows the backtest running until it lands; Run then asks core again (Codex FC2)", async () => {
    const user = userEvent.setup();
    let hold = false;
    const held: (() => void)[] = [];
    const { calls, fixtures } = mockApi([
      {
        method: "GET",
        path: "/feed-providers/hagezi/backtest",
        body: () => {
          const answer = fixtures["/feed-providers/hagezi/backtest"];
          return hold ? new Promise((r) => held.push(() => r(answer))) : answer;
        },
      },
    ]);
    renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    const run = screen.getByRole("button", { name: "Run" });
    hold = true;
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    // While it is out: Run is off and says so; pressing it, or Enter in the form, sends nothing
    // and reuses nothing.
    expect(run).toBeDisabled();
    expect(run).toHaveTextContent("Running…");
    await user.click(run);
    fireEvent.submit(screen.getByRole("form", { name: "Backtest settings" }));
    await pause(50);
    expect(sent()).toHaveLength(2);
    hold = false;
    await act(async () => held.shift()!());
    await waitFor(() => expect(run).toBeEnabled(), T);
    expect(run).toHaveTextContent("Run");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(3), T);
  });

  it("feed run events don't re-run the backtest, so Run stays usable through a stream of them (Codex GC1, Opus GO2)", async () => {
    const user = userEvent.setup();
    const { calls, fixtures } = mockApi([
      { method: "GET", path: "/feed-providers/hagezi/backtest", body: () => fixtures["/feed-providers/hagezi/backtest"] },
    ]);
    renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    await waitFor(() => expect(sent()).toHaveLength(1), T);
    act(() => socket().open());
    const stop = stream(() => capturedEvent("feed_run"), 50);
    await pause(300);
    // The provider's own status and runs are read again; its backtest isn't.
    expect(sent()).toHaveLength(1);
    const run = screen.getByRole("button", { name: "Run" });
    expect(run).toBeEnabled();
    await user.clear(screen.getByLabelText("Days"));
    await user.type(screen.getByLabelText("Days"), "30");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    expect(Object.fromEntries(sent()[1]!.query)).toEqual({ days: "30" });
    await pause(300);
    expect(sent()).toHaveLength(2);
    stop();
  });
});

describe("the backtest is read only when shown and when Run asks", () => {
  it("Check now on the Backtest tab doesn't re-read it (nor stack a second one on core); Run then does", async () => {
    const user = userEvent.setup();
    const { calls, fixtures } = mockApi([
      { method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } },
      { method: "GET", path: "/feed-providers/hagezi/backtest", body: () => fixtures["/feed-providers/hagezi/backtest"] },
    ]);
    renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    await waitFor(() => expect(sent()).toHaveLength(1), T);
    const statusReads = () => gets(calls, "/feed-providers/hagezi/status").length;
    const before = statusReads();
    await user.click(screen.getByRole("button", { name: /Check now/ }));
    // The provider's other views are read again; the backtest isn't.
    await waitFor(() => expect(statusReads()).toBeGreaterThan(before), T);
    await pause(200);
    expect(sent()).toHaveLength(1);
    const run = screen.getByRole("button", { name: "Run" });
    expect(run).toBeEnabled();
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
  });

  it("isn't read again when the window regains focus, though stale", async () => {
    const { calls, fixtures } = mockApi([
      { method: "GET", path: "/feed-providers/hagezi/backtest", body: () => fixtures["/feed-providers/hagezi/backtest"] },
    ]);
    const { queryClient } = renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    await waitFor(() => expect(sent()).toHaveLength(1), T);
    await act(() => queryClient.invalidateQueries({ queryKey: qk.provider("hagezi", "backtest"), refetchType: "none" }));
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    await pause(200);
    expect(sent()).toHaveLength(1);
    act(() => focusManager.setFocused(undefined));
  });
});
