// A provider's backtest form: a field the browser can't read as a number is refused, and Run
// always asks core.
import { describe, expect, it } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { qk } from "@/api/queries";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("a Backtest field the browser can't read as a number (validity.badInput)", () => {
  /**
   * jsdom doesn't model badInput (its number input reads "1e" or "-" as "" with badInput false),
   * so the field's validity is stubbed as a browser sets it, while the typed text is one.
   */
  const stubBadInput = (input: HTMLElement) => {
    const state = { bad: false };
    Object.defineProperty(input, "validity", { configurable: true, get: () => ({ valid: !state.bad, badInput: state.bad }) });
    return state;
  };

  it("refuses k and Days in the form with the range, sends nothing, and takes them again once readable", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    const k = screen.getByLabelText("k");
    const days = screen.getByLabelText("Days");
    const run = screen.getByRole("button", { name: "Run" });
    const kBad = stubBadInput(k);
    // "1e": the value reads "" (blank: each of 1, 2, 3 and 5) while the field shows "1e".
    await user.type(k, "1");
    kBad.bad = true;
    await user.type(k, "e");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(k).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", { name: "Backtest settings" }));
    await pause(100);
    expect(sent()).toHaveLength(1);
    // Cleared: blank again, core's own set of k.
    kBad.bad = false;
    await user.clear(k);
    expect(screen.getByText("0.1 to 50; blank for each of 1, 2, 3 and 5.")).toBeInTheDocument();
    expect(run).toBeEnabled();
    // "-" alone: the value stays "", so only the input event says so (no change event).
    kBad.bad = true;
    await user.type(k, "-");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(run).toBeDisabled();
    kBad.bad = false;
    await user.clear(k);
    expect(run).toBeEnabled();
    // Days the same, in its own words: not "Enter a number" while the field shows one.
    const daysBad = stubBadInput(days);
    await user.clear(days);
    expect(screen.getByText("Enter a whole number from 1 to 60.")).toBeInTheDocument();
    daysBad.bad = true;
    await user.type(days, "-");
    expect(screen.getByText("A whole number from 1 to 60.")).toBeInTheDocument();
    expect(days).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    daysBad.bad = false;
    await user.clear(days);
    await user.type(days, "30");
    expect(run).toBeEnabled();
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    expect(Object.fromEntries(sent()[1]!.query)).toEqual({ days: "30" });
  });
});

describe("Run always asks core", () => {
  it("a second Run with the same Days and k reads again, fresh or stale, and so does a Run back to values read before", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi();
    const { queryClient } = renderApp("/feed-providers/hagezi?tab=backtest");
    await screen.findByRole("table", { name: "Backtest" }, T);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    const run = screen.getByRole("button", { name: "Run" });
    const k = screen.getByLabelText("k");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    // At once, with the answer still fresh.
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(3), T);
    expect(Object.fromEntries(sent()[2]!.query)).toEqual({ days: "7" });
    // Older than the 15 s the UI keeps an answer fresh, without a focus or another refetch (Codex).
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const key = [...qk.provider("hagezi", "backtest"), 7, null];
    act(() => {
      queryClient.setQueryData(key, queryClient.getQueryData(key), { updatedAt: Date.now() - 60_000 });
    });
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(4), T);
    // k 1, then 2, then 1 again: the third Run reads k 1 again, not the answer kept for it.
    await user.type(k, "1");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(5), T);
    await user.clear(k);
    await user.type(k, "2");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(6), T);
    await user.clear(k);
    await user.type(k, "1");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(7), T);
    expect(sent().map((c) => c.query.get("k"))).toEqual([null, null, null, null, "1", "2", "1"]);
  });
});
