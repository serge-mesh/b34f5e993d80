// Every `limit`, the backtest's `days` and `k` within core's bounds (400 outside).
import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";
import { queryRange, rangeProblem, rangeText } from "@/lib/openapi";
import { EVIDENCE_PAGE, EVIDENCE_PAGE_MAX } from "@/features/alerts/evidence-data";
import { BACKTEST_DAYS, BACKTEST_K } from "@/features/feed-providers/data";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("limits, days and k within core's bounds", () => {
  const limits = W5.limits as Record<string, { status: number; body: unknown }>;

  it("the contract refuses what the captured core refused, and passes what it answered", () => {
    expect(Object.keys(limits).length).toBeGreaterThan(15);
    for (const [url, got] of Object.entries(limits)) {
      const u = new URL(url, "https://core");
      const found = contractViolations("GET", u.pathname, u.searchParams, undefined);
      if (got.status === 200) expect(found, url).toEqual([]);
      else {
        expect(got.status, url).toBe(400);
        const name = [...u.searchParams.keys()].find((k) => ["limit", "days", "k"].includes(k))!;
        const r = queryRange(`/api/ui/v1${u.pathname.replace(/^\/feed-providers\/[^/]+/, "/feed-providers/{id}").replace(/^\/alerts\/\d+/, "/alerts/{id}").replace(/^\/feeds\/[^/]+/, "/feeds/{id}").replace(/^\/bundles\/[^/]+/, "/bundles/{id}")}`, name);
        expect(found, url).toEqual([expect.stringMatching(new RegExp(`: 400 ${name}: ${rangeText(r).replace(/\./g, "\\.")}$`))]);
        // Core says the same range in its own words.
        expect((got.body as { error: { message: string } }).error.message, url).toBe(`${name}: ${rangeText(r)}`);
      }
    }
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("k=0x10"), undefined)).toEqual([expect.stringMatching(/400 k: a number/)]);
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("days=7.5"), undefined)).toEqual([expect.stringMatching(/400 days: a whole number/)]);
  });

  it("reads core's bounds from its document; the limits the UI sends are inside them (unit)", () => {
    expect(queryRange("/api/ui/v1/top", "limit")).toEqual({ min: 1, max: 100, integer: true });
    expect(queryRange("/api/ui/v1/logs", "limit")).toEqual({ min: 1, max: 500, integer: true });
    expect(BACKTEST_DAYS).toEqual({ min: 1, max: 60, integer: true });
    expect(BACKTEST_K).toEqual({ min: 0.1, max: 50, integer: false });
    expect(() => queryRange("/api/ui/v1/logs", "nope")).toThrow(/no bounds/);
    const evidence = queryRange("/api/ui/v1/alerts/{id}/evidence", "limit");
    expect(EVIDENCE_PAGE_MAX).toBe(evidence.max);
    expect(EVIDENCE_PAGE).toBeGreaterThanOrEqual(evidence.min);
    expect(rangeProblem("61", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("7.5", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", BACKTEST_DAYS)).toBe("Enter a whole number from 1 to 60.");
    expect(rangeProblem("60", BACKTEST_DAYS)).toBeNull();
    expect(rangeProblem("1", BACKTEST_DAYS)).toBeNull();
    expect(rangeProblem("0", BACKTEST_DAYS)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", BACKTEST_K, true)).toBeNull();
    expect(rangeProblem("0.05", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("50.5", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("0.1", BACKTEST_K, true)).toBeNull();
    expect(rangeProblem("abc", BACKTEST_K, true)).toBe("A number from 0.1 to 50.");
  });

  it("the backtest refuses days and k outside core's range in the form, with the range, and sends what is inside", async () => {
    const user = userEvent.setup();
    const asked = limits["/feed-providers/hagezi/backtest?days=60&k=0.1"]!;
    expect(asked.status).toBe(200);
    const { calls, fixtures } = mockApi([
      { method: "GET", path: "/feed-providers/hagezi/backtest", body: (c: Call) => (c.query.has("days") ? asked.body : fixtures["/feed-providers/hagezi/backtest"]) },
    ]);
    renderApp("/feed-providers/hagezi?tab=backtest");
    const table = await screen.findByRole("table", { name: "Backtest" }, T);
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    const sent = () => gets(calls, "/feed-providers/hagezi/backtest");
    // Core's defaults first (7 days, each of 1, 2, 3 and 5).
    expect(Object.fromEntries(sent()[0]!.query)).toEqual({});
    const days = screen.getByLabelText("Days");
    const k = screen.getByLabelText("k");
    const run = screen.getByRole("button", { name: "Run" });
    expect(screen.getByText("1 to 60: the history replayed.")).toBeInTheDocument();
    expect(screen.getByText("0.1 to 50; blank for each of 1, 2, 3 and 5.")).toBeInTheDocument();
    await user.clear(days);
    await user.type(days, "61");
    expect(screen.getByText("A whole number from 1 to 60.")).toBeInTheDocument();
    expect(days).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    await user.clear(days);
    await user.type(days, "60");
    await user.type(k, "0.05");
    expect(screen.getByText("A number from 0.1 to 50.")).toBeInTheDocument();
    expect(k).toHaveAttribute("aria-invalid", "true");
    expect(run).toBeDisabled();
    // Enter in the form sends nothing either, nor does a submit however it comes.
    await user.type(k, "{Enter}");
    fireEvent.submit(screen.getByRole("form", { name: "Backtest settings" }));
    await pause(100);
    expect(sent()).toHaveLength(1);
    await user.clear(k);
    await user.type(k, "0.1");
    expect(run).toBeEnabled();
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(2), T);
    expect(Object.fromEntries(sent()[1]!.query)).toEqual({ days: "60", k: "0.1" });
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Backtest" })).getAllByRole("row")).toHaveLength(2), T);
    expect(within(screen.getByRole("table", { name: "Backtest" })).getByText("0.1")).toBeInTheDocument();
    // k left blank again: core's own set of k, for the days asked.
    await user.clear(k);
    await user.clear(days);
    await user.type(days, "30");
    await user.click(run);
    await waitFor(() => expect(sent()).toHaveLength(3), T);
    expect(Object.fromEntries(sent()[2]!.query)).toEqual({ days: "30" });
  });
});
