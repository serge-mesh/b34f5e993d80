// Check now's progress shows each of the provider's feeds' runs, and the check's end on their
// feed_run event.
import { describe, expect, it, vi } from "vitest";
import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { feedRunFrame, jobFrame, truncatedRunFrame } from "@/test/events";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));


describe("Check now's progress shows each of the provider's feeds' runs, and the check's end on their feed_run event", () => {
  /**
   * The provider page after Check now, its status polls frozen (only events read it again), with
   * core's check running until `end()`. TanStack polls on setInterval, which is faked; user-event,
   * React, TanStack's other timers and the waits here run on setTimeout (`settled`; RTL's waitFor
   * would check only as the DOM changes).
   */
  async function checkStarted() {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const user = userEvent.setup();
    let checking = true;
    const { calls, fixtures } = mockApi([
      { method: "POST", path: "/feed-providers/hagezi/check", status: 202, body: { result: "started" } },
      { method: "GET", path: "/feed-providers/hagezi/status", body: () => ({ ...(fixtures["/feed-providers/hagezi/status"] as Rec), enabled: true, checking }) },
      {
        method: "GET",
        path: "/feeds",
        body: () => ({
          items: [
            ...(fixtures["/feeds"] as { items: Rec[] }).items,
            ...["tif", "pro"].map((f) => ({ ...(fixtures["/feeds/manual-block"] as Rec), id: `hagezi-${f}`, name: `HaGeZi ${f.toUpperCase()}`, provider: "hagezi", file: `adblock/${f}.txt`, system: false })),
          ],
          next_cursor: null,
        }),
      },
    ]);
    const { queryClient } = renderApp("/feed-providers/hagezi");
    const checkNow = await screen.findByRole("button", { name: /Check now/ }, T);
    act(() => socket().open());
    await user.click(checkNow);
    const progress = await screen.findByLabelText("Check progress", undefined, T);
    /** Every read out has landed. */
    const settled = async () => {
      for (let i = 0; i < 400 && queryClient.isFetching() > 0; i++) await pause(20);
      expect(queryClient.isFetching()).toBe(0);
    };
    await settled();
    expect(within(progress).getByText("Checking now")).toBeInTheDocument();
    const statusReads = () => gets(calls, "/feed-providers/hagezi/status").length;
    return { progress, statusReads, end: () => void (checking = false), settled };
  }
  /** The badge of a feed's run in the progress line. */
  const runOf = (progress: HTMLElement, name: string) => within(within(progress).getByText(name).parentElement!);

  it("each feed's run from its job events (start, then end), and the check's end on the feed_run event listing their runs", async () => {
    try {
      const { progress, statusReads, end, settled } = await checkStarted();
      act(() => socket().emit(jobFrame("feed_ingest", "hagezi-tif", "start")));
      expect(runOf(progress, "HaGeZi TIF").getByText("updating")).toBeInTheDocument();
      act(() => socket().emit(jobFrame("feed_ingest", "hagezi-tif", "end", { ms: 700 })));
      act(() => socket().emit(jobFrame("feed_ingest", "hagezi-pro", "start")));
      expect(runOf(progress, "HaGeZi TIF").getByText("finished in 700 ms")).toBeInTheDocument();
      expect(runOf(progress, "HaGeZi PRO").getByText("updating")).toBeInTheDocument();
      act(() => socket().emit(jobFrame("feed_ingest", "hagezi-pro", "end", { ms: 900 })));
      expect(runOf(progress, "HaGeZi PRO").getByText("finished in 900 ms")).toBeInTheDocument();
      // Nothing reads the provider's status meanwhile (its polls are frozen; job events read only bundles').
      await settled();
      const n = statusReads();
      expect(within(progress).getByText("Checking now")).toBeInTheDocument();
      // The check ended (core says so only in the provider's status, sending no event of its own):
      // the runs' feed_run event, both feeds' runs in one, reads it again.
      end();
      act(() => socket().emit(feedRunFrame([{ feed: "hagezi-tif", run: 50 }, { feed: "hagezi-pro", run: 51 }])));
      expect(await within(progress).findByText("Check finished", undefined, T)).toBeInTheDocument();
      expect(statusReads()).toBe(n + 1);
      expect(within(progress).getAllByText(/^finished in/)).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("the check's end on a feed_run event that lists only some runs, none of them the provider's", async () => {
    try {
      const { progress, statusReads, end, settled } = await checkStarted();
      act(() => socket().emit(feedRunFrame([{ feed: "manual-allow", run: 49 }])));
      await settled();
      // Still checking: the status read again says so.
      expect(within(progress).getByText("Checking now")).toBeInTheDocument();
      const n = statusReads();
      end();
      act(() => socket().emit(truncatedRunFrame()));
      expect(await within(progress).findByText("Check finished", undefined, T)).toBeInTheDocument();
      expect(statusReads()).toBe(n + 1);
    } finally {
      vi.useRealTimers();
    }
  });
});
