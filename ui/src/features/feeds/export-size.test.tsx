// A feed's export size (counted from its entries, a full scan in core) is read again only when
// one of the feed's own runs is stored.
import { beforeAll, describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call, type Route } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { renderApp } from "@/test/render";
import { feedRunFrame } from "@/test/events";
import { socket } from "@/test/sockets";

const T = { timeout: 8000 };
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

// Warm the lazy feed-page module once so cold workers don't spend a test's lookup timeout importing it.
beforeAll(async () => {
  await import("@/features/feeds/feed-page");
}, 30_000);


type Core = ReturnType<typeof manualCore>;

/** The feed's page with its editor open on an open socket. */
async function openEditor(core: Core, extra: Route[] = []) {
  const { calls } = mockApi([...extra, ...core.routes]);
  const rendered = renderApp("/feeds/manual-block");
  await screen.findByTestId("code-editor", undefined, T);
  // Settle startup reads before opening the socket so `invalidateFresh` starts its refetches
  // synchronously rather than deferring in-flight queries past an intermediate `isFetching() === 0`.
  await waitFor(() => {
    expect(gets(calls, "/feeds/manual-block/runs").length).toBeGreaterThan(0);
    expect(rendered.queryClient.isFetching()).toBe(0);
  }, T);
  act(() => socket().open());
  await waitFor(() => expect(rendered.queryClient.isFetching()).toBe(0), T);
  return { calls, ...rendered };
}

describe("a feed's export size reads again only on its own runs", () => {
  it("an event listing another feed's run leaves it; one listing its run reads it once", async () => {
    const core = manualCore();
    const { calls, queryClient } = await openEditor(core);
    // The export and its size are on the Overview tab.
    await userEvent.setup().click(screen.getByRole("tab", { name: "Overview" }));
    const sizes = () => gets(calls, "/feeds/manual-block/export-size").length;
    await waitFor(() => expect(sizes()).toBeGreaterThan(0), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const n = sizes();
    expect(n).toBeGreaterThan(0);
    act(() => socket().emit(feedRunFrame([{ feed: "hagezi-tif", run: 60 }])));
    await pause(400);
    expect(sizes()).toBe(n);
    act(() => socket().emit(feedRunFrame([core.item(core.finishRun(core.append("||x.example^")))])));
    await waitFor(() => expect(sizes()).toBe(n + 1), T);
  });
});
