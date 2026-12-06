// Views that poll only while the event socket is down read once more when it first opens.
import { describe, expect, it } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { socket, reconnect } from "@/test/sockets";

const T = { timeout: 8000 };
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("a view that polls only while the event socket is down reads once more when it first opens", () => {
  /** Opens the socket once the page's reads have landed, and counts each path's reads from then. */
  async function openAfterReads(calls: Call[], queryClient: QueryClient, paths: string[]) {
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    const before = paths.map((p) => gets(calls, p).length);
    act(() => socket().open());
    await pause(300);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    return paths.map((p, i) => gets(calls, p).length - before[i]!);
  }

  it("a bundle's build status (polled while a build asked for runs and the socket is down): one more read", async () => {
    const { calls } = mockApi();
    const { queryClient } = renderApp("/bundles/block-common");
    await waitFor(() => expect(gets(calls, "/bundles/block-common/status").length).toBeGreaterThan(0), T);
    expect(await openAfterReads(calls, queryClient, ["/bundles/block-common/status"])).toEqual([1]);
  });

  it("views that never poll read once more too (polish U1, Opus FO5-5); a reconnect still reads everything", async () => {
    const { calls } = mockApi();
    const { queryClient } = renderApp("/alerts");
    await screen.findByRole("heading", { name: "Alerts" }, T);
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(0), T);
    // The open alerts, read once for the list and the badge together; core's identity, for its version (U5).
    expect(await openAfterReads(calls, queryClient, ["/alerts", "/identity"])).toEqual([1, 1]);
    const before = gets(calls, "/alerts").length;
    await reconnect();
    await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(before), T);
  });
});
