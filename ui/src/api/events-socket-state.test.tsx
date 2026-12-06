// The event socket's state, for views that poll only while it is down.
import { describe, expect, it } from "vitest";
import { renderHook, screen } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { useConnection } from "@/api/events";
import { openSocket } from "@/test/sockets";

const T = { timeout: 8000 };

/** Opens the page's event socket: call once the page shows (the app creates it as it mounts). */

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("the event socket's state", () => {
  it("is closed again once the app that opened it is gone", async () => {
    mockApi();
    const { unmount } = renderApp("/system");
    await screen.findByRole("group", { name: "Job queues now" }, T);
    openSocket();
    expect(renderHook(() => useConnection()).result.current).toBe("open");
    unmount();
    expect(renderHook(() => useConnection()).result.current).toBe("closed");
  });
});
