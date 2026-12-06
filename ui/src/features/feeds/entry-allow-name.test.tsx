// An entry's Allow writes the entry's own name (feeds.md §6).
import { describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { entryName } from "@/features/feeds/data";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("an entry's Allow writes the entry's own name", () => {
  it("turns core's reversed key back into the name", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      {
        method: "GET",
        path: "/feeds/manual-block/entries",
        body: {
          items: [
            { id: 100, rule_type: "dns", kind: "name", key: "org.example", raw: "||example.org^", first_seen_at: "2026-11-23T00:00:00Z", last_seen_at: "2026-11-23T00:00:00Z", flags: 3, first_run: 7 },
            { id: 101, rule_type: "dns", kind: "pattern", key: "ads*.example^", raw: "||ads*.example^", first_seen_at: "2026-11-23T00:00:00Z", last_seen_at: "2026-11-23T00:00:00Z", flags: 0, first_run: 7 },
          ],
          next_cursor: null,
        },
      },
      { method: "POST", path: "/feeds/manual-allow/file/lines", body: { version: "v2", changed: true } },
    ]);
    renderApp("/feeds/manual-block?tab=entries");
    const allows = await screen.findAllByRole("button", { name: "Allow" }, T);
    expect(allows).toHaveLength(1); // a pattern decides no single name
    await user.click(allows[0]!);
    expect(await screen.findByText("@@||example.org^", undefined, T)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Append" }));
    await waitFor(() => expect(mutations(calls)[0]?.body).toEqual({ lines: ["@@||example.org^"] }), T);
  });

  it("maps each kind of key", () => {
    expect(entryName({ kind: "name", key: "org.example.ads" })).toBe("ads.example.org");
    expect(entryName({ kind: "host_mapping", key: "lan.router" })).toBe("router.lan");
    expect(entryName({ kind: "ip_literal", key: "192.0.2.1" })).toBe("192.0.2.1");
    expect(entryName({ kind: "ip_range", key: "192.0.2.7" })).toBe("192.0.2.7");
    expect(entryName({ kind: "ip_range", key: "10.0.0.0/8" })).toBeNull();
    expect(entryName({ kind: "regex", key: "/ad[0-9]/" })).toBeNull();
    expect(entryName({ kind: "network", key: "||x^$script" })).toBeNull();
  });
});
