// The Alerts list and an alert's page (features/alerts): tabs by origin, filters, selection and its
// actions, what an alert is about. Tests from the old page's files keep their describe titles (TEST-LEDGER.md).
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { alertsRoute, mockApi, mutations, type Call, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { applyEvent } from "@/api/events";
import { ALERT_PAGES_GAP_MS, qk } from "@/api/queries";
import { alertFrame } from "@/test/events";
import { HISTORY_KEPT } from "@/features/alerts/alert-page";
import { OPEN_ALERTS_SHOWN } from "@/features/alerts/alerts-page";
import { seenOnSeveralEdges } from "@/features/alerts/kinds";
import { busiestAreaSearch, kindSearch, parseAlertsSearch } from "@/features/alerts/search";
import { alertEffect, OPEN_ALERTS_READ } from "@/features/attention/attention";
import { openAlertsCount } from "@/routes/alerts";
import { queryEnum } from "@/lib/openapi";
import { alertKindLabel } from "@/lib/terms";
import { areaOfKind, CATALOGUE, kindOf } from "@/test/alerts";
import type { Alert } from "@/api/types";

describe("the alert list: outside text, and deleting a selection", () => {
  const T = { timeout: 8000 };

  describe("text from outside core is rendered as text (core.md §12)", () => {
    it("shows an edge name with markup and control characters literally", async () => {
      mockApi([
        {
          method: "GET",
          path: "/alerts",
          body: {
            items: [
              {
                id: 9,
                type: "security",
                severity: "warning",
                kind: "category_blocked",
                area: "traffic",
                dedupe_key: "k",
                title: 'Blocked <script>alert(1)</script> "x" \\ evil\u0007\u202ename',
                details: { name: "<img src=x onerror=alert(1)>" },
                first_seen: "2026-11-23T10:00:00Z",
                last_seen: "2026-11-23T10:05:00Z",
                count: 3,
                state: "open",
              },
            ],
            next_cursor: null,
          },
        },
      ]);
      const { container } = renderApp("/edges");
      expect(await screen.findByText("gw <img src=x onerror=alert(1)>", undefined, T)).toBeInTheDocument();
      expect(container.querySelector("img[src='x']")).toBeNull();
      await act(async () => {
        renderApp("/alerts");
      });
      expect(await screen.findByText('Blocked <script>alert(1)</script> "x" \\ evil\\x07\\u{202e}name', undefined, T)).toBeInTheDocument();
      expect(document.querySelector("script:not([src])")).toBeNull();
    });
  });

  describe("alerts", () => {
    it("deletes selected alerts in bulk", async () => {
      const user = userEvent.setup();
      const alert = (id: number) => ({
        id,
        type: "operational",
        severity: "warning",
        kind: "feed_down",
        area: "health",
        dedupe_key: `k${id}`,
        title: `Feed down ${id}`,
        details: {},
        first_seen: "2026-11-23T10:00:00Z",
        last_seen: "2026-11-23T10:00:00Z",
        count: 1,
        state: "open",
      });
      const { calls } = mockApi([
        { method: "GET", path: "/alerts", body: { items: [alert(1), alert(2)], next_cursor: null } },
        { method: "DELETE", path: "/alerts", body: { deleted: 2 } },
      ]);
      renderApp("/alerts?tab=health");
      await screen.findByText("Feed down 1", undefined, T);
      await user.click(screen.getByRole("checkbox", { name: "Select all rows" }));
      await user.click(screen.getByRole("button", { name: /Delete 2/ }));
      await user.click(await screen.findByRole("button", { name: "Delete" }));
      await waitFor(() => expect(mutations(calls).some((c) => c.method === "DELETE" && c.path === "/alerts")).toBe(true), T);
      expect(mutations(calls).find((c) => c.path === "/alerts")!.body).toEqual({ ids: [1, 2] });
    });
  });
});

describe("what an alert is about: several edges", () => {
  type Rec = Record<string, unknown>;

  describe("V7: 'several edges' for every kind raised from records; allows' states as of the edges' reports", () => {
    const paged = (W5["/alerts/{paged}"] as { alert: Alert }).alert;
    it("says 'several edges' for dnssec_bogus, upstream_disagrees and category_answered alerts that name none (unit)", () => {
      const of = (kind: string, details: Rec, edge: string | null = null) => ({ ...paged, kind, area: areaOfKind(kind), edge, details });
      const several = (a: ReturnType<typeof of>) => seenOnSeveralEdges(a, kindOf(a.kind));
      expect(several(of("dnssec_bogus", { zone: "example.", edges: ["e1", "e2"] }))).toBe(true);
      expect(several(of("upstream_disagrees", { name: "x.example.", edges: ["e2"] }))).toBe(true);
      expect(several(of("category_answered", { source: "feed", edge: "e1" }))).toBe(true);
      // A lookup provider's category_answered names no edge in its details; every raise has one.
      expect(several(of("category_answered", { by: "provider", provider: "q9" }))).toBe(true);
      // No record's edge at all: not several.
      expect(several(of("dnssec_bogus", { zone: "example.", edges: [] }))).toBe(false);
      expect(several(of("upstream_disagrees", { edges: "e1" }))).toBe(false);
      expect(several(of("dnssec_bogus", { zone: "example.", edges: ["e1", "e2"] }, "e1"))).toBe(false);
      // The catalogue says which kinds are raised from query records: an edge's own alert is not.
      expect(kindOf("edge_offline")?.from_query_records).toBe(false);
      expect(several(of("edge_offline", { edges: ["e1", "e2"] }))).toBe(false);
      // Kinds are core's strings, not properties of a table here: one the catalogue does not list is not raised from records.
      expect(several(of("toString", { edge: "e1" }))).toBe(false);
      expect(several(of("constructor", { edge: "e1" }))).toBe(false);
    });

    it("without the catalogue, takes an alert about a device's request as raised from records, and no other (unit)", () => {
      const of = (kind: string, details: Rec) => ({ ...paged, kind, area: areaOfKind(kind), edge: null, details });
      expect(seenOnSeveralEdges(of("dnssec_bogus", { edges: ["e1", "e2"] }), undefined)).toBe(true);
      expect(seenOnSeveralEdges(of("edge_offline", { edges: ["e1", "e2"] }), undefined)).toBe(false);
      // A kind core adds later, filed under Traffic: its alert says the same from its own area.
      expect(seenOnSeveralEdges({ ...of("some_new_kind", { edge: "e1" }), area: "traffic" }, undefined)).toBe(true);
    });
  });
});

describe("an alert's page: a failed refetch, and adding its name to a block list", () => {
  const T = { timeout: 8000 };

  describe("W1: a failed refetch never takes away a draft (core.md §12)", () => {

    it("keeps an alert shown, with the error, when its refetch fails", async () => {
      let failing = false;
      const alert = { id: 5, kind: "feed_stale", area: "health", type: "operational", severity: "warning", state: "open", title: "Stale feed", count: 1, dedupe_key: "k", first_seen: "2026-11-23T10:00:00Z", last_seen: "2026-11-23T10:00:00Z", details: {} };
      mockApi([{ method: "GET", path: "/alerts/5", body: () => (failing ? reply(503, { error: { code: "busy", message: "temporary failure" } }) : { alert, history: [] }) }]);
      const { queryClient } = renderApp("/alerts/5");
      expect(await screen.findByText("Stale feed", undefined, T)).toBeInTheDocument();
      failing = true;
      await act(async () => {
        await queryClient.invalidateQueries({ queryKey: qk.alert(5) });
      });
      expect(await screen.findByTestId("refetch-error", undefined, T)).toBeInTheDocument();
      expect(screen.getByText("Stale feed")).toBeInTheDocument();
    });

  });

  describe("W7: a missed or one-click change marks a closed editor's file stale", () => {

    it("marks manual-block stale after an alert's Add to manual block feed", async () => {
      const user = userEvent.setup();
      const alert = { id: 5, kind: "category_answered", area: "traffic", type: "security", severity: "warning", state: "open", title: "Category answered", count: 1, dedupe_key: "k", first_seen: "2026-11-23T10:00:00Z", last_seen: "2026-11-23T10:00:00Z", details: { domain: "bad.example" } };
      const { calls } = mockApi([
        { method: "GET", path: "/alerts/5", body: { alert, history: [] } },
        { method: "POST", path: "/feeds/manual-block/file/lines", body: { version: "x", changed: true } },
      ]);
      const { queryClient } = renderApp("/alerts/5");
      queryClient.setQueryData(qk.manualFile("manual-block"), { version: "a", content: "", saved_at: "2026-11-23T10:00:00Z", size: 0 });
      queryClient.setQueryData(qk.feedStatus, []);
      await user.click(await screen.findByRole("button", { name: /Add to manual block feed/ }, T));
      await user.click(await screen.findByRole("button", { name: "Add the block rule" }, T));
      await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/manual-block/file/lines")).toBe(true), T);
      await waitFor(() => expect(queryClient.getQueryState(qk.manualFile("manual-block"))?.isInvalidated).toBe(true), T);
      expect(queryClient.getQueryState(qk.feedStatus)?.isInvalidated).toBe(true);
    });
  });
});

describe("the selection follows the filter", () => {
  const T = { timeout: 8000 };

  // ---------------------------------------------------------------------------------------------

  describe("UI13: alert selection follows the filter", () => {
    it("clears the selection on a filter change, so Delete never takes hidden alerts", async () => {
      const user = userEvent.setup();
      const alert = (id: number, state: string) => ({ id, type: "operational", severity: "warning", kind: "feed_down", area: "health", dedupe_key: String(id), title: `alert ${id}`, state, count: 1, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z" });
      const { calls } = mockApi([
        { method: "GET", path: "/alerts", body: (c: Call) => ({ items: [alert(c.query.get("state") === "resolved" ? 2 : 1, c.query.get("state") ?? "open")], next_cursor: null }) },
        { method: "DELETE", path: "/alerts", body: { deleted: 1 } },
      ]);
      renderApp("/alerts?tab=health");
      await user.click(await screen.findByRole("checkbox", { name: "Select alert 1" }, T));
      expect(screen.getByRole("button", { name: "Delete 1" })).toBeInTheDocument();
      await user.click(screen.getByRole("combobox", { name: "State" }));
      await user.click(screen.getByRole("option", { name: "Resolved" }));
      await screen.findByRole("checkbox", { name: "Select alert 2" }, T);
      expect(screen.queryByRole("button", { name: /Delete \d/ })).toBeNull();
      await user.click(screen.getByRole("checkbox", { name: "Select alert 2" }));
      await user.click(screen.getByRole("button", { name: "Delete 1" }));
      await user.click(await screen.findByRole("button", { name: "Delete" }));
      await waitFor(() => expect(mutations(calls).some((c) => c.method === "DELETE")).toBe(true), T);
      expect(mutations(calls).find((c) => c.method === "DELETE")!.body).toEqual({ ids: [2] });
    });
  });
});

describe("an alert raised from several edges' records", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  describe("alerts of several edges, and the kind filter", () => {

    it("an alert raised from several edges' records names none: 'several edges', and each copy its edge", async () => {
      const detail = W5["/alerts/{paged}"] as { alert: Alert };
      expect(detail.alert.edge).toBeNull();
      mockApi([
        { method: "GET", path: `/alerts/${detail.alert.id}`, body: detail },
        { method: "GET", path: `/alerts/${detail.alert.id}/evidence`, body: W5["/alerts/{paged}/evidence"] },
      ]);
      renderApp(`/alerts/${detail.alert.id}`);
      const about = (await screen.findByText("About", { selector: "dt" }, T)).nextElementSibling as HTMLElement;
      expect(about).toHaveTextContent("several edges");
      expect(within(about).queryByRole("link", { name: /^edge / })).toBeNull();
      const copies = await screen.findByRole("table", { name: "Evidence copies" }, T);
      expect(within(copies).getByText(W5["second edge"] as string)).toBeInTheDocument();
      expect(within(copies).getAllByText(W5["trial edge"] as string).length).toBeGreaterThan(0);
    });

    it("knows an alert of several edges from one about no edge (unit)", () => {
      const detail = (W5["/alerts/{paged}"] as { alert: Alert }).alert;
      const kind = kindOf(detail.kind);
      expect(seenOnSeveralEdges(detail, kind)).toBe(true);
      expect(seenOnSeveralEdges({ ...detail, edge: "e-1" }, kind)).toBe(false);
      const warning = (W5["/alerts/{bundle_guardrail}"] as { alert: Alert }).alert;
      expect(warning.edge).toBeNull();
      expect(seenOnSeveralEdges(warning, kindOf(warning.kind))).toBe(false);
      expect(seenOnSeveralEdges({ ...detail, details: { ...(detail.details as Rec), edge: undefined } }, kind)).toBe(false);
      // Only kinds core raises from query records say so (a details.edge elsewhere is about something else).
      expect(seenOnSeveralEdges({ ...detail, kind: "edge_config_refused", area: "health" }, kindOf("edge_config_refused"))).toBe(false);
    });

  });
});

describe("the kind filter", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);

  describe("P7: parameters typed by core's OpenAPI document", () => {

    it("offers the alert kinds of core's catalogue, by the tab they belong to, and sends the one chosen with the tab's area", async () => {
      const user = userEvent.setup();
      const { calls } = mockApi();
      // Resolved alerts are read from core's list, which takes the kind; open ones are all read already.
      renderApp("/alerts?tab=health&state=resolved");
      await user.click(await screen.findByRole("combobox", { name: "Kind" }, T));
      // The kinds of this tab, in words; a Traffic kind is not offered under System health.
      expect(screen.getByRole("option", { name: alertKindLabel("alert_evidence_full") })).toBeInTheDocument();
      expect(screen.queryByRole("option", { name: alertKindLabel("dnssec_bogus") })).toBeNull();
      const offered = screen.getAllByRole("option").length - 1;
      expect(offered).toBe(CATALOGUE.filter((k) => k.area === "health").length);
      expect(offered).toBeLessThan(queryEnum("/api/ui/v1/alerts", "kind").length);
      await user.click(screen.getByRole("option", { name: alertKindLabel("wire_mismatch") }));
      await waitFor(() => expect(gets(calls, "/alerts").some((c) => c.query.get("kind") === "wire_mismatch" && c.query.get("state") === "resolved" && c.query.get("area") === "health")).toBe(true), T);
    });

    it("filters the open alerts by kind without another read: they are all read already", async () => {
      const user = userEvent.setup();
      const alert = (id: number, kind: string) => ({ id, type: "operational", severity: "warning", kind, area: areaOfKind(kind), dedupe_key: String(id), title: `alert ${id}`, state: "open", count: 1, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z" });
      const { calls } = mockApi([{ method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "wire_mismatch")], next_cursor: null } }]);
      renderApp("/alerts?tab=health");
      await screen.findByText("alert 1", undefined, T);
      await user.click(screen.getByRole("combobox", { name: "Kind" }));
      await user.click(screen.getByRole("option", { name: alertKindLabel("wire_mismatch") }));
      await waitFor(() => expect(screen.queryByText("alert 1")).toBeNull(), T);
      expect(screen.getByText("alert 2")).toBeInTheDocument();
      expect(gets(calls, "/alerts").some((c) => c.query.get("kind"))).toBe(false);
    });
  });
});

// ---------------------------------------------------------------------------------------------
// The rebuilt pages (DESIGN §4, §11): alerts by where they come from, and an alert's page.

describe("alerts by origin", () => {
  const T = { timeout: 8000 };
  const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
  const alert = (id: number, kind: string, more: Record<string, unknown> = {}) => ({ id, type: "operational", severity: "warning", kind, area: areaOfKind(kind), dedupe_key: String(id), title: `alert ${id}`, state: "open", count: 1, first_seen: "2026-11-23T00:00:00Z", last_seen: "2026-11-23T00:00:00Z", details: {}, ...more });
  const tab = (name: RegExp) => screen.getByRole("tab", { name });

  it("shows each area on its own tab, counting the open alerts of each, and names the origin on every row", async () => {
    const user = userEvent.setup();
    // Captured: two alerts about a device's request, one about list content, one about Picket itself.
    mockApi([{ method: "GET", path: "/alerts", body: W5["/alerts"] }]);
    const { router } = renderApp("/alerts");
    const table = await screen.findByRole("table", { name: "Alerts" }, T);
    expect(tab(/^Traffic/)).toHaveAttribute("aria-selected", "true");
    expect(tab(/^Traffic/)).toHaveTextContent("Traffic2");
    expect(tab(/^Lists/)).toHaveTextContent("Lists1");
    expect(tab(/^System health/)).toHaveTextContent("System health1");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    for (const r of rows) expect(r).toHaveTextContent(`Traffic · ${alertKindLabel("category_blocked")}`);
    // What the tab holds is said in words: whether a device asked for anything.
    expect(screen.getByText(/A device made a request that matched\./)).toBeInTheDocument();
    await user.click(tab(/^System health/));
    await waitFor(() => expect(tab(/^System health/)).toHaveAttribute("aria-selected", "true"), T);
    expect(router.state.location.search).toMatchObject({ tab: "health" });
    const health = within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row").slice(1);
    expect(health).toHaveLength(1);
    expect(health[0]).toHaveTextContent(`System health · ${alertKindLabel("wire_mismatch")}`);
    expect(screen.getByText(/This is about Picket itself/)).toBeInTheDocument();
    await user.click(tab(/^Lists/));
    await waitFor(() => expect(screen.getByText(/No device request is involved/)).toBeInTheDocument(), T);
    expect(within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row").slice(1)[0]).toHaveTextContent(`List check · ${alertKindLabel("bundle_guardrail")}`);
  });

  it("a link that names a kind lands on that kind's tab, which core's catalogue says; changing tab drops the kind, not the other filters", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "edge_offline"), alert(3, "category_blocked", { type: "security" })], next_cursor: null } }]);
    const { router } = renderApp("/alerts?kind=feed_down&severity=warning");
    await screen.findByText("alert 1", undefined, T);
    expect(gets(calls, "/alert-kinds")).toHaveLength(1);
    expect(tab(/^System health/)).toHaveAttribute("aria-selected", "true");
    expect(router.state.location.search).toEqual({ tab: "health", kind: "feed_down", severity: "warning" });
    expect(screen.queryByText("alert 2")).toBeNull();
    await user.click(tab(/^Traffic/));
    expect(await screen.findByText("alert 3", undefined, T)).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ severity: "warning" });
  });

  it("a link that names a kind under another tab is led to the kind's own; resolved alerts are not asked for the wrong area meanwhile", async () => {
    const { calls } = mockApi([alertsRoute([alert(1, "feed_down", { state: "resolved" }), alert(2, "bundle_guardrail", { state: "resolved" })])]);
    const { router } = renderApp("/alerts?tab=lists&kind=feed_down&state=resolved");
    await screen.findByText("alert 1", undefined, T);
    expect(router.state.location.search).toEqual({ tab: "health", kind: "feed_down", state: "resolved" });
    const asked = gets(calls, "/alerts").filter((c) => c.query.get("state") === "resolved");
    expect(asked.map((c) => c.query.get("area"))).toEqual(["health"]);
  });

  it("a kind core adds later is still shown: the catalogue's title where this version has no label, on the tab of the catalogue's area", async () => {
    const user = userEvent.setup();
    const added = { ...CATALOGUE.find((k) => k.kind === "feed_down")!, kind: "some_new_kind", title: "Something new happened", area: "lists" };
    mockApi([
      { method: "GET", path: "/alert-kinds", body: [...CATALOGUE, added] },
      { method: "GET", path: "/alerts", body: { items: [{ ...alert(1, "some_new_kind"), area: "lists" }, alert(2, "feed_down")], next_cursor: null } },
    ]);
    const { router } = renderApp("/alerts?kind=some_new_kind");
    const row = (await screen.findByText("alert 1", undefined, T)).closest("tr") as HTMLElement;
    expect(router.state.location.search).toEqual({ tab: "lists", kind: "some_new_kind" });
    expect(tab(/^Lists/)).toHaveAttribute("aria-selected", "true");
    expect(tab(/^Lists/)).toHaveTextContent("Lists1");
    expect(row).toHaveTextContent("List check · Something new happened");
    expect(screen.getByRole("combobox", { name: "Kind" })).toHaveTextContent("Something new happened");
    await user.click(screen.getByRole("combobox", { name: "Kind" }));
    expect(screen.getByRole("option", { name: "Something new happened" })).toBeInTheDocument();
  });

  it("when the catalogue cannot be read, the tabs still file each alert by its own area and the kind filter offers the kinds on screen", async () => {
    const user = userEvent.setup();
    mockApi([
      { method: "GET", path: "/alert-kinds", body: () => reply(500, { error: { code: "internal", message: "store unavailable" } }) },
      { method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "edge_offline"), alert(3, "category_blocked", { type: "security" })], next_cursor: null } },
    ]);
    const { router } = renderApp("/alerts?tab=health&kind=feed_down");
    await screen.findByText("alert 1", undefined, T);
    // No area for the kind: the tab the address names stays.
    expect(router.state.location.search).toEqual({ tab: "health", kind: "feed_down" });
    expect(tab(/^System health/)).toHaveTextContent("System health2");
    expect(tab(/^Traffic/)).toHaveTextContent("Traffic1");
    await user.click(screen.getByRole("combobox", { name: "Kind" }));
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["Any kind", alertKindLabel("feed_down"), alertKindLabel("edge_offline")].sort((x, y) => (x === "Any kind" ? -1 : y === "Any kind" ? 1 : x.localeCompare(y))));
  });

  it("lists a kind named alone by a link (DNSSEC, LAN CA) from every area when the catalogue cannot say its area, never an empty tab", async () => {
    mockApi([
      { method: "GET", path: "/alert-kinds", body: () => reply(500, { error: { code: "internal", message: "store unavailable" } }) },
      { method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "edge_offline")], next_cursor: null } },
    ]);
    renderApp("/alerts?kind=feed_down");
    // feed_down is filed under System health; the address names no tab, so it is not hidden on Traffic.
    expect(await screen.findByText("alert 1", undefined, T)).toBeInTheDocument();
    expect(screen.queryByText("alert 2")).toBeNull();
    expect(screen.queryByText(/No open traffic alerts/)).toBeNull();
  });

  it("says an empty tab is empty of that area's open alerts, not that there are no alerts", async () => {
    mockApi([{ method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down")], next_cursor: null } }]);
    renderApp("/alerts");
    expect(await screen.findByText("No open traffic alerts.", undefined, T)).toBeInTheDocument();
    expect(tab(/^System health/)).toHaveTextContent("System health1");
    expect(tab(/^Traffic/)).toHaveTextContent("Traffic0");
  });

  it("a tab's count is 'not known' when the open alerts cannot be read, never zero", async () => {
    mockApi([{ method: "GET", path: "/alerts", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) }]);
    renderApp("/alerts");
    expect(await screen.findByText(/core is busy/, undefined, T)).toBeInTheDocument();
    for (const name of [/^Traffic/, /^Lists/, /^System health/]) {
      expect(within(tab(name)).getByText("The open alerts could not be read")).toBeInTheDocument();
      expect(tab(name)).not.toHaveTextContent(/\d/);
    }
  });

  it(
    "past the 20,000 open alerts one read returns, counts are 'at least', and the tab lists its own alerts from core a page at a time",
    async () => {
      const user = userEvent.setup();
      let next = 0;
      const { calls } = mockApi([
        {
          method: "GET",
          path: "/alerts",
          body: (c: Call) => {
            const limit = Number(c.query.get("limit") ?? 100);
            if (c.query.get("kind")) return { items: [alert(900_001, c.query.get("kind")!, { title: "the one past the bound" })], next_cursor: null };
            // The tab's own read names its area; a tab with nothing open gets nothing.
            if (c.query.get("area") && c.query.get("area") !== "health") return { items: [], next_cursor: null };
            return { items: Array.from({ length: limit }, () => alert(++next, "feed_down")), next_cursor: `after-${next}` };
          },
        },
      ]);
      renderApp("/alerts?tab=health");
      await screen.findByText(/The read of the open alerts stopped at 20,000/, undefined, { timeout: 25_000 });
      expect(screen.getByText(/The read of the open alerts stopped at 20,000/)).toHaveTextContent("This tab lists its own open alerts from core, a page at a time.");
      expect(within(tab(/^System health/)).getByText("at least 20,000")).toBeInTheDocument();
      expect(within(tab(/^Traffic/)).getByText("at least 0")).toBeInTheDocument();
      // The tab is never cut short by the bound: its open alerts come from core, by area, a page at a time.
      await waitFor(() => expect(within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row")).toHaveLength(100 + 1), T);
      const own = gets(calls, "/alerts").filter((c) => c.query.get("area") === "health");
      expect(own).toHaveLength(1);
      expect(Object.fromEntries(own[0]!.query)).toMatchObject({ area: "health", state: "open", limit: "100" });
      await user.click(screen.getByRole("button", { name: "Load more" }));
      await waitFor(() => expect(within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row")).toHaveLength(200 + 1), T);
      expect(screen.queryByRole("button", { name: /^Show \d+ more$/ })).toBeNull();
      // A kind narrows core's read too.
      await user.click(screen.getByRole("combobox", { name: "Kind" }));
      await user.click(screen.getByRole("option", { name: alertKindLabel("feed_down") }));
      expect(await screen.findByText("the one past the bound", undefined, T)).toBeInTheDocument();
      expect(gets(calls, "/alerts").some((c) => c.query.get("kind") === "feed_down" && c.query.get("state") === "open" && c.query.get("area") === "health")).toBe(true);
    },
    40_000,
  );

  it("shows 200 open alerts at first and more on request, without another read: they are all read already", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/alerts", body: { items: Array.from({ length: OPEN_ALERTS_SHOWN + 50 }, (_, i) => alert(i + 1, "feed_down")), next_cursor: null } }]);
    renderApp("/alerts?tab=health");
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row")).toHaveLength(OPEN_ALERTS_SHOWN + 1), T);
    const reads = gets(calls, "/alerts").length;
    await user.click(screen.getByRole("button", { name: "Show 50 more" }));
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Alerts" })).getAllByRole("row")).toHaveLength(OPEN_ALERTS_SHOWN + 50 + 1), T);
    expect(gets(calls, "/alerts")).toHaveLength(reads);
    // The open alerts are one read for every tab: none of them asks core by area.
    expect(gets(calls, "/alerts").some((c) => c.query.get("area"))).toBe(false);
  });

  it("resolved alerts of a tab are asked from core by area: every page holds this tab's alerts, and Load more reads the next", async () => {
    const user = userEvent.setup();
    const resolved = (id: number, kind: string) => alert(id, kind, { state: "resolved", type: kind === "category_blocked" ? "security" : "operational" });
    const pages: Record<string, Record<string, { items: unknown[]; next_cursor: string | null }>> = {
      traffic: { "": { items: [resolved(7, "category_blocked")], next_cursor: "p2" }, p2: { items: [resolved(6, "category_blocked")], next_cursor: null } },
      health: { "": { items: [resolved(10, "feed_down"), resolved(9, "feed_down")], next_cursor: null } },
    };
    const { calls } = mockApi([{ method: "GET", path: "/alerts", body: (c: Call) => (c.query.get("state") === "resolved" ? (pages[c.query.get("area") ?? ""]?.[c.query.get("cursor") ?? ""] ?? { items: [], next_cursor: null }) : { items: [], next_cursor: null }) }]);
    renderApp("/alerts?state=resolved");
    const asked = () => gets(calls, "/alerts").filter((c) => c.query.get("state") === "resolved");
    expect(await screen.findByText("alert 7", undefined, T)).toBeInTheDocument();
    // One read, for this tab's area: no other area's alerts are read to find these.
    expect(asked()).toHaveLength(1);
    expect(asked()[0]!.query.get("area")).toBe("traffic");
    expect(screen.queryByText("alert 10")).toBeNull();
    expect(screen.getByText(/read so far/)).toHaveTextContent("1 alert read so far; older ones are not read yet.");
    // The state is on each row once the list is not only open alerts.
    expect(within(screen.getByRole("table", { name: "Alerts" })).getByText(/resolved/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("alert 6", undefined, T)).toBeInTheDocument();
    expect(asked().map((c) => [c.query.get("area"), c.query.get("cursor")])).toEqual([
      ["traffic", null],
      ["traffic", "p2"],
    ]);
    // Everything is read: nothing more to load, and nothing said about a rest.
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
    expect(screen.queryByText(/read so far/)).toBeNull();
    await user.click(tab(/^System health/));
    expect(await screen.findByText("alert 10", undefined, T)).toBeInTheDocument();
    expect(asked().at(-1)!.query.get("area")).toBe("health");
  });

  it("with several pages loaded, a storm of alert events reads the list again once per gap, not once per event", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let seven = "resolved";
      const resolved = (id: number) => alert(id, "category_blocked", { state: "resolved", type: "security" });
      const pages = (cursor: string): { items: unknown[]; next_cursor: string | null } =>
        ({
          "": { items: [resolved(10), resolved(9)], next_cursor: "p2" },
          p2: { items: [resolved(8)], next_cursor: "p3" },
          // Reopened while the list is shown: it leaves core's list of resolved alerts, from a page that is not the first.
          p3: { items: seven === "resolved" ? [resolved(7)] : [], next_cursor: "p4" },
          p4: { items: [resolved(6)], next_cursor: null },
        })[cursor]!;
      const { calls } = mockApi([{ method: "GET", path: "/alerts", body: (c: Call) => (c.query.get("state") === "resolved" ? pages(c.query.get("cursor") ?? "") : { items: [], next_cursor: null }) }]);
      const { queryClient } = renderApp("/alerts?state=resolved");
      const read = () => gets(calls, "/alerts").filter((c) => c.query.get("state") === "resolved").length;
      expect(await screen.findByText("alert 10", undefined, T)).toBeInTheDocument();
      // The reader loads the older pages.
      for (const pagesRead of [2, 3, 4]) {
        fireEvent.click(await screen.findByRole("button", { name: "Load more" }, T));
        await waitFor(() => expect(read()).toBe(pagesRead), T);
      }
      expect(await screen.findByText("alert 7", undefined, T)).toBeInTheDocument();
      // Core sends up to one event a second: five of them read nothing of the four pages.
      seven = "open";
      for (let i = 0; i < 5; i++) {
        act(() => applyEvent(queryClient, alertFrame([{ id: 7, kind: "category_blocked" }])));
        await act(() => vi.advanceTimersByTimeAsync(1_000));
      }
      expect(read()).toBe(4);
      expect(screen.getByText("alert 7")).toBeInTheDocument();
      // Then every page once, so a change on a later page shows too.
      await act(() => vi.advanceTimersByTimeAsync(ALERT_PAGES_GAP_MS));
      await waitFor(() => expect(screen.queryByText("alert 7")).toBeNull(), T);
      expect(screen.getByText("alert 6")).toBeInTheDocument();
      expect(read()).toBe(8);
      // And nothing more until a further event.
      await act(() => vi.advanceTimersByTimeAsync(2 * ALERT_PAGES_GAP_MS));
      expect(read()).toBe(8);
    } finally {
      vi.useRealTimers();
    }
  });

  it("resolves a selection one alert at a time, says how many, and leaves an alert it could not resolve said", async () => {
    const user = userEvent.setup();
    let open = [alert(1, "feed_down"), alert(2, "feed_down"), alert(3, "feed_down")];
    const { calls } = mockApi([
      { method: "GET", path: "/alerts", body: () => ({ items: open, next_cursor: null }) },
      { method: "POST", path: "/alerts/1/resolve", body: () => ((open = open.filter((a) => a.id !== 1)), { ok: true }) },
      { method: "POST", path: "/alerts/2/resolve", status: 500, body: { error: { code: "internal", message: "store is busy" } } },
    ]);
    renderApp("/alerts?tab=health");
    await user.click(await screen.findByRole("checkbox", { name: "Select alert 1" }, T));
    await user.click(screen.getByRole("checkbox", { name: "Select alert 2" }));
    const reads = gets(calls, "/alerts").length;
    await user.click(screen.getByRole("button", { name: "Resolve 2" }));
    await waitFor(() => expect(mutations(calls).map((c) => c.path)).toEqual(["/alerts/1/resolve", "/alerts/2/resolve"]), T);
    expect(await screen.findByText(/Not every selected alert was resolved/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/1 of 2 could not be resolved: store is busy/)).toBeInTheDocument();
    // The list is read again once, after both, and the selection is gone.
    await waitFor(() => expect(screen.queryByText("alert 1")).toBeNull(), T);
    expect(screen.queryByRole("button", { name: /Resolve \d/ })).toBeNull();
    await new Promise((r) => setTimeout(r, 200));
    expect(gets(calls, "/alerts")).toHaveLength(reads + 1);
  });

  it("Resolve counts the open alerts of a selection, Delete all of it", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([
      { method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "feed_down", { state: "resolved" }), alert(3, "feed_down", { state: "resolved" })], next_cursor: null } },
      { method: "POST", path: "/alerts/1/resolve", body: { ok: true } },
    ]);
    renderApp("/alerts?tab=health&state=all");
    for (const n of [1, 2, 3]) await user.click(await screen.findByRole("checkbox", { name: `Select alert ${n}` }, T));
    expect(screen.getByRole("button", { name: "Delete 3" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Resolve 1" }));
    await waitFor(() => expect(mutations(calls).map((c) => c.path)).toEqual(["/alerts/1/resolve"]), T);
  });

  it("removing the edge filter keeps focus in the filters, and a kind core does not list is still named as chosen", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/alerts", body: { items: [], next_cursor: null } }]);
    const { router } = renderApp("/alerts?tab=health&edge=edge-7&kind=kind_from_later");
    const remove = await screen.findByRole("button", { name: "Show alerts about every edge" }, T);
    // Said once core's catalogue is read and does not list it.
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Kind" })).toHaveTextContent("kind from later (not a kind this version lists)"), T);
    await user.click(remove);
    await waitFor(() => expect((router.state.location.search as Record<string, unknown>).edge).toBeUndefined(), T);
    expect(screen.queryByRole("button", { name: "Show alerts about every edge" })).toBeNull();
    expect(screen.getByRole("group", { name: "Filters" })).toHaveFocus();
  });

  it("counts the open alerts beside Alerts in the sidebar as 'at least' once the read reached its bound (unit)", () => {
    expect(openAlertsCount(0)).toEqual({ n: 0, label: "0 open alerts" });
    expect(openAlertsCount(1)).toEqual({ n: 1, label: "1 open alert" });
    expect(openAlertsCount(OPEN_ALERTS_READ - 1).label).toBe("19,999 open alerts");
    expect(openAlertsCount(OPEN_ALERTS_READ)).toEqual({ n: OPEN_ALERTS_READ, label: "At least 20,000 open alerts" });
  });

  it("'All alerts' on Overview and in the top bar opens the tab that holds most of the open alerts", async () => {
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/alerts", body: { items: [alert(1, "feed_down"), alert(2, "edge_offline"), alert(3, "category_blocked")], next_cursor: null } }]);
    renderApp("/");
    const attention = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(within(attention).getByRole("link", { name: "All alerts" })).toHaveAttribute("href", "/alerts?tab=health"), T);
    await user.click(screen.getByRole("button", { name: /need attention|needs attention/ }));
    expect(within(await screen.findByRole("dialog", undefined, T)).getByRole("link", { name: "All alerts" })).toHaveAttribute("href", "/alerts?tab=health");
  });

  it("'All alerts' is Traffic when nothing is open, when the alerts are not read, and on a tie (unit)", () => {
    expect(busiestAreaSearch(undefined)).toEqual({ tab: undefined });
    expect(busiestAreaSearch([])).toEqual({ tab: undefined });
    expect(busiestAreaSearch([{ area: "lists" }])).toEqual({ tab: "lists" });
    expect(busiestAreaSearch([{ area: "lists" }, { area: "traffic" }])).toEqual({ tab: undefined });
    expect(busiestAreaSearch([{ area: "lists" }, { area: "health" }, { area: "health" }])).toEqual({ tab: "health" });
    // An area this UI has no tab for counts under System health, where its alerts are listed.
    expect(busiestAreaSearch([{ area: "some_new_area" }])).toEqual({ tab: "health" });
  });

  it("reads the list's state from the URL: the tab as named, the kind beside it, and what is no value is dropped (unit)", () => {
    expect(parseAlertsSearch({})).toEqual({ tab: undefined, state: undefined, severity: undefined, kind: undefined, edge: undefined, bundle: undefined });
    expect(parseAlertsSearch({ tab: "health", state: "all", severity: "critical", edge: "e-1", bundle: "b1" })).toMatchObject({ tab: "health", state: "all", severity: "critical", edge: "e-1", bundle: "b1" });
    // Which tab a kind belongs to is core's to say (its catalogue): the page leads there once it is read.
    expect(parseAlertsSearch({ tab: "lists", kind: "feed_down" })).toMatchObject({ tab: "lists", kind: "feed_down" });
    expect(parseAlertsSearch({ kind: "feed_down" })).toMatchObject({ tab: undefined, kind: "feed_down" });
    expect(parseAlertsSearch({ tab: "nowhere", state: "open", severity: "loud" })).toMatchObject({ tab: undefined, state: undefined, severity: undefined });
    // A link to a kind names the kind's tab when the area is known, else the kind alone.
    expect(kindSearch("bundle_guardrail", "lists")).toEqual({ tab: "lists", kind: "bundle_guardrail" });
    expect(kindSearch("category_blocked", "traffic")).toEqual({ tab: undefined, kind: "category_blocked" });
    expect(kindSearch("category_blocked")).toEqual({ kind: "category_blocked" });
  });
});

describe("an alert's page", () => {
  const T = { timeout: 8000 };
  const detail = W5["/alerts/{category_blocked}"] as { alert: Alert; history: unknown[] };
  const id = detail.alert.id;
  const routes = [
    { method: "GET", path: `/alerts/${id}`, body: detail },
    { method: "GET", path: `/alerts/${id}/evidence`, body: W5["/alerts/{category_blocked}/evidence"] },
  ];

  const selfTestAlert = {
    ...detail.alert,
    kind: "lookup_self_test_failed",
    type: "operational",
    area: "health",
    state: "open",
    title: "Lookup provider q9 failed its self-test twice",
    details: { provider: "q9", result: "error", why: "timed out" },
  } satisfies Alert;

  it.each([
    { sequence: "two call errors", flush: undefined },
    { sequence: "a wrong verdict followed by a call error", flush: { action: "lookup-providers/q9/flush", label: "Flush cached verdicts" } },
  ])("honors core's cache flush action after $sequence", async ({ flush }) => {
    const alert = { ...selfTestAlert, details: { ...selfTestAlert.details, flush } };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: { alert, history: [] } }]);
    renderApp(`/alerts/${id}`);
    await screen.findByRole("heading", { name: alert.title }, T);
    expect(screen.getByRole("link", { name: "lookup provider q9" })).toHaveAttribute("href", "/lookup-providers/q9");
    expect(screen.getByText("A passing self-test clears the alert.")).toBeInTheDocument();
    expect(screen.queryAllByRole("button", { name: "Flush cached verdicts" })).toHaveLength(flush ? 1 : 0);
  });

  it("offers a flush if a later wrong verdict follows the call errors that opened the alert", async () => {
    let alert: Alert = selfTestAlert;
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: () => ({ alert, history: [] }) }]);
    const { queryClient } = renderApp(`/alerts/${id}`);
    await screen.findByRole("heading", { name: alert.title }, T);
    const button = { name: "Flush cached verdicts" };
    expect(screen.queryByRole("button", button)).toBeNull();
    const flush = { action: "lookup-providers/q9/flush", label: "Flush cached verdicts" };
    alert = { ...alert, details: { ...selfTestAlert.details, flush } };
    await act(() => queryClient.invalidateQueries({ queryKey: qk.alert(id) }));
    expect(await screen.findByRole("button", button, T)).toBeInTheDocument();
    alert = { ...alert, state: "resolved" };
    await act(() => queryClient.invalidateQueries({ queryKey: qk.alert(id) }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Resolve" })).toBeNull(), T);
    expect(screen.getByRole("button", button)).toBeInTheDocument();
  });

  describe("evidence core did not keep (A-52)", () => {
    // A provider's "answered" alert for a profile that does not log every query: the edge sent the names for the check alone.
    const answered = (details: Record<string, unknown>, more: Partial<Alert> = {}) => ({
      alert: { ...detail.alert, id: 77, kind: "category_answered", area: "traffic" as const, title: "tablet got an answer for bad.example that q9 marks bad", details: { by: "provider", provider: "q9", domain: "bad.example", ...details }, ...more },
      history: [],
    });
    const open = async (body: { alert: Alert }) => {
      const { calls } = mockApi([{ method: "GET", path: `/alerts/${body.alert.id}`, body }]);
      renderApp(`/alerts/${body.alert.id}`);
      const panel = (await screen.findByRole("heading", { name: "Evidence" }, T)).closest("section") as HTMLElement;
      return { calls, panel };
    };

    it("says 'Evidence not retained' with why and what would keep it, above the copies it still asks for", async () => {
      const { calls, panel } = await open(answered({ evidence_retained: false, unrecorded_answers: 3 }));
      const note = panel.querySelector("[data-slot=evidence-not-retained]") as HTMLElement;
      expect(note).toHaveTextContent("Evidence not retained. No profile that alerts on this provider logs all queries, so core holds no record of the answers behind this alert (3 answers the latest time it was raised). Any copies below are of the few queries such a profile does log.");
      expect(note).toHaveTextContent("To keep evidence, set Query log to All queries on a profile that alerts on this provider.");
      // "What this means" does not promise the requests below.
      expect(document.querySelector("[data-slot=alert-origin]")).toHaveTextContent("A device made a request that matched. Core kept no copy of the requests: Evidence below says why.");
      // A profile that logs blocked and problem queries only still leaves a few copies: the list is read.
      await waitFor(() => expect(calls.some((c) => c.path === "/alerts/77/evidence")).toBe(true), T);
      expect(await within(panel).findByText("No copies yet.", undefined, T)).toBeInTheDocument();
    });

    it("says how many answers of the latest raise have no record when the rest is kept", async () => {
      const { panel } = await open(answered({ evidence_retained: true, unrecorded_answers: 1 }));
      expect(panel.querySelector("[data-slot=evidence-not-retained]")).toHaveTextContent("Some evidence not retained. 1 answer behind the latest raise of this alert came from queries their profile does not log: it has no record, so no copy of it is below.");
    });

    it("says nothing of the kind when every answer has its record, or for another alert's evidence", async () => {
      const first = await open(answered({ evidence_retained: true, unrecorded_answers: 0 }));
      await within(first.panel).findByText("No copies yet.", undefined, T);
      expect(first.panel.querySelector("[data-slot=evidence-not-retained]")).toBeNull();
    });

    it("a kind raised from query records that keeps no copy says where the records are", async () => {
      const cold = { alert: { ...detail.alert, id: 78, type: "operational" as const, kind: "bundle_cold_share", area: "health" as const, edge: null, bundle: "b1", details: { bundle: "b1" } }, history: [] };
      const { calls, panel } = await open(cold);
      expect(panel.querySelector("[data-slot=evidence-not-retained]")).toHaveTextContent("Evidence not retained. Alerts of this kind are raised from query records, but keep no copy of them: the records are in the query log for as long as it keeps them. What core recorded each time is under History.");
      expect(calls.some((c) => c.path === "/alerts/78/evidence")).toBe(false);
    });
  });

  it("says what the alert means and where it comes from before anything else, and has no tabs", async () => {
    mockApi(routes);
    renderApp(`/alerts/${id}`);
    expect(await screen.findByRole("heading", { name: detail.alert.title, level: 1 }, T)).toBeInTheDocument();
    const about = screen.getByRole("group", { name: "About this alert" });
    // Origin and kind as paired badges, each a link to the list it names.
    expect(within(about).getByRole("link", { name: "Origin: Traffic" })).toHaveAttribute("href", "/alerts");
    expect(within(about).getByRole("link", { name: `Kind: ${alertKindLabel("category_blocked")}` }).getAttribute("href")).toContain("kind=category_blocked");
    const means = screen.getByRole("heading", { name: "What this means" }).closest("section") as HTMLElement;
    expect(within(means).getByText(alertEffect("category_blocked").effect)).toBeInTheDocument();
    expect(within(means).getByText("A device made a request that matched. The evidence below holds the requests.")).toBeInTheDocument();
    // One page, read from top to bottom (DESIGN §12): what was found, the evidence, the history, the record.
    expect(screen.queryByRole("tablist")).toBeNull();
    const titles = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(titles).toEqual(["What this means", "Who asked for what", "What blocked it", "Evidence", "History", "As core recorded it"]);
    expect(screen.getByRole("link", { name: "Traffic" })).toHaveAttribute("href", "/alerts");
  });

  it("links an alert about a request to the device, its profile, the name's queries, the request itself and Check a name", async () => {
    mockApi(routes);
    renderApp(`/alerts/${id}`);
    const who = (await screen.findByRole("heading", { name: "Who asked for what" }, T)).closest("section") as HTMLElement;
    expect(within(who).getByRole("link", { name: "tablet" })).toHaveAttribute("href", "/devices/tablet");
    expect(within(who).getByRole("link", { name: "Its queries" }).getAttribute("href")).toContain("device=tablet");
    expect(within(who).getByRole("link", { name: "p1" })).toHaveAttribute("href", "/profiles/p1");
    expect(within(who).getByRole("link", { name: "Queries for this name" }).getAttribute("href")).toContain("name=ads.example");
    const check = within(who).getByRole("link", { name: "Check it against today's lists" }).getAttribute("href")!;
    expect(check).toContain("/check?");
    expect(check).toContain("name=ads.example");
    expect(check).toContain("profile=p1");
    expect(within(who).getByRole("link", { name: "The request that last raised this alert, explained" })).toHaveAttribute("href", `/queries/${(detail.alert.details as { record: string }).record}`);
  });

  it("checks the name asked for, not the domain core groups it under, and links the domain's queries apart", async () => {
    const grouped = { ...detail, alert: { ...detail.alert, details: { ...(detail.alert.details as Record<string, unknown>), name: "ads.tracker.example.", domain: "tracker.example" } } };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: grouped }]);
    renderApp(`/alerts/${id}`);
    const who = (await screen.findByRole("heading", { name: "Who asked for what" }, T)).closest("section") as HTMLElement;
    const check = within(who).getByRole("link", { name: "Check it against today's lists" }).getAttribute("href")!;
    expect(check).toContain("name=ads.tracker.example");
    expect(within(who).getByRole("link", { name: "Queries for this name" }).getAttribute("href")).toContain("name=ads.tracker.example");
    const under = within(who).getByRole("link", { name: "Queries under this domain" }).getAttribute("href")!;
    expect(under).toContain("name=tracker.example");
    expect(under).toContain("match=suffix");
    expect(within(who).getByText("tracker.example")).toBeInTheDocument();
  });

  it("a device named only by its address is searched by its key, the address (A-60)", async () => {
    const byAddress = { ...detail, alert: { ...detail.alert, details: { ...(detail.alert.details as object), device: undefined, source_addr: "192.0.2.10" } } };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: byAddress }, routes[1]!]);
    renderApp(`/alerts/${id}`);
    const who = (await screen.findByRole("heading", { name: "Who asked for what" }, T)).closest("section") as HTMLElement;
    const its = within(who).getByRole("link", { name: "Its queries" }).getAttribute("href")!;
    expect(its).toContain("device=192.0.2.10");
    expect(its).not.toContain("source=");
  });

  it("an alert about Picket itself has no request panel, and says no device asked for anything", async () => {
    const wire = W5["/alerts/{wire_mismatch}"] as { alert: Alert };
    mockApi([
      { method: "GET", path: `/alerts/${wire.alert.id}`, body: wire },
      { method: "GET", path: `/alerts/${wire.alert.id}/evidence`, body: W5["/alerts/{wire_mismatch}/evidence"] },
    ]);
    renderApp(`/alerts/${wire.alert.id}`);
    const means = (await screen.findByRole("heading", { name: "What this means" }, T)).closest("section") as HTMLElement;
    expect(within(means).getByText(/two DNS decoders disagree/)).toBeInTheDocument();
    expect(within(means).getByText(/It is not about what a device asked for\./)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Who asked for what" })).toBeNull();
    expect(within(screen.getByRole("group", { name: "About this alert" })).getByRole("link", { name: "Origin: System health" }).getAttribute("href")).toContain("tab=health");
  });

  it("resolving says what resolving does; deleting goes back to the alert's tab and says there what was deleted", async () => {
    const user = userEvent.setup();
    let state = "open";
    const { calls } = mockApi([
      { method: "GET", path: `/alerts/${id}`, body: () => ({ ...detail, alert: { ...detail.alert, state } }) },
      routes[1]!,
      { method: "POST", path: `/alerts/${id}/resolve`, body: () => ((state = "resolved"), { ok: true }) },
      { method: "DELETE", path: `/alerts/${id}`, status: 204, body: null },
    ]);
    const { router } = renderApp(`/alerts/${id}`);
    await user.click(await screen.findByRole("button", { name: "Resolve" }, T));
    expect(await screen.findByText("Resolved. An alert about a condition that still holds is raised again.", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Resolve" })).toBeNull(), T);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    const confirm = await screen.findByRole("alertdialog", undefined, T);
    expect(confirm).toHaveTextContent("Its history and its evidence go with it, for good.");
    await user.click(within(confirm).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.method === "DELETE" && c.path === `/alerts/${id}`)).toBe(true), T);
    await waitFor(() => expect(router.state.location.pathname).toBe("/alerts"), T);
    expect(await screen.findByText(`Deleted the alert “${detail.alert.title}” with its history and evidence.`, undefined, T)).toBeInTheDocument();
  });

  it("fewer history rows than times raised is no gap: one raise can count several requests", async () => {
    // Core adds a raise's occurrences to the count and writes one row for it (retro.rs, answered.rs).
    const many = { alert: { ...detail.alert, count: 2500 }, history: [{ at: "2026-11-23T00:00:00Z", change: "raised", detail: null }] };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: many }, routes[1]!]);
    renderApp(`/alerts/${id}`);
    const history = (await screen.findByRole("heading", { name: "History" }, T)).closest("section") as HTMLElement;
    expect(within(history).getAllByRole("listitem")).toHaveLength(1);
    expect(within(history).queryByText(/no longer kept/)).toBeNull();
    expect(within(history).getByText(/One raise can stand for several requests or reports/)).toBeInTheDocument();
  });

  it("says rows are missing only when core's cap of history rows is reached, and where the gap is", async () => {
    const row = (i: number, change: string) => ({ at: new Date(Date.UTC(2026, 10, 1) + i * 60_000).toISOString(), change, detail: null });
    const capped = { alert: { ...detail.alert, count: 5000 }, history: [row(0, "raised"), ...Array.from({ length: HISTORY_KEPT - 1 }, (_, i) => row(4000 + i, "repeated"))] };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: capped }, routes[1]!]);
    renderApp(`/alerts/${id}`);
    const history = (await screen.findByRole("heading", { name: "History" }, T)).closest("section") as HTMLElement;
    expect(within(history).getByText("Core keeps 1,000 history rows for an alert: the first and the newest. Rows between them are no longer kept.")).toBeInTheDocument();
    // The gap is after the first row.
    const items = within(history).getAllByRole("listitem");
    expect(items).toHaveLength(HISTORY_KEPT + 1);
    expect(items[1]).toHaveTextContent("Rows between these two are no longer kept.");
  });

  it("puts every change core writes to an alert's history in words", async () => {
    const changes = ["raised", "repeated", "resolved", "reopened", "reclassified", "condition_appeared", "condition_cleared", "something_new"];
    const body = { alert: detail.alert, history: changes.map((change, i) => ({ at: new Date(Date.UTC(2026, 10, 1) + i * 60_000).toISOString(), change, detail: null })) };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body }, routes[1]!]);
    renderApp(`/alerts/${id}`);
    const history = (await screen.findByRole("heading", { name: "History" }, T)).closest("section") as HTMLElement;
    const words = within(history)
      .getAllByRole("listitem")
      .map((li) => li.querySelector("strong")?.textContent);
    // A change this UI does not know is shown as core names it.
    expect(words).toEqual(["Raised", "Raised again", "Resolved", "Raised again, after it was resolved", "Severity changed", "The edge reported the condition", "The edge reported the condition gone", "something_new"]);
  });

  it("says core did not keep details that were too large: it replaces them whole", async () => {
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: { alert: { ...detail.alert, details: { truncated: true } }, history: detail.history } }, routes[1]!]);
    renderApp(`/alerts/${id}`);
    expect(await screen.findByText("Core did not keep this alert's details: they were too large.", undefined, T)).toBeInTheDocument();
  });
});
