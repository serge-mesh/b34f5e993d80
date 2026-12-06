// Live events for temporary allows and DNSSEC, and what still polls.
import { describe, expect, it } from "vitest";
import { QueryClient } from "@tanstack/react-query";
import { W5 } from "@/test/core-w5";
import { checkSchema } from "@/test/contract";
import { applyEvent, tempAllowsChanged } from "@/api/events";
import { qk } from "@/api/queries";

describe("live events (temp_allow, dnssec) and what still polls", () => {
  it("every frame core sent is one of its UiEventFrame variants, and so is a dnssec frame the UI handles", () => {
    const frame = { $ref: "#/components/schemas/UiEventFrame" };
    for (const [type, frames] of Object.entries(W5.events)) for (const f of frames) expect(checkSchema(frame, f), type).toEqual([]);
    expect(Object.keys(W5.events)).toEqual(expect.arrayContaining(["temp_allow", "edge_status", "alert", "job", "feed_run", "bundle_version", "lanca", "lanca_served", "dnssec_queued"]));
    expect(checkSchema(frame, { type: "dnssec", data: { results: 2, outcomes: { bogus: 1, secure: 1 } } })).toEqual([]);
  });

  it("reads again only the allows lists the event's edges concern, and the device and profile views (unit)", () => {
    const qc = new QueryClient();
    const keys = [
      [...qk.tempAllows, "active", "all"],
      [...qk.tempAllows, "active", "e-1"],
      [...qk.tempAllows, "recent", "e-2"],
      [...qk.querySummary, { device: "tablet" }, "24h", "all"],
      [...qk.dnssecResults, "bogus"],
    ];
    for (const k of keys) qc.setQueryData(k, { pages: [], pageParams: [] });
    const stale = () => keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.slice(1).map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join("/"));
    const data = { edges: ["e-1"], edges_truncated: false, ingested: 1, expired: 0, revoke_requested: 0, revoke_acked: 0 };
    applyEvent(qc, { type: "temp_allow", data });
    expect(stale()).toEqual(["active/all", "active/e-1", '{"device":"tablet"}/24h/all']);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], { ...data, edges_truncated: true })).toBe(true);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], data)).toBe(false);
    expect(tempAllowsChanged([...qk.tempAllows, "recent", "e-2"], {})).toBe(true);
  });

});
