// Which DNSSEC results lists a `dnssec` event concerns (api/events.ts `dnssecResultsChanged`).
import { describe, expect, it } from "vitest";
import { QueryClient } from "@tanstack/react-query";
import { applyEvent, dnssecResultsChanged } from "@/api/events";
import { qk } from "@/api/queries";

describe("a dnssec event reads only the results lists it concerns, the newest page alone past one page", () => {
  it("knows which lists an event concerns (unit)", () => {
    const ev = { results: 3, outcomes: { bogus: 1, secure: 2 } };
    expect(dnssecResultsChanged([...qk.dnssecResults, "all"], ev)).toBe(true);
    expect(dnssecResultsChanged([...qk.dnssecResults, "bogus"], ev)).toBe(true);
    expect(dnssecResultsChanged([...qk.dnssecResults, "secure"], ev)).toBe(true);
    expect(dnssecResultsChanged([...qk.dnssecResults, "insecure"], ev)).toBe(false);
    expect(dnssecResultsChanged([...qk.dnssecResults, "indeterminate"], { results: 1, outcomes: { indeterminate: 0 } })).toBe(false);
    // Data it can't read: every list.
    expect(dnssecResultsChanged([...qk.dnssecResults, "insecure"], {})).toBe(true);
    expect(dnssecResultsChanged([...qk.dnssecResults, "insecure"], { outcomes: null as unknown as Record<string, number> })).toBe(true);
    const qc = new QueryClient();
    const keys = [[...qk.dnssecResults, "all"], [...qk.dnssecResults, "bogus"], [...qk.dnssecResults, "secure"], qk.dnssecQueue];
    for (const k of keys) qc.setQueryData(k, { pages: [], pageParams: [] });
    applyEvent(qc, { type: "dnssec", data: { results: 1, outcomes: { secure: 1 } } });
    const stale = keys.filter((k) => qc.getQueryCache().find({ queryKey: k, exact: true })?.state.isInvalidated).map((k) => k.join("/"));
    expect(stale).toEqual(["dnssec-results/all", "dnssec-results/secure", "dnssec-queue"]);
  });
});
