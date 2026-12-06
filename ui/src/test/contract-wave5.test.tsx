// The contract the mocks check for the logs, lookups, DNSSEC and settings endpoints (test/contract.ts).
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";

// Lookup providers (status, Test now, flush, presets, charts): features/lookup-providers/pages.test.tsx.

describe("the contract the mocks check for the logs, lookups, DNSSEC and settings endpoints", () => {
  const q = (s = "") => new URLSearchParams(s);
  const settings = (queryLogs: string) => (p: string) => (p === "/settings" ? { settings: { retention: { query_logs: queryLogs } } } : undefined);

  it("models the query parameters core takes and refuses", () => {
    expect(contractViolations("GET", "/logs", q("qname=a.example&match=exact&decision=block&limit=100"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/logs", q("match=fuzzy"), undefined)).toEqual([expect.stringMatching(/match=fuzzy/)]);
    expect(contractViolations("GET", "/logs", q("decision=blocked"), undefined)).toEqual([expect.stringMatching(/decision=blocked/)]);
    expect(contractViolations("GET", "/logs", q("from=yesterday"), undefined)).toEqual([expect.stringMatching(/400 from: an RFC 3339 time/)]);
    expect(contractViolations("GET", "/logs", q("from=2026-11-24T02:00:00.000Z"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/logs", q("limit=ten"), undefined)).toEqual([expect.stringMatching(/limit: a whole number/)]);
    expect(contractViolations("GET", "/logs", q("window=24h"), undefined)).toEqual([expect.stringMatching(/ignores the query parameter window/)]);
    expect(contractViolations("GET", "/top", q("window=24h"), undefined)).toEqual([expect.stringMatching(/400 kind is required/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&limit=101"), undefined)).toEqual([expect.stringMatching(/limit: 1 to 100/)]);
    expect(contractViolations("GET", "/top", q("kind=domains"), undefined)).toEqual([expect.stringMatching(/kind=domains/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&window=72h"), undefined, settings("1d"))).toEqual([expect.stringMatching(/422 the window is longer than the query-log retention/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&window=24h"), undefined, settings("1d"))).toEqual([]);
    expect(contractViolations("GET", "/query-summary", q("device=tablet&profile=p1"), undefined)).toEqual([expect.stringMatching(/name one device or one profile/)]);
    expect(contractViolations("GET", "/query-summary", q("window=24h"), undefined)).toEqual([expect.stringMatching(/name one device or one profile/)]);
    expect(contractViolations("GET", "/query-summary", q("profile=p1&window=6h"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/trial-results", q("profile=p1"), undefined)).toEqual([expect.stringMatching(/400 bundle is required/)]);
    expect(contractViolations("GET", "/trial-results", q("profile=&bundle=b"), undefined)).toEqual([expect.stringMatching(/profile and bundle: ids/)]);
    expect(contractViolations("GET", "/trial-results", q("profile=p1&bundle=trial-b&window=1h"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/temp-allows", q("state=ended"), undefined)).toEqual([expect.stringMatching(/state=ended/)]);
    expect(contractViolations("GET", "/temp-allows", q(`state=active&limit=100&cursor=${(W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor}`), undefined)).toEqual([]);
    expect(contractViolations("GET", "/temp-allows", q("state=active&cursor=x"), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
    expect(contractViolations("GET", "/dnssec/results", q("outcome=bogus&cursor=41"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/dnssec/results", q("outcome=failed"), undefined)).toEqual([expect.stringMatching(/outcome=failed/)]);
    expect(contractViolations("GET", "/dnssec/results", q("cursor=next"), undefined)).toEqual([expect.stringMatching(/cursor isn't one this API gave/)]);
    expect(contractViolations("GET", "/dnssec/queue", q("limit=5"), undefined)).toEqual([]);
  });

  it("models the bodies and refusals of the wave-5 writes", () => {
    expect(contractViolations("POST", "/lookup-providers/q9/flush", q(), {})).toEqual([]);
    expect(contractViolations("POST", "/lookup-providers/q9/test", q(), {})).toEqual([]);
    expect(contractViolations("POST", "/lookup-providers/q9/flush", q(), [])).toEqual([expect.stringMatching(/is array, not object/)]);
    expect(contractViolations("POST", "/lookup-modules/dns/presets/quad9", q(), { transport: "dot" })).toEqual([]);
    expect(contractViolations("POST", "/lookup-modules/dns/presets/quad9", q(), { x: "a".repeat(70_000) })).toEqual([expect.stringMatching(/64 KiB/)]);
  });
});
