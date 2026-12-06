// 'Not available yet' only for what core hasn't built (api/availability.ts).
import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { registerNotBuilt } from "@/test/registry";
import { renderApp } from "@/test/render";
import { fetchChart } from "@/api/queries";
import { isNotBuiltSeries } from "@/api/availability";
import { ApiError, isNotAvailable } from "@/api/errors";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("'not available yet' only for what core hasn't built", () => {
  const notFound = (path: string) => new ApiError(404, "not_found", "no such UI API endpoint", [], null, path);
  it("tells a missing endpoint from a typo", () => {
    registerNotBuilt({ endpoints: ["/future", "/future-providers/{id}/flush"], series: ["future_series"] });
    expect(isNotAvailable(notFound("/future"))).toBe(true);
    expect(isNotAvailable(notFound("/future-providers/q9/flush"))).toBe(true);
    expect(isNotAvailable(notFound("/futures"))).toBe(false);
    expect(isNotAvailable(notFound(undefined as unknown as string))).toBe(false);
    expect(isNotAvailable(new ApiError(501, "not_implemented", "not implemented yet"))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_series"'))).toBe(true);
    expect(isNotAvailable(new ApiError(422, "invalid", 'unknown series "future_serie"'))).toBe(false);
  });

  it("lists nothing core 826b4d6 serves or records", () => {
    // Wave 5 built every endpoint and series the screens use: a 404 or unknown series is an error.
    for (const p of ["/top", "/logs", "/logs/x", "/devices", "/query-summary", "/trial-results", "/temp-allows", "/lookup-modules", "/lookup-modules/dns/presets/quad9", "/lookup-providers/q9/flush", "/lookup-providers/q9/test", "/lookup-providers/q9/status", "/alerts/1/evidence", "/dnssec/queue", "/dnssec/results", "/browser-extension"]) {
      expect(isNotAvailable(notFound(p)), p).toBe(false);
    }
    for (const s of ["feed_hits", "trial_would_block", "rechecks", "recheck_blocks", "core_rss", "core_cpu_ms", "core_disk_used", "core_disk_free", "db_bytes", "queue_depth", "job_ms.p50", "evidence_bytes", "dnssec_results", "dnssec_fallback", "dnssec_answers", "dnssec_coverage", "crosscheck", "retro_hits", "wire_mismatch"]) {
      expect(isNotAvailable(new ApiError(422, "invalid", `unknown series ${JSON.stringify(s)}`)), s).toBe(false);
    }
  });

  it("charts the series core has when one isn't recorded yet, and errors on an unknown one", async () => {
    registerNotBuilt({ series: ["future_series"] });
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => !["log_records", "spool.bytes"].includes(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: asked.map((name) => ({ name, labels: {}, edge: null, points: [[1_800_000_000, 1]] })) };
        },
      },
    ]);
    const chart = await fetchChart(["log_records", "future_series", "spool.bytes"], "24h", "all");
    expect(chart.unavailable).toEqual(["future_series"]);
    expect(chart.series.map((l) => l.name)).toEqual(["log_records", "spool.bytes"]);
    await expect(fetchChart(["log_records", "log_record"], "24h", "all")).rejects.toThrow(/unknown series "log_record"/);
    await expect(fetchChart(["future_series"], "24h", "all")).rejects.toSatisfy(isNotAvailable);
    // A series core records is an error when core doesn't know it (a wrong name in the UI).
    await expect(fetchChart(["wire_mismatch"], "24h", "all")).rejects.toThrow(/unknown series "wire_mismatch"/);
  });

  it("names the series a chart leaves out under it", async () => {
    // feed_hits is recorded since wave 5; registered here to test the mechanism.
    registerNotBuilt({ series: ["feed_hits"] });
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: (c: Call) => {
          const asked = (c.query.get("series") ?? "").split(",");
          const unknown = asked.find((s) => isNotBuiltSeries(s));
          if (unknown) return reply(422, { error: { code: "invalid", message: `unknown series ${JSON.stringify(unknown)}` } });
          return { step_s: 300, series: [] };
        },
      },
    ]);
    renderApp("/feeds/manual-block?tab=metrics");
    // "Hits" asks only for feed_hits (registered as not recorded): not available; the others chart.
    expect(await screen.findByText("Queries its entries matched: not available yet", undefined, T)).toBeInTheDocument();
    expect(screen.queryAllByText(/Core refused|went wrong/)).toHaveLength(0);
  });
});
