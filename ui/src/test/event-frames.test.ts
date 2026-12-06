// The UI event frames tests emit are ones core sends (test/events.ts, test/contract.ts
// `eventViolations`): bounded coalesced lists, truncation and counts.
import { describe, expect, it } from "vitest";
import { MAX_LISTED, alertFrame, alertItem, feedRunFrame, jobFrame, runItem, truncatedAlertFrame, truncatedRunFrame } from "@/test/events";
import { eventViolations } from "@/test/contract";
import { capturedTruncated } from "@/test/core-w5";

describe("the frames tests emit are ones core sends", () => {
  const alerts = (n: number, from = 1) => Array.from({ length: n }, (_, i) => alertItem({ id: from + i }));
  const runs = (n: number) => Array.from({ length: n }, (_, i) => runItem({ feed: `f${i}`, run: i + 1 }));

  it("a truncated list lists 64, with more counted; a whole one lists every change, at least one", () => {
    for (const f of [truncatedAlertFrame([{ id: 1 }]), truncatedRunFrame([{ feed: "f", run: 1 }]), capturedTruncated("raised"), alertFrame([{ id: 1 }]), feedRunFrame([{ feed: "f", run: 1 }])]) expect(eventViolations(f)).toEqual([]);
    expect(truncatedRunFrame().data.runs).toHaveLength(MAX_LISTED);
    const bad: [string, unknown][] = [
      ["two alerts in a truncated list", { type: "alert", data: { alerts: alerts(2), alerts_truncated: true, changes: 3 } }],
      ["no runs in a truncated list", { type: "feed_run", data: { runs: [], runs_truncated: true, stored: 1 } }],
      ["64 runs truncated, counting 64", { type: "feed_run", data: { runs: runs(64), runs_truncated: true, stored: 64 } }],
      ["65 alerts listed", { type: "alert", data: { alerts: alerts(65), alerts_truncated: false, changes: 65 } }],
      ["an empty whole list", { type: "alert", data: { alerts: [], alerts_truncated: false, changes: 0 } }],
      ["a run listed but not counted", { type: "feed_run", data: { runs: runs(2), runs_truncated: false, stored: 1 } }],
      ["fewer changes than alerts", { type: "alert", data: { alerts: alerts(2), alerts_truncated: false, changes: 1 } }],
      ["one alert twice", { type: "alert", data: { alerts: [...alerts(1), ...alerts(1)], alerts_truncated: false, changes: 2 } }],
    ];
    for (const [what, f] of bad) expect(eventViolations(f), what).not.toEqual([]);
    // An alert changed twice is listed once, both changes counted.
    expect(eventViolations({ type: "alert", data: { alerts: alerts(1), alerts_truncated: false, changes: 2 } })).toEqual([]);
    expect(() => alertFrame([{ id: 1 }], true)).toThrow(/exactly 64/);
    expect(() => feedRunFrame([], true)).toThrow(/exactly 64/);
  });

  it("a job event carries its run and dropped; a start and its end the same run", () => {
    const start = jobFrame("feed_ingest", "f1", "start");
    const end = jobFrame("feed_ingest", "f1", "end", { dropped: 2 });
    for (const f of [start, end]) expect(eventViolations(f)).toEqual([]);
    expect(end.data.run).toBe(start.data.run);
    expect([start.data.coalesced, end.data.coalesced, end.data.dropped]).toEqual([0, 0, 2]);
    // An end whose start wasn't reported stands for it.
    const alone = jobFrame("feed_ingest", "f2", "end");
    expect([alone.data.coalesced, alone.data.run === start.data.run]).toEqual([1, false]);
    const { run: _r, dropped: _d, ...old } = start.data;
    expect(eventViolations({ type: "job", data: old })).toEqual([expect.stringMatching(/matches no variant/)]);
  });
});
