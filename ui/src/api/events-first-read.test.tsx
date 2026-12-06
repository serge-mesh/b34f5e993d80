// An event during a first read in flight reads again after it.
import { describe, expect, it } from "vitest";
import { waitFor } from "@testing-library/react";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { W5, capturedEvent } from "@/test/core-w5";
import { alertFrame, feedRunFrame, jobFrame, truncatedAlertFrame } from "@/test/events";
import { applyEvent } from "@/api/events";
import { qk } from "@/api/queries";
import type { UiEventFrame } from "@/api/types";
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

const lancaEvent = (event: string) => (W5.events.lanca as Extract<UiEventFrame, { type: "lanca" }>[]).find((f) => f.data.event === event)!;

describe("an event during a first read in flight reads again after it", () => {

  it("every event's reads: a first read in flight lands, then one more read follows it (unit; fix-95e V1: never cancelled)", async () => {
    // Each event type and a query it reads again, from a first read in flight.
    const frames: [UiEventFrame | { type: string; data: unknown }, readonly unknown[]][] = [
      [alertFrame([{ id: 1, kind: "dnssec_bogus" }]), ["alerts", "list"]],
      [truncatedAlertFrame(), qk.config("feeds")],
      [{ type: "edge_status", data: { edge: "e1", event: "heartbeat" } }, qk.edges],
      [capturedEvent("dnssec_queued"), qk.dnssecQueue],
      [{ type: "dnssec", data: { outcomes: { bogus: 1 } } }, qk.dnssecQueue],
      [capturedEvent("lanca_served"), qk.settings],
      [lancaEvent("rotated"), qk.identity],
      [{ type: "temp_allow", data: { edges: ["e1"], edges_truncated: false } }, [...qk.tempAllows, "active", "e1"]],
      [feedRunFrame([{ feed: "f1", run: 1 }]), qk.config("feeds")],
      [feedRunFrame([{ feed: "f1", run: 1 }]), qk.provider("hagezi", "status")], // not a backtest: only Run reads it (final check GC1)
      [{ type: "bundle_version", data: {} }, qk.safety_findings_by_reference],
      [jobFrame("feed_ingest", "f1", "end", { dropped: 1 }), ["feeds", "f1", "runs"]],
    ];
    for (const [frame, key] of frames) {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
      const answers: ((v: string) => void)[] = [];
      // An active first read: an observer, its read out, no data yet.
      const observer = new QueryObserver(qc, { queryKey: key, queryFn: () => new Promise<string>((r) => answers.push(r)) });
      const stop = observer.subscribe(() => {});
      await waitFor(() => expect(answers).toHaveLength(1));
      applyEvent(qc, frame);
      applyEvent(qc, frame);
      await pause(10);
      const what = `${frame.type} → ${key.join("/")}`;
      expect(answers.length, `${what}: not cancelled`).toBe(1);
      // The read's answer lands; its invalidation isn't cleared with nothing read after it.
      answers[0]!("before");
      await waitFor(() => expect(qc.getQueryData(key)).toBe("before"));
      await waitFor(() => expect(answers.length, `${what}: one read after`).toBe(2));
      answers[1]!("after");
      await waitFor(() => expect(qc.getQueryData(key)).toBe("after"));
      await pause(10);
      expect(answers.length, `${what}: one read after, for both events`).toBe(2);
      expect(qc.getQueryState(key)?.isInvalidated).toBe(false);
      stop();
    }
  });

  it("an inactive query's read in flight (a fetchQuery's) isn't cancelled: its caller gets it, and the query is then marked stale, unread (unit; fix-95e V1)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const answers: ((v: string) => void)[] = [];
    const read = qc.query({ queryKey: qk.settings, queryFn: () => new Promise<string>((r) => answers.push(r)) });
    await waitFor(() => expect(answers).toHaveLength(1));
    applyEvent(qc, capturedEvent("lanca_served"));
    await pause(20);
    expect(answers).toHaveLength(1);
    answers[0]!("before");
    await expect(read).resolves.toBe("before");
    // Stale once it lands, so whoever reads it next reads core again; nobody shows it now.
    await waitFor(() => expect(qc.getQueryState(qk.settings)?.isInvalidated).toBe(true));
    await pause(20);
    expect(answers).toHaveLength(1);
    expect(qc.getQueryState(qk.settings)?.fetchStatus).toBe("idle");
    // Nothing in flight: only marked stale, nothing read (nobody shows it).
    applyEvent(qc, capturedEvent("lanca_served"));
    await pause(20);
    expect(answers).toHaveLength(1);
    expect(qc.getQueryState(qk.settings)?.isInvalidated).toBe(true);
  });
});
