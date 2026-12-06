// The contract models core's events and answers: LAN CA, DNSSEC queue, coalesced alert and
// feed_run frames, and a recovery's answer.
import { describe, expect, it } from "vitest";
import { mockApi, reply, takeViolations } from "@/test/mock-api";
import { W5, captured, capturedSettings } from "@/test/core-w5";
import { alertFrame, feedRunFrame, truncatedAlertFrame, truncatedRunFrame } from "@/test/events";
import { answerViolations, contractViolations, eventViolations, refusalViolations } from "@/test/contract";
import type { SettingsView, UiEventFrame } from "@/api/types";
import { type FakeSocket } from "@/test/sockets";


const FRESH = capturedSettings("/settings (fresh)");
const ROTATING = capturedSettings("/settings (rotating)");
const bodyOf = (key: string) => captured(key).body;
const lancaEvents = W5.events.lanca as Extract<UiEventFrame, { type: "lanca" }>[];
const lancaEvent = (event: string) => lancaEvents.find((f) => f.data.event === event)!;

describe("the contract models core's events and answers (unit)", () => {
  it("a mock must answer the 409 code core gives for the request's state", async () => {
    const at = (s: SettingsView) => (p: string) => (p === "/settings" ? s : undefined);
    const body = { lanca: { zones: ["home.arpa", "x.example"], rotate_from: FRESH.lanca.fingerprint } };
    const predicted = contractViolations("PUT", "/settings", new URLSearchParams(), body, at(ROTATING));
    expect(predicted).toEqual([expect.stringMatching(/409 lanca_root_changed: /)]);
    // The settings' other 409 (a stale base_version, API-NEEDS A-50), in core's words.
    const moved = { error: { code: "settings_changed", message: "the settings changed since they were read (version 0000000000000000, now 1111111111111111); load them again and make the change on the current values. Nothing changed" } };
    const changed = bodyOf("PUT /settings lanca.zones (replaced root)");
    expect(refusalViolations("PUT", "/settings", 409, moved, predicted)).toEqual([expect.stringMatching(/answers this request 409 lanca_root_changed, not "settings_changed"/)]);
    expect(refusalViolations("PUT", "/settings", 409, changed, predicted)).toEqual([]);
    // A listener still on the old root holds nothing up (#160): the same change from the current root passes.
    expect(contractViolations("PUT", "/settings", new URLSearchParams(), { lanca: { zones: ["home.arpa"], rotate_from: ROTATING.lanca.fingerprint } }, at(ROTATING))).toEqual([]);
    // A plain save from a version that is no longer the settings' is `settings_changed`, and only that.
    const stale = contractViolations("PUT", "/settings", new URLSearchParams("base_version=0000000000000000"), { retention: { metrics: "5d" } }, at(ROTATING));
    expect(stale).toEqual([expect.stringMatching(/409 settings_changed: /)]);
    expect(refusalViolations("PUT", "/settings", 409, changed, stale)).toEqual([expect.stringMatching(/answers this request 409 settings_changed/)]);
    expect(refusalViolations("PUT", "/settings", 409, moved, stale)).toEqual([]);
    expect(contractViolations("PUT", "/settings", new URLSearchParams(`base_version=${ROTATING.version}`), { retention: { metrics: "5d" } }, at(ROTATING))).toEqual([]);
    expect(contractViolations("PUT", "/settings", new URLSearchParams(), { retention: { metrics: "5d" } }, at(ROTATING))).toEqual([]);
    // Through the mock core.
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => ROTATING },
      { method: "PUT", path: "/settings", refuses: true, body: () => reply(409, moved) },
    ]);
    await fetch("/api/ui/v1/settings", { method: "PUT", headers: { "content-type": "application/json", "x-picket-ui": "1" }, body: JSON.stringify(body) });
    expect(takeViolations()).toEqual([expect.stringMatching(/answers this request 409 lanca_root_changed/)]);
  });

  it("checks the event frames a test emits for the new and changed events, and a recovery's answer", () => {
    for (const t of ["lanca", "lanca_served", "dnssec_queued", "alert", "feed_run"]) for (const f of W5.events[t]!) expect(eventViolations(f), t).toEqual([]);
    const rotated = lancaEvent("rotated");
    const { previous: _drop, ...noPrevious } = rotated.data;
    expect(eventViolations({ ...rotated, data: noPrevious })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ ...rotated, data: { ...rotated.data, event: "rotate" } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "lanca_served", data: { edges: ["e"], reports: 1 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "dnssec_queued", data: { validation: "1", crosscheck: 0 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    // Core a3eb6d5's coalesced alert and feed_run: a frame of one alert or one run, as core sent them before, is refused.
    expect(eventViolations({ type: "alert", data: { id: 1, kind: "x", state: "open", count: 1 } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations({ type: "feed_run", data: { feed: "f", run: 1, kind: "download", status: "accepted", version: null, saved_at: null, source_run: null } })).toEqual([expect.stringMatching(/matches no variant/)]);
    expect(eventViolations(truncatedAlertFrame([{ id: 1 }, { id: 2, deleted: true }]))).toEqual([]);
    expect(eventViolations(truncatedRunFrame([{ feed: "f", run: 1 }]))).toEqual([]);
    expect(eventViolations(alertFrame([{ id: 1 }, { id: 2, deleted: true }]))).toEqual([]);
    expect(eventViolations(feedRunFrame([{ feed: "f", run: 1 }]))).toEqual([]);
    // Partial frames of other types stay the tests' own.
    expect(eventViolations({ type: "edge_status", data: { edge: "e1" } })).toEqual([]);
    // The fake socket notes a frame core wouldn't send.
    (globalThis.WebSocket as unknown as { prototype: FakeSocket }).prototype.emit.call({ onmessage: null }, { ...rotated, data: noPrevious });
    expect(takeViolations()).toEqual([expect.stringMatching(/event lanca: matches no variant/)]);
    const op = { id: "r-0123456789abcdef", phase: "validating", source: "upload", archive_bytes: 7, received_at: "2026-11-24T00:00:00Z", updated_at: "2026-11-24T00:00:00Z" };
    expect(answerViolations("POST", "/instance/recovery", 202, op)).toEqual([]);
    const { phase: _phase, ...noPhase } = op;
    expect(answerViolations("POST", "/instance/recovery", 202, noPhase)).toEqual([expect.stringMatching(/answer\.phase: required/)]);
    expect(answerViolations("POST", "/instance/recovery", 409, { error: { code: "busy", message: "" } })).toEqual([]);
  });
});
