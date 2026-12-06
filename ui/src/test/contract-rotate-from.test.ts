// The contract models a LAN CA rotation's rotate_from.
import { describe, expect, it } from "vitest";
import { mockApi, reply, takeViolations } from "@/test/mock-api";
import { captured, capturedSettings } from "@/test/core-w5";
import { contractViolations, refusalViolations } from "@/test/contract";
import type { SettingsView } from "@/api/types";
type Rec = Record<string, unknown>;
const q = (s = "") => new URLSearchParams(s);

const FRESH = capturedSettings("/settings (fresh)");
const ROTATING = capturedSettings("/settings (rotating)");
const ROTATED = capturedSettings("/settings (rotated)");
const UNSYNCED = capturedSettings("/settings (clock not synchronised)");
const bodyOf = (key: string) => captured(key).body;

describe("the contract models rotate_from (unit)", () => {
  const listeners = { items: [{ id: "lan-dot", tls: { managed: "dns.home.arpa" } }] };
  const at = (s: SettingsView) => (p: string) => (p === "/settings" ? s : p === "/listeners" ? listeners : undefined);
  const put = (body: Rec, s: SettingsView) => contractViolations("PUT", "/settings", q(), body, at(s));
  const zones = (z: unknown, from?: unknown) => ({ lanca: from === undefined ? { zones: z } : { zones: z, rotate_from: from } });

  it("checks each captured answer's request as core did, in core's order", () => {
    const fp = FRESH.lanca.fingerprint;
    expect(captured("PUT /settings lanca.zones (rotation)").status).toBe(200);
    expect(put(zones(["home.arpa", "lan.example"], fp), FRESH)).toEqual([]);
    expect(captured("PUT /settings lanca.zones (no rotate_from)").status).toBe(422);
    expect(put(zones(["home.arpa", "lan.example"]), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones would replace the LAN CA root: send lanca\.rotate_from/)]);
    // Core takes a null rotate_from as none (core 07acc1c: the document types it string or null).
    expect(captured("PUT /settings lanca.zones (null rotate_from)").status).toBe(422);
    expect(put(zones(["home.arpa", "lan.example"], null), FRESH)).toEqual([expect.stringMatching(/422 .*send lanca\.rotate_from/)]);
    expect(put(zones(["home.arpa", "lan.example"], 7), FRESH)).toEqual([expect.stringMatching(/422 lanca\.rotate_from is the current LAN CA root's fingerprint/), expect.stringMatching(/rotate_from: is integer, not string/)]);
    expect(captured("PUT /settings lanca.zones (stale rotate_from)").status).toBe(409);
    expect(put(zones(["home.arpa", "lan.example"], "SHA256:" + "0".repeat(64)), FRESH)).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names SHA256:0+, but the LAN CA root is/)]);
    expect(captured("PUT /settings lanca.zones (replaced root)").status).toBe(409);
    expect(put(zones(["home.arpa", "lan.example", "other.example"], fp), ROTATING)).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names/)]);
    // A listener still on the root before holds nothing up (#160: core keeps no previous root).
    expect(put(zones(["home.arpa"], ROTATING.lanca.fingerprint), ROTATING)).toEqual([]);
    expect(captured("PUT /settings lanca.zones (clock not synchronised)").status).toBe(503);
    expect(put(zones(["home.arpa", "lan.example"], UNSYNCED.lanca.fingerprint), UNSYNCED)).toEqual([expect.stringMatching(/503 the wall clock isn't synchronised/)]);
    // The clock is checked whatever the listeners serve (lanca::rotation).
    const both = { ...ROTATING, lanca: { ...ROTATING.lanca, clock_synced: false } };
    expect(put(zones(["home.arpa"], ROTATING.lanca.fingerprint), both)).toEqual([expect.stringMatching(/^PUT \/settings: 503/)]);
    expect(captured("PUT /settings lanca.zones (orphans)").status).toBe(422);
    expect(put(zones(["lan.example"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones lan\.example would orphan names in use: dns\.home\.arpa \(listener lan-dot\)/)]);
    expect(put({ ...zones(["home.arpa", "lan.example"], fp), web: { names: ["core.other.example"] } }, FRESH)).toEqual([expect.stringMatching(/core\.other\.example \(web\.names\)/)]);
    expect(captured("PUT /settings lanca.zones (public suffix)").status).toBe(422);
    expect(put(zones(["com"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca zone "com" is a public suffix/)]);
    // Zones are checked before rotate_from: no rotate_from and a public suffix is the suffix's 422.
    expect(put(zones(["com"]), FRESH)).toEqual([expect.stringMatching(/public suffix/)]);
    expect(put(zones([], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca\.zones needs at least one zone/)]);
    expect(put(zones(["not a name"], fp), FRESH)).toEqual([expect.stringMatching(/422 lanca zone "not a name" is not a DNS name/)]);
  });

  it("passes the same zones (as sets) without rotate_from, and the dotted form; the body is core's SettingsPatch", () => {
    expect(put(zones(["LAN.example.", "home.arpa"]), ROTATED)).toEqual([]);
    expect(put(zones(["home.arpa"], "SHA256:" + "0".repeat(64)), FRESH)).toEqual([]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"], "lanca.rotate_from": FRESH.lanca.fingerprint }, FRESH)).toEqual([]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"] }, FRESH)).toEqual([expect.stringMatching(/send lanca\.rotate_from/)]);
    expect(put({ "lanca.zones": ["home.arpa", "lan.example"], "lanca.rotate_from": "SHA256:x" }, FRESH)).toEqual([expect.stringMatching(/409/)]);
    // rotate_from alone changes nothing (core ignores it).
    expect(put({ lanca: { rotate_from: FRESH.lanca.fingerprint } }, FRESH)).toEqual([]);
  });

  it("the mock core flags an error core can't give, and reads a pure route's state for the rules", async () => {
    let state: SettingsView = ROTATING;
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      { method: "PUT", path: "/settings", body: () => bodyOf("PUT /settings lanca.zones (rotation)") },
      { method: "POST", path: "/lookup-providers/q9/test", refuses: true, body: () => reply(409, { error: { code: "busy", message: "x" } }) },
    ]);
    const send = (method: string, path: string, body: unknown) =>
      fetch(`/api/ui/v1${path}`, { method, headers: { "content-type": "application/json", "x-picket-ui": "1" }, body: JSON.stringify(body) });
    expect((await send("POST", "/lookup-providers/q9/test", {})).status).toBe(409);
    expect(takeViolations()).toEqual([expect.stringMatching(/POST \/lookup-providers\/\{id\}\/test: core's 409 has code conflict, not "busy"/)]);
    // The settings core has now come from the pure route: a rotation from another root is a 409.
    expect((await send("PUT", "/settings", zones(["home.arpa", "x.example"], FRESH.lanca.fingerprint))).status).toBe(422);
    expect(takeViolations()).toEqual([expect.stringMatching(/409 lanca_root_changed: lanca\.rotate_from names/)]);
    state = FRESH;
    expect((await send("PUT", "/settings", zones(["home.arpa", "lan.example"], FRESH.lanca.fingerprint))).status).toBe(200);
    expect(takeViolations()).toEqual([]);
  });

  it("models PUT settings' refusal codes: 409 lanca_root_changed or settings_changed, 422 invalid or validation, 503 unavailable", () => {
    const v = (status: number, code: string) => refusalViolations("PUT", "/settings", status, { error: { code, message: "" } });
    expect(v(409, "settings_changed")).toEqual([]);
    expect(v(409, "lanca_root_changed")).toEqual([]);
    // #160: a rotation is never refused for a previous root, so core has no 409 conflict here.
    expect(v(409, "conflict")).toEqual([expect.stringMatching(/409 has code lanca_root_changed or settings_changed/)]);
    expect(v(422, "invalid")).toEqual([]);
    expect(v(422, "validation")).toEqual([]);
    expect(v(503, "unavailable")).toEqual([]);
    expect(v(503, "busy")).toEqual([expect.stringMatching(/503 has code unavailable/)]);
    expect(v(409, "invalid")).toEqual([expect.stringMatching(/409 has code lanca_root_changed or settings_changed/)]);
    expect(v(404, "not_found")).toEqual([expect.stringMatching(/never answers 404/)]);
    for (const k of ["(no rotate_from)", "(null rotate_from)", "(stale rotate_from)", "(replaced root)", "(clock not synchronised)", "(orphans)", "(public suffix)"]) {
      const c = captured(`PUT /settings lanca.zones ${k}`);
      expect(refusalViolations("PUT", "/settings", c.status, c.body), k).toEqual([]);
    }
  });
});
