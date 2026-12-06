import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { DEMO_SECRETS } from "./system";
import { seed } from "./seed";

function demo() {
  const state = seed({ ...wave5, ...core });
  return (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
}

function summary(name: string, hasValue: boolean) {
  return { name, has_value: hasValue, reference: `\${secret:${name}}`, source: "local", writable: true, edges: [] };
}

describe("the demo Secrets endpoint", () => {
  it("lists metadata for seeded, created and replaced secrets and removes deleted ones", () => {
    const request = demo();
    // Enough secrets for the picker's many-secrets case, one without a value.
    const seeded = DEMO_SECRETS.map((name) => summary(name, name !== "quad9_key"));
    expect(seeded.length).toBeGreaterThanOrEqual(50);
    expect(request("GET", "/secrets").body).toMatchObject({ items: seeded });
    request("PUT", "/secrets/example_key", { value: "first" });
    request("PUT", "/secrets/example_key", { value: "replacement" });
    expect(request("GET", "/secrets").body).toMatchObject({ items: [...seeded, summary("example_key", true)] });
    expect(request("DELETE", "/secrets/github_token").status).toBe(409);
    request("DELETE", "/secrets/example_key");
    expect(request("GET", "/secrets").body).toMatchObject({ items: seeded });
  });

  it("shows no recovery, and refuses a backup and a recovery it can't make", () => {
    const request = demo();
    expect(request("GET", "/instance/recovery")).toMatchObject({ status: 200, body: { current: null, recent: [], restarting: false } });
    expect(request("GET", "/instance/backup").status).toBe(403);
    expect(request("POST", "/instance/recovery", "a backup").status).toBe(403);
  });
});

describe("the demo Queues endpoints", () => {
  it("lists queues and returns the same window and counts when opening a queue", () => {
    const state = seed({ ...wave5, ...core });
    const get = (path: string, window?: string) => handle(state, "GET", path, new URLSearchParams(window ? { window } : {}), undefined, state.startedAt);
    for (const [window, seconds] of [["1h", 3600], ["6h", 21600], ["24h", 86400], ["72h", 259200]] as const) {
      const list = get("/queues", window);
      expect(list.status).toBe(200);
      expect(list.body).toEqual(expect.arrayContaining([expect.objectContaining({ id: "lookup" }), expect.objectContaining({ id: "heavy" })]));
      for (const row of list.body as { id: string }[]) {
        const detail = get(`/queues/${row.id}`, window);
        expect(detail.status).toBe(200);
        expect(detail.body).toMatchObject({ ...row, dropped: { window_s: seconds } });
      }
    }
    const jobs = get("/jobs", "24h").body as { heavy_running: string };
    const { heavy } = get("/queues/heavy", "24h").body as { heavy: { running: { kind: string; target: string } } };
    expect(jobs.heavy_running).toBe(`${heavy.running.kind}:${heavy.running.target}`);
    expect(get(`/queues/${heavy.running.kind}`, "24h").body).toMatchObject({ heavy });
    expect(get("/queues").body).toEqual(get("/queues", "24h").body);
    expect(get("/queues/lookup").body).toMatchObject({ heavy: null, retries: 0, wait_ms: null, dropped: { window_s: 86400 } });
    expect(get("/queues/bundle_build").body).toMatchObject({ status: { state: "idle" }, heavy: { running: null, waiting: [] } });
    expect(get("/queues/heavy", "2h").status).toBe(400);
    expect(get("/queues/unregistered", "2h").status).toBe(404);
    expect(get("/queues/unregistered", "24h").status).toBe(404);
    expect(get("/queues", "2h").status).toBe(400);
  });
});
