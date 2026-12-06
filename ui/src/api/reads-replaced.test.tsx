// A reconnect or a recovery replaces reads still in flight, first reads included.
import { describe, expect, it, vi } from "vitest";
import { waitFor } from "@testing-library/react";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { applyEvent, invalidateAll, resync } from "@/api/events";
import { downloadCap, qk } from "@/api/queries";
import { DEFAULT_DOWNLOAD_MIB } from "@/lib/import-file";

/** A response the test holds back and sends when it chooses. */
function held<V>() {
  let send!: (v: V) => void;
  const promise = new Promise<V>((resolve) => {
    send = resolve;
  });
  return { promise, send };
}

// ---------------------------------------------------------------------------------------------
// G2

describe("a reconnect or a recovery replaces reads still in flight, first reads included", () => {
  it("reads again when a first read is still out (no cached data): the old answer never lands", async () => {
    // Codex's probe (target-final2-codex/ui-probes.test.ts).
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
    const before = held<string>();
    let reads = 0;
    const observer = new QueryObserver(qc, { queryKey: ["edges"], queryFn: () => (++reads === 1 ? before.promise : Promise.resolve("restored")) });
    const unsub = observer.subscribe(() => undefined);
    expect(reads).toBe(1);
    resync(qc);
    before.send("pre-restore");
    await waitFor(() => expect(qc.getQueryData(["edges"])).toBe("restored"));
    await new Promise((r) => setTimeout(r, 30));
    expect(qc.getQueryData(["edges"])).toBe("restored");
    expect(reads).toBe(2);
    unsub();
    qc.clear();
  });

  it("does so on `lagged` too, and leaves a manual file's read alone (its editor checks its runs)", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
    const first = held<string>();
    const file = held<string>();
    let reads = 0;
    let fileReads = 0;
    const o1 = new QueryObserver(qc, { queryKey: ["alerts", {}], queryFn: () => (++reads === 1 ? first.promise : Promise.resolve("new")) });
    const o2 = new QueryObserver(qc, { queryKey: qk.manualFile("m"), queryFn: () => (++fileReads, file.promise) });
    const subs = [o1.subscribe(() => undefined), o2.subscribe(() => undefined)];
    applyEvent(qc, { type: "lagged", data: { missed: 2 } });
    first.send("old");
    file.send("the file");
    await waitFor(() => expect(qc.getQueryData(["alerts", {}])).toBe("new"));
    await waitFor(() => expect(qc.getQueryData(qk.manualFile("m"))).toBe("the file"));
    expect(fileReads).toBe(1);
    for (const s of subs) s();
    qc.clear();
  });

  it("whoever awaits a cancelled read gets the one that replaced it", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const before = held<string>();
    let reads = 0;
    const later = () => new Promise<string>((resolve) => setTimeout(() => resolve("restored"), 50));
    const observer = new QueryObserver(qc, { queryKey: ["edges"], queryFn: () => (++reads === 1 ? before.promise : later()) });
    const unsub = observer.subscribe(() => undefined);
    const awaited = observer.refetch();
    resync(qc);
    before.send("pre-restore");
    expect((await awaited).data).toBe("restored");
    unsub();
    qc.clear();
  });

  it("an import's read of the download cap gets the settings read after it, not core's default", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const before = held<Response>();
    let reads = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        reads++;
        if (reads === 1) return before.promise;
        return new Response(JSON.stringify({ settings: { feeds: { max_download_mib: 512 } } }), { headers: { "content-type": "application/json" } });
      }),
    );
    const cap = downloadCap(qc);
    await waitFor(() => expect(reads).toBe(1));
    invalidateAll(qc);
    before.send(new Response(JSON.stringify({ settings: { feeds: { max_download_mib: 64 } } }), { headers: { "content-type": "application/json" } }));
    expect(await cap).toEqual({ bytes: 512 * 1024 * 1024, fromSettings: true });
    expect(reads).toBe(2);
    // Settings core can't give are asked for once: core's default.
    const failing = vi.fn(async () => new Response(JSON.stringify({ error: { code: "unavailable", message: "core is busy" } }), { status: 503, headers: { "content-type": "application/json" } }));
    vi.stubGlobal("fetch", failing);
    expect(await downloadCap(new QueryClient())).toEqual({ bytes: DEFAULT_DOWNLOAD_MIB * 1024 * 1024, fromSettings: false });
    expect(failing).toHaveBeenCalledTimes(1);
  });

});
