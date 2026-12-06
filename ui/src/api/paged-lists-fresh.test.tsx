// Every paged list reads again from its first page when an event says it changed.
import { describe, expect, it } from "vitest";

describe("every paged list reads again from its first page", () => {
  it("each Load more is held while any read of its list is out, not only its own next page", async () => {
    // A next page sent while an event's refresh is out replaces that refresh, and what the event
    // brought never comes (api/events.ts invalidateFresh); the evidence test above shows it.
    const sources = import.meta.glob<string>(["./*.tsx", "../features/**/*.tsx", "!./*.test.tsx", "!../features/**/*.test.tsx"], { query: "?raw", import: "default", eager: true });
    const buttons: string[] = [];
    for (const [f, src] of Object.entries(sources)) {
      for (const m of src.matchAll(/onClick=\{\(\) => void (\w+)\.fetchNextPage\(\)\} disabled=\{([^}]*)\}/g)) buttons.push(`${f}: ${m[1]} ${m[2]}`);
      // A rebuilt page hands its list's next page to the collection table (`more`), whose button is held while `loading`.
      for (const m of src.matchAll(/loading: (\w+)\.(\w+), onMore: \(\) => void (\w+)\.fetchNextPage\(\)/g)) buttons.push(`${f}: ${m[1]} ${m[1]}.${m[2]}`);
      const all = src.match(/fetchNextPage\(\)[},]/g)?.length ?? 0;
      const guarded =
        [...src.matchAll(/void (\w+)\.fetchNextPage\(\)\} disabled=\{\1\.isFetching\}/g)].length + [...src.matchAll(/loading: (\w+)\.isFetching, onMore: \(\) => void \1\.fetchNextPage\(\),/g)].length;
      expect(guarded, `${f}: every Load more held while its list is read`).toBe(all);
    }
    expect(buttons.length).toBeGreaterThanOrEqual(12);
  });
});
