// Keep my changes merges fields core checks together as one value.
import { describe, expect, it } from "vitest";
import { COUPLED_FIELDS, mergeKeepingMine } from "@/lib/merge";

describe("Keep my changes merges fields core checks together as one value", () => {
  it("never leaves a bundle Enforce moved in neither list", () => {
    const base = { name: "Kids", block: ["block-common"], trial_bundles: ["trial-x"], lookup_providers: [] };
    const mine = { ...base, name: "Kids 2", block: ["block-common", "ads"] };
    const theirs = { ...base, block: ["block-common", "trial-x"], trial_bundles: [] };
    const { value, replaced } = mergeKeepingMine(base, mine, theirs, COUPLED_FIELDS.profiles);
    expect(value).toEqual({ name: "Kids 2", block: ["block-common", "ads"], trial_bundles: ["trial-x"], lookup_providers: [] });
    expect(replaced).toEqual([["block", "trial_bundles", "lookup_providers"]]);
    // A change elsewhere to the group with none here is taken as it is.
    expect(mergeKeepingMine(base, { ...base, name: "Kids 2" }, theirs, COUPLED_FIELDS.profiles)).toEqual({ value: { ...theirs, name: "Kids 2" }, replaced: [] });
    expect(theirs.trial_bundles).toEqual([]);
  });

  it("never keeps a stale lanca.zones in settings: the zones aren't grouped with web.names (core c58ba80)", () => {
    // A zones change elsewhere is a rotation; a merged settings form takes it as it is, so a stale
    // value can never travel back (core needs lanca.rotate_from to rotate, and checks web.names
    // against the zones it has).
    const base = { web: { names: ["a.lan"], port: 443 }, lanca: { zones: ["lan"] } };
    const mine = { web: { names: ["a.lan", "b.lan"], port: 443 }, lanca: { zones: ["lan"] } };
    const theirs = { web: { names: ["a.lan"], port: 8443 }, lanca: { zones: ["home.arpa"] } };
    expect(COUPLED_FIELDS.settings).toEqual([]);
    const { value, replaced } = mergeKeepingMine(base, mine, theirs, COUPLED_FIELDS.settings);
    expect(value).toEqual({ web: { names: ["a.lan", "b.lan"], port: 8443 }, lanca: { zones: ["home.arpa"] } });
    expect(replaced).toEqual([]);
  });
});
