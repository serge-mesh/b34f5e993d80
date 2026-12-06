// Devices' MACs as core currently knows them (nothing inferred).
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import type { SeenDevice } from "@/api/types";

describe("devices' MACs as core currently knows them", () => {
  const devices = (W5["/devices"] as { items: SeenDevice[] }).items;

  it("captured: a device keyed by a client name no entry has, or whose entry lists no MACs, has no MAC", () => {
    const laptop = devices.find((d) => d.key === "laptop")!;
    const phone = devices.find((d) => d.key === "phone")!;
    expect([laptop.mac, laptop.macs, laptop.client]).toEqual([null, [], null]);
    expect([phone.mac, phone.macs, phone.client]).toEqual([null, [], "phone"]);
    const tablet = devices.find((d) => d.key === "tablet")!;
    expect([tablet.mac, tablet.macs]).toEqual(["02:11:22:33:44:55", ["02:11:22:33:44:55"]]);
  });
});
