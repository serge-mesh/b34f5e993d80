// Devices' MACs, alerts of several edges and lookup blocks, as core sends them.
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { SEEN_AT_ADDRESS_TEXT, newClientOf } from "@/features/devices/mac";
import type { SeenDevice } from "@/api/types";

const T = { timeout: 8000 };

describe("devices' MACs, alerts of several edges, lookup blocks", () => {
  const devices = (W5["/devices"] as { items: SeenDevice[] }).items;
  const byAddress = devices.find((d) => d.key === "192.0.2.11")!;

  it("shows an address-keyed device's MAC as seen at its address, without speaking for the device", async () => {
    // Core c58ba80: `mac` null, `macs` the MAC logged at its address (maybe another device's).
    expect(byAddress.mac).toBeNull();
    expect(byAddress.macs).toEqual(["02:aa:bb:cc:dd:02"]);
    mockApi();
    renderApp("/clients");
    const table = await screen.findByRole("table", { name: "Seen devices" }, T);
    const row = within(table).getByRole("link", { name: "192.0.2.11" }).closest("tr")!;
    expect(within(row).getByText("02:aa:bb:cc:dd:02")).toBeInTheDocument();
    expect(within(row).getByText("seen at its address")).toBeInTheDocument();
    // A locally administered MAC, but not this device's own: no private-MAC mark here.
    expect(within(row).queryByText("private MAC")).toBeNull();
    const own = within(table).getByRole("link", { name: "02:aa:bb:cc:dd:02" }).closest("tr")!;
    expect(within(own).getByText("private MAC")).toBeInTheDocument();
    expect(within(own).queryByText("seen at its address")).toBeNull();
  });

  it("adds a device as a client by its own MAC, else by its addresses, never by a MAC seen at its address (unit)", () => {
    expect(SEEN_AT_ADDRESS_TEXT).toMatch(/another device's/);
    expect(newClientOf(byAddress)).toEqual({ name: "", macs: [], source_ips: ["192.0.2.11"] });
    const mac = devices.find((d) => d.key === "02:aa:bb:cc:dd:02")!;
    expect(newClientOf(mac)).toEqual({ name: "", macs: ["02:aa:bb:cc:dd:02"], source_ips: [] });
    // A device keyed by a name no client entry has now (core 07acc1c: no MAC, nothing inferred):
    // offered under that name, by its addresses.
    const laptop = devices.find((d) => d.key === "laptop")!;
    expect([laptop.mac, laptop.macs, laptop.client]).toEqual([null, [], null]);
    expect(newClientOf(laptop)).toEqual({ name: "laptop", macs: [], source_ips: ["192.0.2.12"] });
    // A MAC key as the edge logged it (upper case): core's `mac` is its lower-case form.
    expect(newClientOf({ ...mac, key: "02:AA:BB:CC:DD:02" })).toEqual({ name: "", macs: ["02:aa:bb:cc:dd:02"], source_ips: [] });
  });

});
