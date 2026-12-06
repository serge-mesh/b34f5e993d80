// The LAN CA page: what a zones change does to this browser, said and prepared before it is made
// (core re-issues its own web certificate from the new root at once), the new root fetched and
// held when the change is made, and the names in use the new zones would leave out. The rotation
// itself is in rotation.test.tsx (what is sent, lost answers, roots replaced elsewhere),
// refusals.test.tsx (core's refusals and its clock) and events.test.tsx (the edges' progress).
import { createHash, webcrypto } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { capturedSettings } from "@/test/core-w5";
import { captureDownloads } from "@/test/downloads";
import type { SettingsView } from "@/api/types";
import { browserEffect, pemFingerprint, recoverySteps, rotationSteps, uncoveredNames, wayBackText, webCertificate } from "./rotation";
import { FRESH, ROTATING, T, lancaEvent, socket, withWeb, type Rec } from "./testing";

/** A certificate as PEM (its bytes needn't parse: the page takes the fingerprint of what the PEM holds). */
const DER = Buffer.from("a root certificate, for the test's purposes");
const PEM = `-----BEGIN CERTIFICATE-----\n${DER.toString("base64")}\n-----END CERTIFICATE-----\n`;
const PEM_FINGERPRINT = `SHA256:${createHash("sha256").update(DER).digest("hex")}`;

/** Core after the change: the captured rotating view, its root the one `PEM` is. */
const rotatedTo = (web: Rec = {}): SettingsView => withWeb({ ...ROTATING, lanca: { ...ROTATING.lanca, fingerprint: PEM_FINGERPRINT } }, web);

/** A core that rotates on PUT and serves its root as PEM (`pem`: what `/lanca/ca.pem` answers; null for no answer). */
function rotatingCore({ web = {}, pem = PEM }: { web?: Rec; pem?: string | null } = {}) {
  let state: SettingsView = withWeb(FRESH, web);
  const served = { pem };
  const api = mockApi([
    { method: "GET", path: "/settings", pure: true, body: () => state },
    {
      method: "PUT",
      path: "/settings",
      refuses: true,
      body: () => {
        state = rotatedTo(web);
        return state;
      },
    },
    { method: "GET", path: "/lanca/ca.pem", body: () => served.pem ?? "" },
  ]);
  return { ...api, served };
}

/** Adds `lan.example` and confirms the change. */
async function rotate(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText("Zones", undefined, T), "lan.example{Enter}");
  await user.click(screen.getByRole("button", { name: /Change zones/ }));
  await user.click(await screen.findByRole("button", { name: "Make a new root" }, T));
}

describe("what a zones change does to this browser, by core's web certificate", () => {
  it("only a web certificate from the LAN CA changes with the root (web.tls managed, core's default)", () => {
    expect(webCertificate(undefined)).toBe("managed");
    expect(webCertificate({ tls: null })).toBe("managed");
    expect(browserEffect(FRESH.settings.web).affected).toBe(true);
    expect(browserEffect(FRESH.settings.web).text).toMatch(/stops trusting core on its next connection/);
    expect(browserEffect({ tls: "file" })).toMatchObject({ affected: false });
    expect(browserEffect({ tls: "file" }).text).toMatch(/keeps working/);
    expect(browserEffect({ tls: "off" })).toMatchObject({ affected: false });
  });

  it("the new root can't be installed beforehand, and the steps say so instead of promising a download", () => {
    const steps = rotationSteps(FRESH.settings.web).join(" ");
    expect(steps).toMatch(/can't be installed beforehand, since core makes it with this change/);
    expect(steps).toMatch(/this page fetches it the moment core answers and keeps it/);
    expect(steps).not.toMatch(/download it on this page/);
  });

  it("the ways back in: the certificate warning, the plain-HTTP port when set, the file on core's host", () => {
    const none = recoverySteps(FRESH.settings.web, "/lanca/ca.crt").map(wayBackText);
    expect(none).toHaveLength(3);
    expect(none[0]).toMatch(/accept the browser's certificate warning once/);
    expect(none[0]).toMatch(/no HSTS header/);
    expect(none[1]).toMatch(/plain-HTTP port is not set \(web\.http_port\)/);
    expect(none[2]).toMatch(/lanca\/ca\.crt in core's data directory/);
    const set = recoverySteps({ tls: "managed", http_port: 8080 }, "/lanca/ca.crt");
    expect(set[1]!.link).toEqual({ href: `http://${window.location.hostname}:8080/lanca/ca.crt`, label: "plain-HTTP port 8080" });
    // Not affected: nothing to recover from.
    expect(recoverySteps({ tls: "file" }, "/lanca/ca.crt")).toEqual([]);
    expect(recoverySteps({ tls: "off", http_port: 8080 }, "/lanca/ca.crt")).toEqual([]);
  });

  it("the page states the effect and the ways back before anything is confirmed, and again in the confirmation", async () => {
    const user = userEvent.setup();
    const { calls } = rotatingCore({ web: { http_port: 8080 } });
    renderApp("/lan-ca");
    const note = await screen.findByTestId("lanca-browser", undefined, T);
    expect(note).toHaveTextContent("If this browser loses this page");
    expect(note).toHaveTextContent(/web\.tls is managed/);
    const ways = within(note).getByRole("list", { name: "Ways back in" });
    expect(within(ways).getAllByRole("listitem")).toHaveLength(3);
    expect(within(ways).getByRole("link", { name: "plain-HTTP port 8080" })).toHaveAttribute("href", `http://${window.location.hostname}:8080/lanca/ca.crt`);
    await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", { name: "Make a new LAN CA root?" }, T);
    expect(dialog).toHaveTextContent(/can't be installed beforehand/);
    expect(within(within(dialog).getByRole("list", { name: "Ways back in after the change" })).getAllByRole("listitem")).toHaveLength(3);
    // The keyboard starts on Cancel, not on the button that makes the root.
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(mutations(calls)).toHaveLength(0);
  });

  it("with certificate files or no TLS it says this browser is not affected, and lists no way back", async () => {
    mockApi([{ method: "GET", path: "/settings", body: withWeb(FRESH, { tls: "file", cert_file: "/etc/picket/web.crt", key_file: "/etc/picket/web.key" }) }]);
    const app = renderApp("/lan-ca");
    const note = await screen.findByTestId("lanca-browser", undefined, T);
    expect(note).toHaveTextContent("This browser is not affected");
    expect(note).toHaveTextContent(/web\.tls is file/);
    expect(within(note).queryByRole("list")).toBeNull();
    expect(within(screen.getByRole("region", { name: "Device trust" })).getByText(/browsers don't need the root to open Picket/)).toBeInTheDocument();
    app.unmount();
    mockApi([{ method: "GET", path: "/settings", body: withWeb(FRESH, { tls: "off" }) }]);
    renderApp("/lan-ca");
    expect(await screen.findByTestId("lanca-browser", undefined, T)).toHaveTextContent(/without TLS \(web\.tls is off\)/);
  });
});

describe("what a rotation does to this browser and the devices", () => {
  it("says this browser loses the page on its next connection, and that devices fail as soon as their edge re-issues", () => {
    const steps = rotationSteps(FRESH.settings.web).join(" ");
    expect(FRESH.settings.web?.tls).toBe("managed");
    expect(steps).toMatch(/this browser/);
    expect(steps).toMatch(/next connection/);
    expect(steps).toMatch(/as soon as/);
    expect(steps).not.toMatch(/until then/i);
    expect(rotationSteps(withWeb(FRESH, { http_port: 8080 }).settings.web).join(" ")).toMatch(/plain-HTTP port 8080/);
    expect(rotationSteps(FRESH.settings.web).join(" ")).not.toMatch(/plain-HTTP/);
    // Core's web certificate from a file, or plain HTTP: this page isn't affected.
    expect(rotationSteps(withWeb(FRESH, { tls: "file" }).settings.web).join(" ")).not.toMatch(/this browser loses/);
    expect(rotationSteps(withWeb(FRESH, { tls: "off" }).settings.web).join(" ")).not.toMatch(/this browser loses/);
    // Left out, web.tls is managed (core's default).
    expect(rotationSteps(undefined).join(" ")).toMatch(/this browser loses this page on its next connection/);
    expect(rotationSteps({ http_port: null }).join(" ")).toMatch(/this browser loses/);
  });

  it("the confirmation and the warning list the steps for core's own web settings", async () => {
    const user = userEvent.setup();
    const start = withWeb(FRESH, { http_port: 8080 });
    mockApi([{ method: "GET", path: "/settings", body: start }]);
    renderApp("/lan-ca");
    const warning = await screen.findByRole("list", { name: "What a zones change does" }, T);
    for (const t of rotationSteps(start.settings.web)) expect(within(warning).getByText(t)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Zones"), "lan.example{Enter}");
    await user.click(screen.getByRole("button", { name: /Change zones/ }));
    const dialog = await screen.findByRole("alertdialog", undefined, T);
    expect(dialog).toHaveTextContent(/this browser loses this page on its next connection/);
  });

  it("the done alert says to install the root on this browser now, with the plain-HTTP link when set", async () => {
    const user = userEvent.setup();
    let state: SettingsView = withWeb(FRESH, { http_port: 8080 });
    mockApi([
      { method: "GET", path: "/settings", pure: true, body: () => state },
      {
        method: "PUT",
        path: "/settings",
        refuses: true,
        body: () => {
          state = withWeb(ROTATING, { http_port: 8080 });
          return state;
        },
      },
    ]);
    renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(/trust it on every device/);
    expect(done).toHaveTextContent(/this browser now/);
    expect(done).toHaveTextContent(/as soon as its edge re-issues/);
    expect(within(done).getByRole("link", { name: /plain-HTTP port 8080/ })).toHaveAttribute("href", `http://${window.location.hostname}:8080${ROTATING.lanca.download}`);
  });
});

describe("the new root, fetched and held when the change is made", () => {
  it("computes a root's fingerprint as core writes it; none without a certificate", async () => {
    vi.stubGlobal("crypto", webcrypto);
    expect(await pemFingerprint(PEM)).toBe(PEM_FINGERPRINT);
    expect(await pemFingerprint("not a certificate")).toBeNull();
    vi.stubGlobal("crypto", {});
    expect(await pemFingerprint(PEM)).toBeNull();
  });

  it("fetches the root at once, checks it against the fingerprint core reported, and offers it to save or copy; the result takes the focus", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const saved = captureDownloads();
    const { calls } = rotatingCore();
    renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    expect(done).toHaveTextContent(PEM_FINGERPRINT);
    expect(done).toHaveTextContent(`replacing root ${FRESH.lanca.fingerprint}`);
    await waitFor(() => expect(done).toHaveFocus(), T);
    const root = within(done).getByTestId("lanca-new-root");
    await waitFor(() => expect(root).toHaveTextContent("This page holds the new root's certificate. Its fingerprint is the one core reported."), T);
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(1);
    // The ways back are with it, for when it is too late to read them elsewhere.
    expect(within(within(done).getByRole("list", { name: "Ways back in after the change" })).getAllByRole("listitem")).toHaveLength(3);
    await user.click(within(root).getByRole("button", { name: /Copy the new root/ }));
    expect(await within(root).findByText("Copied.", undefined, T)).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(PEM);
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    expect(saved).toHaveLength(1);
    expect(saved[0]!.name).toBe("picket-lan-ca.pem");
    expect(await saved[0]!.blob.text()).toBe(PEM);
    // Still there afterwards: the outcome doesn't go away by itself.
    expect(screen.getByTestId("lanca-rotated")).toBeInTheDocument();
    expect(root).toHaveTextContent(/You have the root: install it/);
  });

  it("asks before leaving until the root is saved or copied", async () => {
    const user = userEvent.setup();
    captureDownloads();
    rotatingCore();
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await within(root).findByRole("button", { name: /Save the new root/ }, T);
    await user.click(screen.getByRole("link", { name: "Edges" }));
    const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
    expect(ask).toHaveTextContent(/may not open Picket again until it trusts that root/);
    await user.click(within(ask).getByRole("button", { name: "Stay on this page" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(router.state.location.pathname).toBe("/lan-ca");
    await user.click(within(root).getByRole("button", { name: /Save the new root/ }));
    await user.click(screen.getByRole("link", { name: "Edges" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges"), T);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("says when the root could not be fetched, fetches it again on request, and still asks before leaving", async () => {
    const user = userEvent.setup();
    const { calls, served } = rotatingCore({ pem: null });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    await waitFor(() => expect(root).toHaveTextContent(/The new root could not be fetched \(the answer holds no certificate\)/), T);
    await user.click(screen.getByRole("link", { name: "Edges" }));
    const ask = await screen.findByRole("alertdialog", { name: "Leave without the new root?" }, T);
    expect(ask).toHaveTextContent(/It isn't held on this page yet/);
    await user.click(within(ask).getByRole("button", { name: "Stay on this page" }));
    expect(router.state.location.pathname).toBe("/lan-ca");
    served.pem = PEM;
    await user.click(within(root).getByRole("button", { name: "Fetch it again" }));
    await within(root).findByRole("button", { name: /Save the new root/ }, T);
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(2);
  });

  it("warns when the certificate fetched is not the root core reported", async () => {
    vi.stubGlobal("crypto", webcrypto);
    const user = userEvent.setup();
    const other = Buffer.from("another root");
    rotatingCore({ pem: `-----BEGIN CERTIFICATE-----\n${other.toString("base64")}\n-----END CERTIFICATE-----\n` });
    renderApp("/lan-ca");
    await rotate(user);
    const root = within(await screen.findByTestId("lanca-rotated", undefined, T)).getByTestId("lanca-new-root");
    const warning = await within(root).findByRole("alert", undefined, T);
    expect(warning).toHaveTextContent(`SHA256:${createHash("sha256").update(other).digest("hex")}`);
    expect(warning).toHaveTextContent(/not the one above: the root may have changed again/);
    expect(root).not.toHaveTextContent("Its fingerprint is the one core reported.");
  });

  it("with certificate files, the root is offered for the devices and leaving asks nothing", async () => {
    const user = userEvent.setup();
    rotatingCore({ web: { tls: "file", cert_file: "/etc/picket/web.crt", key_file: "/etc/picket/web.key" } });
    const { router } = renderApp("/lan-ca");
    await rotate(user);
    const done = await screen.findByTestId("lanca-rotated", undefined, T);
    await within(done).findByRole("button", { name: /Save the new root/ }, T);
    expect(done).not.toHaveTextContent(/on this browser now/);
    expect(within(done).queryByRole("list", { name: "Ways back in after the change" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "Edges" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges"), T);
  });

  it("a root replaced by a change made elsewhere is fetched and held too", async () => {
    let state: SettingsView = FRESH;
    const { calls } = mockApi([
      { method: "GET", path: "/settings", body: () => state },
      { method: "GET", path: "/lanca/ca.pem", body: PEM },
    ]);
    renderApp("/lan-ca");
    await screen.findByRole("region", { name: "Current root" }, T);
    expect(screen.queryByTestId("lanca-replaced")).toBeNull();
    expect(calls.filter((c) => c.path === "/lanca/ca.pem")).toHaveLength(0);
    state = capturedSettings("/settings (rotated)");
    act(() => socket().open());
    act(() => socket().emit(lancaEvent("rotated")));
    const replaced = await screen.findByTestId("lanca-replaced", undefined, T);
    expect(replaced).toHaveTextContent(/The LAN CA has a new root since this page opened/);
    expect(replaced).toHaveTextContent(state.lanca.fingerprint);
    await within(replaced).findByRole("button", { name: /Save the new root/ }, T);
    expect(screen.queryByTestId("lanca-rotated")).toBeNull();
  });
});

describe("names in use the new zones would not cover", () => {
  it("finds listeners' LAN CA names and core's own names, and says when this page is open under one", () => {
    const listeners = [
      { id: "lan-dot", tls: { managed: "dns.home.arpa" } },
      { id: "lan-doh", tls: { managed: "doh.lan.example" } },
      { id: "plain", tls: null },
    ];
    expect(uncoveredNames(["home.arpa", "lan.example"], { names: ["picket.home.arpa"] }, listeners, "picket.home.arpa")).toEqual([]);
    expect(uncoveredNames(["LAN.example."], { names: ["picket.home.arpa", "picket.lan.example"] }, listeners, "Picket.Home.Arpa")).toEqual([
      { name: "dns.home.arpa", use: "listener", listener: "lan-dot", here: false },
      { name: "picket.home.arpa", use: "web", here: true },
    ]);
    // The listeners not known: core's own names are still checked.
    expect(uncoveredNames(["lan.example"], { names: ["picket.home.arpa"] }, undefined, "192.168.1.2")).toEqual([{ name: "picket.home.arpa", use: "web", here: false }]);
  });

  it("lists them with where to rename each, and offers no change core would refuse", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "GET", path: "/settings", body: withWeb(FRESH, { names: ["picket.home.arpa"] }) }]);
    renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await waitFor(() => expect(screen.getByRole("button", { name: /Change zones/ })).toBeEnabled(), T);
    expect(screen.queryByTestId("lanca-uncovered")).toBeNull();
    // Without home.arpa, the names under it have no zone.
    await user.click(within(zones.parentElement!).getByRole("button", { name: /home\.arpa/ }));
    const uncovered = await screen.findByTestId("lanca-uncovered", undefined, T);
    const names = within(within(uncovered).getByRole("list", { name: "Names to move first" })).getAllByRole("listitem");
    expect(names).toHaveLength(2);
    expect(names[0]).toHaveTextContent("dns.home.arpa: the LAN CA name of listener doh-lan.");
    expect(within(names[0]!).getByRole("link", { name: "doh-lan" })).toHaveAttribute("href", "/listeners/doh-lan");
    expect(names[1]).toHaveTextContent("picket.home.arpa: one of core's own names");
    expect(within(names[1]!).getByRole("link", { name: "Settings, Web and access" })).toHaveAttribute("href", "/settings?tab=web");
    expect(uncovered).toHaveTextContent(/add the new zone next to the old one, rename, then remove the old zone/);
    const button = screen.getByRole("button", { name: /Change zones/ });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription("Rename the names listed above first.");
    expect(mutations(calls)).toHaveLength(0);
  });
});

describe("the page", () => {
  it("shows the edges' certificates apart from what devices trust, and says device trust is not known", async () => {
    mockApi([{ method: "GET", path: "/settings", body: ROTATING }]);
    renderApp("/lan-ca");
    const edges = await screen.findByRole("region", { name: "Edge certificates" }, T);
    expect(within(edges).getByRole("table", { name: "Listener certificates, by edge" })).toBeInTheDocument();
    expect(edges).toHaveTextContent(/whether a device trusts the root is not part of it/);
    // Nothing there holds a change up, and a listener that stays behind has an alert of its own.
    expect(edges).toHaveTextContent("Nothing here holds up a zones change.");
    expect(within(edges).getByRole("link", { name: /isn't from the current LAN CA root/ })).toHaveAttribute("href", expect.stringContaining("kind=lanca_listener_other_root"));
    const trust = screen.getByRole("region", { name: "Device trust" });
    expect(trust).toHaveTextContent(/Picket can't see which devices trust the root: that is not known here/);
    expect(await within(trust).findByRole("link", { name: "dns.home.arpa" }, T)).toHaveAttribute("href", "/listeners/doh-lan");
    expect(within(trust).queryByRole("table")).toBeNull();
    // The fingerprint is whole, to compare character by character.
    expect(within(screen.getByRole("region", { name: "Current root" })).getByText(ROTATING.lanca.fingerprint)).toBeInTheDocument();
  });

  it("says so when no listener has a LAN CA certificate, without a table", async () => {
    mockApi([{ method: "GET", path: "/settings", body: { ...FRESH, lanca: { ...FRESH.lanca, listeners: [] } } }]);
    renderApp("/lan-ca");
    const edges = await screen.findByRole("region", { name: "Edge certificates" }, T);
    expect(edges).toHaveTextContent("No listener with a LAN CA certificate is assigned to an edge");
    expect(within(edges).queryByRole("table")).toBeNull();
  });

  it("a zones draft asks before the page is left; Keep editing keeps it", async () => {
    // (Was: the LAN CA tab of Settings kept its draft while another settings tab showed.)
    const user = userEvent.setup();
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    const { router } = renderApp("/lan-ca");
    const zones = await screen.findByLabelText("Zones", undefined, T);
    await user.type(zones, "lan.example{Enter}");
    await user.click(screen.getByRole("link", { name: "Edges" }));
    const ask = await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T);
    await user.click(within(ask).getByRole("button", { name: "Keep editing" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull(), T);
    expect(router.state.location.pathname).toBe("/lan-ca");
    expect(within(zones.parentElement!).getByText("lan.example")).toBeVisible();
    // Undone, nothing is asked.
    await user.click(screen.getByRole("button", { name: "Undo" }));
    await user.click(screen.getByRole("link", { name: "Edges" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/edges"), T);
  });

  it("links the Identity tab's LAN CA to it", async () => {
    mockApi();
    renderApp("/settings?tab=identity");
    // The sidebar has the page too: the link in the tab's text.
    const tab = await screen.findByRole("tabpanel", { name: "Identity" }, T);
    expect(await within(tab).findByRole("link", { name: "LAN CA" }, T)).toHaveAttribute("href", "/lan-ca");
  });

  it("its old address under Settings leads to the page", async () => {
    mockApi([{ method: "GET", path: "/settings", body: FRESH }]);
    const { router } = renderApp("/settings?tab=lanca");
    await screen.findByRole("region", { name: "Current root" }, T);
    expect(router.state.location.pathname).toBe("/lan-ca");
  });

  it("is in the sidebar under Network, and the listener form's LAN CA link leads to it", async () => {
    mockApi();
    renderApp("/new/listener");
    const links = await screen.findAllByRole("link", { name: "LAN CA" }, T);
    expect(links.length).toBeGreaterThan(0);
    for (const l of links) expect(l).toHaveAttribute("href", "/lan-ca");
  });
});
