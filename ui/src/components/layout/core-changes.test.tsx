// What the app shell says when the core it talks to changed under it: another release (a banner
// asking to reload), or another dataset after an instance recovery (decision record 0240: the
// page reads everything again, says so, and its changes carry the dataset it loaded with, which
// core refuses from then on).
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { feedRunFrame } from "@/test/events";
import { notePageDataset } from "@/api/dataset";
import { protectRequest } from "@/api/http";
import { page } from "@/lib/page";
import { socket, reconnect } from "@/test/sockets";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;
const gets = (calls: Call[], path: string) => calls.filter((c) => c.method === "GET" && c.path === path);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("a banner when core's version isn't the one the page loaded with", () => {
  const BANNER = /^Picket was updated \(0\.1\.0 → 0\.2\.0\)\. Reload to use the new version\.$/;
  /** The app with core's identity answering `version()`. */
  function withVersion(version: () => string) {
    const { calls, fixtures } = mockApi([{ method: "GET", path: "/identity", body: () => ({ ...(fixtures["/identity"] as Rec), version: version() }) }]);
    return calls;
  }

  it("shows it on a reconnect to an upgraded core, with Reload; never reloads by itself, and stays", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {});
    try {
      const user = userEvent.setup();
      let version = "0.1.0";
      const calls = withVersion(() => version);
      const { queryClient } = renderApp("/");
      await screen.findByText("core 0.1.0", undefined, T);
      act(() => socket().open());
      await waitFor(() => expect(gets(calls, "/identity")).toHaveLength(2), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      expect(screen.queryByText(BANNER)).toBeNull();
      // Core restarts upgraded: the socket closes and reconnects; the page reads the identity again.
      version = "0.2.0";
      await reconnect();
      const banner = (await screen.findByText(BANNER, undefined, T)).closest("[role=alert]") as HTMLElement;
      expect(banner).not.toBeNull();
      expect(reload).not.toHaveBeenCalled();
      // It stays: more events, another reconnect.
      act(() => socket().emit(feedRunFrame([{ feed: "manual-block", run: 70 }])));
      await reconnect();
      await pause(300);
      expect(screen.getByText(BANNER)).toBeInTheDocument();
      expect(reload).not.toHaveBeenCalled();
      await user.click(screen.getByRole("button", { name: "Reload" }));
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      reload.mockRestore();
    }
  });

  it("shows it on the first open when core changed after the page loaded", async () => {
    let version = "0.1.0";
    withVersion(() => version);
    renderApp("/");
    await screen.findByText("core 0.1.0", undefined, T);
    version = "0.2.0";
    act(() => socket().open());
    expect(await screen.findByText(BANNER, undefined, T)).toBeInTheDocument();
  });

  it("no banner after a reconnect to the same version", async () => {
    const calls = withVersion(() => "0.1.0");
    const { queryClient } = renderApp("/");
    await screen.findByText("core 0.1.0", undefined, T);
    act(() => socket().open());
    const n = gets(calls, "/identity").length;
    await reconnect();
    await waitFor(() => expect(gets(calls, "/identity").length).toBeGreaterThan(n), T);
    await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
    expect(screen.queryByText(/Picket was updated/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Reload" })).toBeNull();
  });
});

describe("a dataset another than the one the page read (an instance recovery)", () => {
  const BANNER = /This instance was recovered from a backup/;
  function withDataset(dataset: () => string) {
    const { calls, fixtures } = mockApi([{ method: "GET", path: "/identity", body: () => ({ ...(fixtures["/identity"] as Rec), dataset: dataset() }) }]);
    return calls;
  }

  it("on a reconnect to a recovered core: reads everything again and says so, with Reload, never by itself", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {});
    try {
      const user = userEvent.setup();
      let dataset = "d-aaaaaaaaaaaaaaaa";
      const calls = withDataset(() => dataset);
      const { queryClient } = renderApp("/");
      await screen.findByText("core 0.1.0", undefined, T);
      act(() => socket().open());
      await waitFor(() => expect(gets(calls, "/identity")).toHaveLength(2), T);
      await waitFor(() => expect(queryClient.isFetching()).toBe(0), T);
      expect(screen.queryByText(BANNER)).toBeNull();
      // Core restarts with the backup's data: the page sees the new dataset when it reconnects.
      dataset = "d-bbbbbbbbbbbbbbbb";
      const alerts = gets(calls, "/alerts").length;
      await reconnect();
      expect(await screen.findByText(BANNER, undefined, T)).toBeInTheDocument();
      await waitFor(() => expect(gets(calls, "/alerts").length).toBeGreaterThan(alerts), T);
      expect(reload).not.toHaveBeenCalled();
      await user.click(screen.getByRole("button", { name: "Reload" }));
      expect(reload).toHaveBeenCalledTimes(1);
    } finally {
      reload.mockRestore();
    }
  });

  it("keeps the page out of reach until it knows its dataset, and says why while core's identity can't be read", async () => {
    const user = userEvent.setup();
    let fail = true;
    const { fixtures } = mockApi([
      {
        method: "GET",
        path: "/identity",
        body: () => (fail ? reply(503, { error: { code: "unavailable", message: "core's identity can't be read now" } }) : fixtures["/identity"]),
      },
    ]);
    renderApp("/");
    expect(await screen.findByText("core's identity can't be read now", undefined, T)).toBeInTheDocument();
    // No draft can be started: the page reads, but takes no input.
    expect(document.getElementById("main")).toHaveAttribute("inert");
    fail = false;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(document.getElementById("main")).not.toHaveAttribute("inert"), T);
    expect(screen.queryByText("core's identity can't be read now")).toBeNull();
  });

  it("reads again what it read before core's identity answered, and takes input once that is read", async () => {
    const user = userEvent.setup();
    let fail = true;
    let release: (() => void) | null = null;
    const { calls, fixtures } = mockApi([
      {
        method: "GET",
        path: "/identity",
        body: () => (fail ? reply(503, { error: { code: "unavailable", message: "core's identity can't be read now" } }) : fixtures["/identity"]),
      },
      {
        method: "GET",
        path: "/secrets",
        // Once the identity answers, the read of the secrets is held until the test lets it go.
        body: () => (fail ? fixtures["/secrets"] : new Promise((r) => (release = () => r(fixtures["/secrets"])))),
      },
    ]);
    renderApp("/secrets");
    expect(await screen.findByText("core's identity can't be read now", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(gets(calls, "/secrets").length).toBeGreaterThan(0), T);
    const before = gets(calls, "/secrets").length;
    // Not one render takes input between the identity's answer and the read again.
    const main = document.getElementById("main")!;
    let tookInput = false;
    // An `inert` put back (its old value null) was removed in between, however the records batch.
    const watch = new MutationObserver((records) => (tookInput ||= !main.hasAttribute("inert") || records.some((r) => r.oldValue === null)));
    watch.observe(main, { attributes: true, attributeFilter: ["inert"], attributeOldValue: true });
    fail = false;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    // The secrets read before are read again, and the page waits for them.
    await waitFor(() => expect(gets(calls, "/secrets").length).toBeGreaterThan(before), T);
    expect(main).toHaveAttribute("inert");
    watch.disconnect();
    expect(tookInput).toBe(false);
    act(() => release?.());
    await waitFor(() => expect(document.getElementById("main")).not.toHaveAttribute("inert"), T);
  });

  it("takes no input while what it read before core's identity answered can't be read again, until Retry reads it", async () => {
    const user = userEvent.setup();
    let identityFails = true;
    let secretsFail = false;
    const { calls, fixtures } = mockApi([
      {
        method: "GET",
        path: "/identity",
        body: () => (identityFails ? reply(503, { error: { code: "unavailable", message: "core's identity can't be read now" } }) : fixtures["/identity"]),
      },
      {
        method: "GET",
        path: "/secrets",
        body: () => (secretsFail ? reply(503, { error: { code: "unavailable", message: "the secrets can't be read now" } }) : fixtures["/secrets"]),
      },
    ]);
    renderApp("/secrets");
    expect(await screen.findByText("core's identity can't be read now", undefined, T)).toBeInTheDocument();
    await waitFor(() => expect(gets(calls, "/secrets").length).toBeGreaterThan(0), T);
    identityFails = false;
    secretsFail = true;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/couldn't all be read again, so it takes no input yet/, undefined, T)).toBeInTheDocument();
    expect(document.getElementById("main")).toHaveAttribute("inert");
    secretsFail = false;
    const banner = screen.getAllByRole("button", { name: "Retry" }).find((b) => !document.getElementById("main")?.contains(b));
    await user.click(banner!);
    await waitFor(() => expect(document.getElementById("main")).not.toHaveAttribute("inert"), T);
    expect(screen.queryByText(/couldn't all be read again/)).toBeNull();
  });

  it("a page's changes carry the dataset it loaded with, not a later one", () => {
    expect(notePageDataset(undefined)).toBeNull();
    expect(notePageDataset("d-aaaaaaaaaaaaaaaa")).toBe("d-aaaaaaaaaaaaaaaa");
    expect(notePageDataset("d-bbbbbbbbbbbbbbbb")).toBe("d-aaaaaaaaaaaaaaaa");
    const post = protectRequest(new Request("http://x/api/ui/v1/profiles", { method: "POST", body: "{}" }));
    expect(post.headers.get("x-picket-dataset")).toBe("d-aaaaaaaaaaaaaaaa");
    const bodiless = protectRequest(new Request("http://x/api/ui/v1/feed-providers/p/check", { method: "POST" }));
    expect(bodiless.headers.get("x-picket-dataset")).toBe("d-aaaaaaaaaaaaaaaa");
    const get = protectRequest(new Request("http://x/api/ui/v1/profiles"));
    expect(get.headers.get("x-picket-dataset")).toBeNull();
  });
});
