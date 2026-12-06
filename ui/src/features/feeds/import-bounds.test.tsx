// Import preparation is bounded (api.md §7), on every import path, and the contract compares
// import settings as core does (feeds/transfer.rs).
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { mockApi, mutations } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { contractViolations } from "@/test/contract";
import { renderApp } from "@/test/render";
import { DEFAULT_DOWNLOAD_MIB, TopLevelKeys, importBody, importSizeProblem, inspectImport } from "@/lib/import-file";
import { downloadCap } from "@/api/queries";
// The pages these tests open (routes load them lazily), loaded with the file: vitest transforms a
// page's module on its first use, which took most of a first test's 8 s step (T, J1's "Build now")
// on a loaded machine. T then bounds the page's own rendering and reads, not that.
import "@/features/bundles/bundle-page";
import "@/features/feeds/feed-page";
import "@/features/feed-providers/provider-page";
import "@/features/feeds/feeds-page";
import "@/features/feeds/new-feed";

const T = { timeout: 8000 };

describe("import preparation is bounded", () => {
  it("the streaming classifier keeps only what tells the kind", () => {
    const parser = new TopLevelKeys();
    parser.push('{"padding":"');
    parser.push("x".repeat(256 * 1024));
    parser.push('"');
    for (let i = 0; i < 100_000; i++) parser.push(`,"outside${i}":0`);
    parser.push(',"li\\u0073t":[]}');
    expect(parser.keys.length).toBeLessThanOrEqual(3);
    expect(JSON.stringify(parser).length).toBeLessThan(2000);
    expect(parser.kind()).toBe("misp-list");
    const misp = new TopLevelKeys();
    misp.push('{"list":["a"],"x":1,"picket_feed":{},"list":[]}');
    expect(misp.kind()).toBe("misp-export");
    const exp = new TopLevelKeys();
    exp.push('{"picket_feed_export":1,"list":[]}');
    expect(exp.kind()).toBe("json-export");
    const late = new TopLevelKeys();
    late.push('{"a":{"picket_feed_export":1,"list":2},"picket_feed_export":1}');
    expect(late.kind()).toBe("json");
  });

  it("sends a file's bytes as they are, a BOM and bytes that aren't UTF-8 included (core checks them)", async () => {
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 0x61, 0x0a, 0xe9, 0x0a]);
    const file = new File([bytes], "l.txt", { type: "text/plain" });
    const { body } = await importBody({ file, text: "", info: { kind: "list", declared: null } });
    expect(body.type).toBe("application/octet-stream");
    expect(new Uint8Array(await body.arrayBuffer())).toEqual(bytes);
  });

  it("refuses a file larger than core takes before reading it, by the download size cap in the settings", async () => {
    const MiB = 1024 * 1024;
    const cap = { bytes: 1 * MiB, fromSettings: true };
    const list = { kind: "list" as const, declared: null };
    const exp = { kind: "json-export" as const, declared: {} };
    const file = (size: number, head = "") => ({ size, slice: () => new Blob([head]) }) as unknown as File;
    // A file sent as it is must fit the cap itself, a BOM aside; a JSON export may be 32 times it.
    expect(await importSizeProblem({ file: file(MiB), text: "", info: list }, cap)).toBeNull();
    expect(await importSizeProblem({ file: file(MiB + 1), text: "", info: list }, cap)).toMatch(/core takes at most 1\.0 MiB \(1,048,576 bytes\): the file an import makes must fit the download size cap \(feeds\.max_download_mib\)/);
    expect(await importSizeProblem({ file: file(MiB + 3, "﻿"), text: "", info: list }, cap)).toBeNull();
    expect(await importSizeProblem({ file: file(32 * MiB), text: "", info: exp }, cap)).toBeNull();
    expect(await importSizeProblem({ file: file(32 * MiB + 1), text: "", info: exp }, cap)).toMatch(/core takes at most 32\.0 MiB \(33,554,432 bytes\): 32 times the download size cap of 1\.0 MiB \(feeds\.max_download_mib\)/);
    expect(await importSizeProblem({ file: null, text: "é".repeat(MiB / 2 + 1), info: inspectImport("é") }, cap)).toMatch(/download size cap/);
    // Without the settings, core's documented default, and the message says so.
    expect(await importSizeProblem({ file: file(DEFAULT_DOWNLOAD_MIB * MiB + 1), text: "", info: list }, { bytes: DEFAULT_DOWNLOAD_MIB * MiB, fromSettings: false })).toMatch(/core's default/);
  });

  it("reads the cap from the settings, else takes core's default", async () => {
    const { fixtures } = mockApi([{ method: "GET", path: "/settings", body: () => ({ ...(fixtures["/settings"] as object), settings: { ...(fixtures["/settings"] as { settings: object }).settings, feeds: { max_download_mib: 3 } } }) }]);
    expect(await downloadCap(new QueryClient())).toEqual({ bytes: 3 * 1024 * 1024, fromSettings: true });
    mockApi([{ method: "GET", path: "/settings", status: 403, body: { error: { code: "forbidden", message: "no" } } }]);
    expect(await downloadCap(new QueryClient())).toEqual({ bytes: DEFAULT_DOWNLOAD_MIB * 1024 * 1024, fromSettings: false });
  });

  it("Import… refuses a plain list over the cap without reading it or sending anything", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    const { fixtures } = mockApi();
    const { calls } = mockApi([
      ...core.routes,
      core.importRoute("x\n"),
      { method: "GET", path: "/settings", body: () => ({ ...(fixtures["/settings"] as object), settings: { ...(fixtures["/settings"] as { settings: object }).settings, feeds: { max_download_mib: 1 } } }) },
    ]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    const big = new File(["a.example\n".repeat(110_000)], "big.txt");
    let streamed = 0;
    const stream = big.stream.bind(big);
    big.stream = () => {
      streamed++;
      return stream();
    };
    await user.upload(within(dialog).getByLabelText("File"), big);
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    expect(await screen.findByText(/core takes at most 1\.0 MiB/, undefined, T)).toBeInTheDocument();
    expect(streamed).toBe(0);
    expect(mutations(calls)).toHaveLength(0);
  }, 20000);
});

describe("the other import paths", () => {
  it("Import into a new feed refuses a file over the cap without reading it or sending anything", async () => {
    const user = userEvent.setup();
    const { fixtures } = mockApi();
    const { calls } = mockApi([
      { method: "POST", path: "/feeds/import", status: 201, body: { feed: "x", created: true, version: "v", changed: true, run_queued: false, entries: null } },
      { method: "GET", path: "/settings", body: () => ({ ...(fixtures["/settings"] as object), settings: { ...(fixtures["/settings"] as { settings: object }).settings, feeds: { max_download_mib: 1 } } }) },
    ]);
    renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    const big = new File(["a.example\n".repeat(110_000)], "big.txt");
    let streamed = 0;
    const stream = big.stream.bind(big);
    big.stream = () => {
      streamed++;
      return stream();
    };
    await user.upload(within(dialog).getByLabelText("File"), big);
    await within(dialog).findByText(/a plain list file/, undefined, T);
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    expect(await screen.findByText(/core takes at most 1\.0 MiB/, undefined, T)).toBeInTheDocument();
    expect(streamed).toBe(0);
    expect(mutations(calls)).toHaveLength(0);
  }, 20000);

  it("sends pasted text as it is, a surrogate pair across a read slice included", async () => {
    const text = `${"a".repeat(64 * 1024 - 1)}\u{1F600}b\n`;
    const { body } = await importBody({ file: null, text, info: inspectImport(text.slice(0, 1000), false) });
    expect(body.type).toBe("text/plain;charset=utf-8");
    expect(await body.text()).toBe(text);
  });
});

describe("the contract compares import settings as core does", () => {
  const def = (d: object) => (p: string) => (p === "/feeds/f" ? d : undefined);
  const exp = (feed: object) => ({ picket_feed_export: 1, feed, entries: [] });

  it("refuses an export whose format_options don't read as the feed's (same_format)", () => {
    const plain = { format: "plain", format_options: { domains_as: "exact" }, provider: null };
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), exp({ format: "plain", format_options: { domains_as: "subdomains" } }), def(plain))).not.toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), exp({ format: "plain", format_options: { domains_as: "exact" } }), def(plain))).toEqual([]);
    // Left out is `exact` for a plain list (core compares the options as they take effect, #195).
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), exp({ format: "plain" }), def(plain))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), exp({ format: "adblock", format_options: {} }), def({ format: "adblock", format_options: {}, provider: null }))).toEqual([]);
    // A file export's header too.
    const file = '! picket-feed-export: 1\n! format: plain\n! format_options: {"domains_as":"subdomains"}\na.example\n';
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), file, def(plain))).toEqual([expect.stringMatching(/format_options/)]);
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=replace"), file, def(plain))).not.toEqual([]);
  });

  it("compares a new feed's safety_check_against with the export's as a set", () => {
    const body = exp({ format: "adblock", category: "mixed", safety_check_against: ["warn-a", "warn-b"] });
    const bundles = (p: string) => (p === "/bundles" ? { items: [{ id: "warn-a", purpose: "reference" }, { id: "warn-b", purpose: "reference" }] } : undefined);
    expect(contractViolations("POST", "/feeds/import", new URLSearchParams("id=n&safety_check_against=warn-b,warn-a"), body, bundles)).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", new URLSearchParams("id=n&safety_check_against=warn-a,warn-a,warn-b"), body, bundles)).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", new URLSearchParams("id=n&safety_check_against=warn-a"), body, bundles)).not.toEqual([]);
    // Into a feed too: repeats don't make another set.
    const feed = def({ format: "adblock", format_options: {}, provider: null, category: "mixed", safety_check_against: ["warn-a"] });
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=merge&safety_check_against=warn-a,warn-a"), "a.example\n", feed)).toEqual([]);
    const two = def({ format: "adblock", format_options: {}, provider: null, category: "mixed", safety_check_against: ["warn-a", "warn-b"] });
    expect(contractViolations("POST", "/feeds/f/import", new URLSearchParams("mode=merge&safety_check_against=warn-a,warn-a"), "a.example\n", two)).not.toEqual([]);
  });

  it("compares a feed's rule policy as it applies (an unset switch: keep on a manual feed, drop on a provider feed)", () => {
    const manual = def({ format: "adblock", format_options: {}, provider: null, rule_policy: { redirects: null, client_rules: null, browser_changes: null } });
    const q = (s: string) => new URLSearchParams(`mode=merge&${s}`);
    const file = "a.example\n";
    expect(contractViolations("POST", "/feeds/f/import", q("redirects=keep&client_rules=keep&browser_changes=keep"), file, manual)).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("redirects=drop"), file, manual)).not.toEqual([]);
    const provider = def({ format: "adblock", format_options: {}, provider: "hagezi", rule_policy: { redirects: null, client_rules: "keep", browser_changes: null } });
    expect(contractViolations("POST", "/feeds/f/import", q("redirects=drop&client_rules=keep&browser_changes=keep"), file, provider)).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("redirects=keep"), file, provider)).not.toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("browser_changes=drop"), file, provider)).not.toEqual([]);
  });
});
