// Core refuses an import setting that conflicts with the export (feeds.md §4), and
// importIntoFeed's format and domains_as where they apply.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { manualCore } from "@/test/manual-core";
import { contractViolations } from "@/test/contract";
import { renderApp } from "@/test/render";
import { importIntoQuery } from "@/features/feeds/data";

const T = { timeout: 8000 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** core's refusal of an import as `issues` (feeds/transfer.rs `conflict`, entity validation): what test/contract.ts says core refuses. */
function refusal(feed: string, violations: string[]) {
  const issues = violations.map((v) => ({
    severity: "error",
    entity: "feed",
    id: feed,
    field: /field (\w+)/.exec(v)?.[1] ?? null,
    code: "import_setting_conflict",
    message: v.replace(/^POST \S+: 422( \(field \w+\))?: /, ""),
  }));
  return reply(422, { error: { code: "validation", message: issues.map((i) => i.message).join("; "), issues } });
}

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("core refuses an import setting that conflicts with the export", () => {
  const q = (s = "") => new URLSearchParams(s);
  // A file goes as it is (#144): the string body is the file.
  const header = (lines: string[]) => ["! picket-feed-export: 1", ...lines, "! picket-first-seen: none", "||a.example^", ""].join("\n");
  const exportBody = (feed: Record<string, unknown>) => ({ picket_feed_export: 1, feed, entries: [] });

  it("test/contract.ts models core's comparisons", () => {
    // A JSON export's category; equal is fine, a key the export leaves out is filled from the query.
    expect(contractViolations("POST", "/feeds/import", q("id=x&category=privacy"), exportBody({ category: "security" }))).toEqual([expect.stringMatching(/field category/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&category=security"), exportBody({ category: "security" }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&category=privacy"), exportBody({ format: "adblock" }))).toEqual([]);
    // A file export's header; format_options compared by domains_as (default exact).
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=plain"), header(["! format: adblock"]))).toEqual([expect.stringMatching(/field format/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&domains_as=subdomains"), header(["! format_options: {}"]))).toEqual([expect.stringMatching(/field format_options/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&domains_as=exact"), header(["! format_options: {}"]))).toEqual([]);
    // safety_check_against as it applies: null follows the category.
    expect(contractViolations("POST", "/feeds/import", q("id=x&safety_check_against=warn-common"), exportBody({ category: "security", safety_check_against: null }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&safety_check_against="), exportBody({ category: "security", safety_check_against: null }))).toEqual([expect.stringMatching(/field safety_check_against/)]);
    // rule_policy resolved for a manual feed (left out: keep).
    expect(contractViolations("POST", "/feeds/import", q("id=x&redirects=keep"), exportBody({ rule_policy: {} }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&client_rules=drop"), exportBody({ rule_policy: { client_rules: "keep" } }))).toEqual([expect.stringMatching(/field rule_policy/)]);
    // A MISP export brings its format; a format named for a bare MISP list makes core read it as text.
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=adblock"), JSON.stringify({ type: "hostname", list: ["a.example"], picket_feed: { category: "mixed" } }))).toEqual([expect.stringMatching(/field format/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=adblock"), JSON.stringify({ type: "hostname", list: ["a.example"] }))).toEqual([expect.stringMatching(/reads it as text/)]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&category=privacy"), JSON.stringify({ type: "hostname", list: ["a.example"] }))).toEqual([]);
    // A plain list takes the query; the new params take core's enums.
    expect(contractViolations("POST", "/feeds/import", q("id=x&format=plain&redirects=drop&client_rules=keep&browser_changes=drop&safety_check_against="), "a.example\n")).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&redirects=off"), "a.example\n")).toEqual([expect.stringMatching(/redirects=off/)]);
    // F2: safety_check_against names warn bundles.
    const bundles = () => ({ items: [{ id: "warn-common", purpose: "reference" }, { id: "block-common", purpose: "block" }] });
    expect(contractViolations("POST", "/feeds/import", q("id=x&safety_check_against=warn-common"), "a.example\n", bundles)).toEqual([]);
    expect(contractViolations("POST", "/feeds/import", q("id=x&safety_check_against=block-common"), "a.example\n", bundles)).toEqual([expect.stringMatching(/field safety_check_against/)]);
  });

  it("test/contract.ts models an import into a feed: the query's settings and an export's format must be the feed's", () => {
    const feed = (def: Record<string, unknown>) => (p: string) => (p === "/feeds/f" ? { format: "adblock", format_options: {}, provider: null, ...def } : undefined);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&format=adblock"), "a\n", feed({}))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&format=hosts"), "a\n", feed({}))).toEqual([expect.stringMatching(/field format/)]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&domains_as=subdomains"), "a\n", feed({ format: "plain" }))).toEqual([expect.stringMatching(/field format_options/)]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge"), exportBody({ format: "hosts" }), feed({}))).toEqual([expect.stringMatching(/the import is hosts and the feed adblock/)]);
    // An export's options and the feed's are compared as they take effect (#195): a plain list's
    // left-out domains_as is exact, and no other format takes the option.
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge"), exportBody({ format: "plain", format_options: {} }), feed({ format: "plain", format_options: { domains_as: "exact" } }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge"), exportBody({ format: "plain", format_options: { domains_as: "exact" } }), feed({ format: "plain" }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge"), exportBody({ format: "plain", format_options: { domains_as: "subdomains" } }), feed({ format: "plain" }))).toEqual([
      expect.stringMatching(/names match subdomains and the feed's exact/),
    ]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge"), exportBody({ format: "adblock", format_options: { domains_as: "subdomains" } }), feed({}))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=replace"), "a\n", feed({ provider: "p" }))).toEqual([expect.stringMatching(/replace on a provider feed/)]);
    // Without the feed's definition, a query format another than the export's is refused either way.
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&format=plain"), exportBody({ format: "hosts" }))).toEqual([expect.stringMatching(/the export hosts/)]);
    // The other settings must be the feed's own; safety_check_against compares as a set.
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&category=mixed"), "a\n", feed({ category: "security" }))).toEqual([expect.stringMatching(/field category/)]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&category=security&safety_check_against=warn-x,warn-common"), "a\n", feed({ category: "security", safety_check_against: ["warn-common", "warn-x"] }))).toEqual([]);
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&redirects=keep"), "a\n", feed({ rule_policy: { redirects: "drop" } }))).toEqual([expect.stringMatching(/rule_policy.redirects/)]);
    // A query parameter the OpenAPI document doesn't list is still flagged.
    expect(contractViolations("POST", "/feeds/f/import", q("mode=merge&nonsense=1"), "a\n")).toEqual([expect.stringMatching(/ignores the query parameter nonsense/)]);
  });

  // Core's refusal of an import setting, kept in the form: features/feeds/pages.test.tsx.
});

describe("importIntoFeed's format and domains_as where they apply", () => {
  it("pins the feed's format for a plain list, misp-warninglist for a MISP list, nothing for an export", () => {
    const plain = { format: "plain" as const, format_options: { domains_as: "subdomains" as const } };
    const adblock = { format: "adblock" as const, format_options: {} };
    expect(importIntoQuery("list", plain)).toEqual({ format: "plain", domains_as: "subdomains", strict_hostnames: false });
    expect(importIntoQuery("json", { format: "plain", format_options: {} })).toEqual({ format: "plain", domains_as: "exact", strict_hostnames: false });
    expect(importIntoQuery("list", adblock)).toEqual({ format: "adblock", domains_as: undefined, strict_hostnames: false });
    expect(importIntoQuery("misp-list", adblock)).toEqual({ format: "misp-warninglist", strict_hostnames: false });
    for (const k of ["json-export", "file-export", "misp-export"] as const) expect(importIntoQuery(k, adblock)).toEqual({});
  });

  it("shows core's refusal of a MISP list into a line-format feed in the dialog", async () => {
    const user = userEvent.setup();
    const core = manualCore();
    mockApi([
      ...core.routes,
      {
        method: "POST",
        path: "/feeds/manual-block/import",
        refuses: true,
        body: (c: Call) => {
          const refused = contractViolations("POST", c.path, c.query, c.body, (p) => (p === "/feeds/manual-block" ? { format: "adblock", format_options: {}, provider: null } : undefined));
          return refused.length ? refusal("manual-block", refused) : { feed: "manual-block", created: false, version: core.st.version, saved_at: core.st.savedAt, changed: false, run_queued: false, entries: null };
        },
      },
    ]);
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    await user.click(screen.getByRole("button", { name: /Import…/ }));
    const dialog = await screen.findByRole("dialog");
    await user.upload(within(dialog).getByLabelText("File"), new File([JSON.stringify({ type: "hostname", list: ["a.example"] })], "m.json"));
    expect(await within(dialog).findByText(/a MISP warninglist goes only into a misp-warninglist feed/, undefined, T)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    const issues = await within(dialog).findByRole("list", { name: "Import issues" }, T);
    expect(within(issues).getByText("Format:")).toBeInTheDocument();
    expect(within(issues).getByText(/the feed's is adblock/)).toBeInTheDocument();
    await sleep(100);
    expect(screen.getAllByText(/the feed's is adblock/)).toHaveLength(1);
    expect(core.st.saves).toHaveLength(1);
    // Another file: the issues were the earlier one's.
    await user.upload(within(dialog).getByLabelText("File"), new File(["ads.example\n"], "l.txt"));
    await waitFor(() => expect(within(dialog).queryByRole("list", { name: "Import issues" })).toBeNull(), T);
  });
});
