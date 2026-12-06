// What an alert found, per kind (features/alerts/findings.tsx): what blocked a request, public
// suffixes, a bundle's cold share, a refused TLS handshake, wire-mismatch examples.
// Tests from the old page's files keep their describe titles (TEST-LEDGER.md).
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, type Call } from "@/test/mock-api";
import { W5 } from "@/test/core-w5";
import { renderApp } from "@/test/render";
import { blockedBy } from "@/features/alerts/findings";
import type { Alert } from "@/api/types";
import { b64bytes, captureDownloads } from "@/test/downloads";

describe("a bundle's public suffixes", () => {
  const T = { timeout: 8000 };

  const SUFFIXES = Array.from({ length: 12 }, (_, i) => `s${String(i).padStart(2, "0")}.uk`);

  describe("public_suffix warnings", () => {
    it("show the counts, the preview, what's new, and every suffix with its rules page by page", async () => {
      const base = W5["/alerts/{category_blocked}"] as { alert: Record<string, unknown> };
      const alert = {
        ...base.alert,
        id: 401,
        type: "operational",
        severity: "warning",
        kind: "bundle_guardrail",
        area: "lists",
        dedupe_key: "bundle_guardrail:b1:public_suffix:f1",
        title: "Bundle b1 blocks 12 public suffixes (feed f1)",
        edge: null,
        feed: "f1",
        bundle: "b1",
        details: {
          warning: "public_suffix",
          bundle: "b1",
          feed: "f1",
          suffixes: 12,
          rules: 13,
          preview: SUFFIXES.slice(0, 10),
          more: 2,
          added: ["s11.uk"],
          added_count: 1,
          suffix_digest: "0123456789abcdef",
        },
      };
      const item = (s: string) =>
        s === "s00.uk"
          ? { feed: "f1", suffix: s, rules: [{ rule: "||s00.uk^", line: 1 }, { rule: "||s00.uk^$important", line: 13 }], rule_count: 2, rules_cursor: null }
          : s === "s01.uk"
            ? { feed: "f1", suffix: s, rules: [{ rule: "||s01.uk^$ctag=t0", line: 20 }], rule_count: 4, rules_cursor: "r1" }
            : { feed: "f1", suffix: s, rules: [{ rule: `||${s}^`, line: 2 }], rule_count: 1, rules_cursor: null };
      const { calls } = mockApi([
        { method: "GET", path: "/alerts/401", body: { alert, history: [] } },
        {
          method: "GET",
          path: "/bundles/b1/public-suffixes",
          body: (c: Call) =>
            c.query.get("cursor") === "next"
              ? { total: 12, items: SUFFIXES.slice(10).map(item), next_cursor: null }
              : { total: 12, items: SUFFIXES.slice(0, 10).map(item), next_cursor: "next" },
        },
        {
          method: "GET",
          path: "/bundles/b1/public-suffixes/rules",
          body: (c: Call) =>
            c.query.get("cursor") === "r2"
              ? { items: [{ rule: "||s01.uk^$ctag=t3", line: 23 }], next_cursor: null }
              : { items: [{ rule: "||s01.uk^$ctag=t1", line: 21 }, { rule: "||s01.uk^$ctag=t2", line: 22 }], next_cursor: "r2" },
        },
      ]);
      renderApp("/alerts/401");
      const box = await screen.findByTestId("public-suffixes", undefined, T);
      expect(box).toHaveTextContent("12 public suffixes through 13 rules from feed f1.");
      expect(box).toHaveTextContent("and 2 more");
      expect(within(box).getByTestId("public-suffixes-added")).toHaveTextContent("New since it was last shown (1): s11.uk");
      // The full list is read only when asked for.
      expect(calls.some((c) => c.path.endsWith("/public-suffixes"))).toBe(false);
      await userEvent.click(within(box).getByRole("button", { name: "Show every suffix and its rules" }));
      expect(await within(box).findByText("10 of 12 shown.", undefined, T)).toBeInTheDocument();
      expect(within(box).getByText("||s00.uk^$important")).toBeInTheDocument();
      const first = calls.find((c) => c.path.endsWith("/public-suffixes"))!;
      expect(first.query.get("feed")).toBe("f1");
      // A suffix named by more rules than its page lists (issue 115): the rest only when asked for.
      expect(within(box).queryByRole("button", { name: /more rules?$/ })).not.toBeNull();
      expect(calls.some((c) => c.path.endsWith("/public-suffixes/rules"))).toBe(false);
      await userEvent.click(within(box).getByRole("button", { name: "Show 3 more rules" }));
      expect(await within(box).findByText("||s01.uk^$ctag=t2", undefined, T)).toBeInTheDocument();
      const rulesCall = calls.find((c) => c.path.endsWith("/public-suffixes/rules"))!;
      expect([rulesCall.query.get("feed"), rulesCall.query.get("suffix"), rulesCall.query.get("cursor")]).toEqual(["f1", "s01.uk", "r1"]);
      await userEvent.click(within(box).getByRole("button", { name: "Show 1 more rule" }));
      expect(await within(box).findByText("||s01.uk^$ctag=t3", undefined, T)).toBeInTheDocument();
      expect(within(box).queryByRole("button", { name: /more rules?$/ })).toBeNull();
      await userEvent.click(within(box).getByRole("button", { name: "Load more suffixes" }));
      expect(await within(box).findByText("12 of 12 shown.", undefined, T)).toBeInTheDocument();
      expect(within(box).queryByRole("button", { name: "Load more suffixes" })).toBeNull();
    });
  });
});

describe("a bundle's cold share", () => {
  const T = { timeout: 8000 };

  describe("Core's polish: no temporary_allow setting, 408, the new alert kinds (polish-core-report A1, A2, C3)", () => {

    /** An alert's page, its alert as core gives it (`GET alerts/{id}`) with these fields. */
    function alertPage(id: number, fields: Record<string, unknown>) {
      const base = W5["/alerts/{category_blocked}"] as { alert: Record<string, unknown> };
      const { calls } = mockApi([{ method: "GET", path: `/alerts/${id}`, body: { alert: { ...base.alert, id, feed: null, bundle: null, ...fields }, history: [] } }]);
      renderApp(`/alerts/${id}`);
      return calls;
    }

    it("a bundle_cold_share alert shows the share against its limit and each deciding feed's share, linked", async () => {
      alertPage(302, {
        type: "operational",
        severity: "warning",
        kind: "bundle_cold_share",
        area: "health",
        dedupe_key: "bundle_cold_share:block-common",
        title: "Bundle block-common answered 2.5 % of its blocks from its cold part over 24 h",
        edge: null,
        bundle: "block-common",
        details: { bundle: "block-common", window_h: 24, blocks: 400, cold_blocks: 10, share: 0.025, limit: 0.01, feeds: [{ feed: "f-big", cold_blocks: 8, share: 0.02 }, { feed: "f-small", cold_blocks: 2, share: 0.005 }], unattributed_cold_blocks: 1 },
      });
      const cold = await screen.findByTestId("cold-share", undefined, T);
      expect(cold).toHaveTextContent("10 of 400 blocks (2.5 %) over the last 24 h came from the cold part; the limit is 1.0 %.");
      const rows = within(within(cold).getByRole("table", { name: "Cold blocks per feed" })).getAllByRole("row").slice(1);
      expect(rows.map((r) => r.textContent)).toEqual(["f-big82.0 %", "f-small20.5 %"]);
      expect(within(rows[0]!).getByRole("link", { name: "f-big" })).toHaveAttribute("href", "/feeds/f-big");
      expect(cold).toHaveTextContent("1 cold block has no deciding feed yet (attribution hasn't run or couldn't tell).");
    });
  });
});

describe("a wire-mismatch example's address hints", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  // Z6 (the trial graph charted every edge's would-blocks with a note) is replaced: core 720be97
  // counts them per edge, so the graph follows the edge selector (ui-cf2.test.tsx, P6).

  describe("Z9: the small ones", () => {
    it("shows a wire-mismatch example's SVCB hints with domain's answers (core counts them as answers)", async () => {
      const a = W5["/alerts/{wire_mismatch}"] as { alert: { id: number } };
      const ev = structuredClone(W5["/alerts/{wire_mismatch}/evidence"]) as { examples: { decoded: { decoded: Rec } }[] };
      ev.examples[0]!.decoded.decoded.hints = ["192.0.2.7", "2001:db8::7"];
      mockApi([
        { method: "GET", path: `/alerts/${a.alert.id}`, body: a },
        { method: "GET", path: `/alerts/${a.alert.id}/evidence`, body: ev },
      ]);
      renderApp(`/alerts/${a.alert.id}`);
      const table = await screen.findByRole("table", { name: "Example 1" }, T);
      const answers = within(table).getByText("Answers").closest("tr")!;
      expect(answers).toHaveTextContent("192.0.2.1");
      expect(answers).toHaveTextContent("hints 192.0.2.7, 2001:db8::7");
    });

  });
});

describe("what blocked a request", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  describe("lookup blocks, wire mismatches and devices' TLS offers", () => {

    it("shows what blocked a category_blocked alert: a lookup provider's verdict, or the feeds", async () => {
      const lookup = W5["/alerts/{lookup block}"] as { alert: Alert };
      mockApi([
        { method: "GET", path: `/alerts/${lookup.alert.id}`, body: lookup },
        { method: "GET", path: `/alerts/${lookup.alert.id}/evidence`, body: W5["/alerts/{lookup block}/evidence"] },
      ]);
      const first = renderApp(`/alerts/${lookup.alert.id}`);
      const providers = await screen.findByRole("table", { name: "Blocking lookup providers" }, T);
      const row = within(providers).getByRole("link", { name: "q9" }).closest("tr")!;
      expect(within(providers).getByRole("link", { name: "q9" })).toHaveAttribute("href", "/lookup-providers/q9");
      expect(row).toHaveTextContent("security");
      // Core 07acc1c sends the score as a decimal; the page shows it as sent.
      expect((lookup.alert.details as { providers: { score: number }[] }).providers[0]!.score).toBe(0.97);
      expect(row).toHaveTextContent("0.97");
      expect(row).toHaveTextContent("listed: malware");
      expect(row).toHaveTextContent("fresh");
      expect(row).toHaveTextContent('"list": "malware"');
      expect(screen.queryByRole("table", { name: "Blocking feeds" })).toBeNull();
      first.unmount();
      const feed = W5["/alerts/{paged}"] as { alert: Alert };
      mockApi([
        { method: "GET", path: `/alerts/${feed.alert.id}`, body: feed },
        { method: "GET", path: `/alerts/${feed.alert.id}/evidence`, body: W5["/alerts/{paged}/evidence"] },
      ]);
      renderApp(`/alerts/${feed.alert.id}`);
      const feeds = await screen.findByRole("table", { name: "Blocking feeds" }, T);
      expect(within(feeds).getByRole("link", { name: "f-sec" })).toHaveAttribute("href", "/feeds/f-sec");
      expect(feeds).toHaveTextContent("security");
      expect(screen.queryByRole("table", { name: "Blocking lookup providers" })).toBeNull();
    });

    it("reads a category_blocked alert's feeds and providers defensively (unit)", () => {
      const lookup = (W5["/alerts/{lookup block}"] as { alert: Alert }).alert;
      const got = blockedBy(lookup.details as Rec);
      expect(got.feeds).toEqual([]);
      expect(got.providers).toEqual([{ provider: "q9", category: "security", score: 0.97, reason: "listed: malware", detail: { list: "malware", server: "9.9.9.9" }, cached: false }]);
      // Both, as a details object may name them; junk entries are dropped.
      expect(blockedBy({ feeds: [{ feed: "f" }, { category: "x" }, "f2", null], providers: [{ provider: "p", score: "high", cached: "no" }] })).toEqual({
        feeds: [{ feed: "f", category: null }],
        providers: [{ provider: "p", category: null, score: null, reason: null, detail: null, cached: null }],
      });
      expect(blockedBy({ feeds: "f", providers: {} })).toEqual({ feeds: [], providers: [] });
      expect(blockedBy({ feeds: Array.from({ length: 100 }, (_, i) => ({ feed: `f${i}` })) }).feeds).toHaveLength(64);
    });

  });
});

describe("wire-mismatch examples, and alerts without evidence", () => {
  const T = { timeout: 8000 };
  type Rec = Record<string, unknown>;

  describe("alert evidence (GET alerts/{id}/evidence)", () => {
    const alert = (kind: string) => W5[`/alerts/{${kind}}`] as { alert: { id: number } };

    it("compares a wire_mismatch example with domain's decode and saves it as a fuzz case", async () => {
      const user = userEvent.setup();
      const saved = captureDownloads();
      const ev = W5["/alerts/{wire_mismatch}/evidence"] as { examples: { wire: string }[] };
      const id = alert("wire_mismatch").alert.id;
      mockApi([
        { method: "GET", path: `/alerts/${id}`, body: alert("wire_mismatch") },
        { method: "GET", path: `/alerts/${id}/evidence`, body: ev },
      ]);
      renderApp(`/alerts/${id}`);
      const example = await screen.findByRole("table", { name: "Example 1" }, T);
      const row = (label: string) => within(within(example).getByText(label).closest("tr")!);
      expect(row("Answers").getByText("192.0.2.99")).toBeInTheDocument();
      expect(row("Answers").getByText("192.0.2.1")).toBeInTheDocument();
      expect(row("CNAME chain").getByText("other.example")).toBeInTheDocument();
      expect(row("CNAME chain").getByText("cdn.example.net")).toBeInTheDocument();
      expect(row("Targets").getByText("svc.example")).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Download as fuzz case" }));
      expect(saved.at(-1)!.name).toBe(`wire-mismatch-${id}-1.bin`);
      expect(new Uint8Array(await saved.at(-1)!.blob.arrayBuffer())).toEqual(b64bytes(ev.examples[0]!.wire));
    });

    it("shows a decode error, and for an alert of a kind that keeps none says 'Evidence not retained' without asking for evidence", async () => {
      const ev = structuredClone(W5["/alerts/{wire_mismatch}/evidence"]) as { examples: Rec[] };
      ev.examples[0]!.decoded = { error: "malformed answer: truncated" };
      const id = alert("wire_mismatch").alert.id;
      const { calls } = mockApi([
        { method: "GET", path: `/alerts/${id}`, body: alert("wire_mismatch") },
        { method: "GET", path: `/alerts/${id}/evidence`, body: ev },
        { method: "GET", path: "/alerts/2", body: W5["/alerts/{bundle_guardrail}"] },
      ]);
      const first = renderApp(`/alerts/${id}`);
      expect(await screen.findByText("malformed answer: truncated", undefined, T)).toBeInTheDocument();
      first.unmount();
      renderApp("/alerts/2");
      await screen.findByText(/cancels 1 rule/, undefined, T);
      // Core's catalogue says a safety finding keeps no evidence: said in the evidence's place, and not asked for.
      const none = (await screen.findByRole("heading", { name: "Evidence" }, T)).closest("section") as HTMLElement;
      expect(none.querySelector("[data-slot=evidence-not-retained]")).toHaveTextContent("Evidence not retained. Alerts of this kind are not raised from query records, so there is no record to copy. What core recorded each time is under History.");
      expect(screen.queryByRole("table", { name: "Evidence copies" })).toBeNull();
      expect(calls.some((c) => c.path === "/alerts/2/evidence")).toBe(false);
    });
  });
});

describe("a refused TLS version", () => {
  const T = { timeout: 8000 };

  /** An alert's page, its alert as core gives it (`GET alerts/{id}`) with these fields. */
  function alertPage(id: number, details: Record<string, unknown>) {
    const base = W5["/alerts/{category_blocked}"] as { alert: Record<string, unknown> };
    const alert = {
      ...base.alert,
      id,
      type: "operational",
      severity: "warning",
      kind: "edge_tls_version_refused",
      area: "health",
      dedupe_key: `edge_tls_version_refused:e-1:${String(details.device ?? details.source_addr)}`,
      title:
        details.offered === "no_signature_algorithms"
          ? `Edge gw: ${String(details.device ?? details.source_addr)} sends no TLS signature algorithms, so listener ${String(details.listener)} refuses its handshake`
          : `Edge gw: ${String(details.device ?? details.source_addr)} offers no TLS 1.3, so listener ${String(details.listener)} refuses it`,
      edge: "e-1",
      feed: null,
      bundle: null,
      count: 4,
      details: { edge: "e-1", ...details },
    };
    mockApi([{ method: "GET", path: `/alerts/${id}`, body: { alert, history: [] } }]);
    renderApp(`/alerts/${id}`);
  }

  describe("edge_tls_version_refused: the device, the listener, what it offered, and what to do", () => {
    it("a named device on DoT offering TLS 1.2", async () => {
      alertPage(401, { device: "old-printer", source_addr: "192.168.1.51", listener: "lan-dot", transport: "dot", sni: "dns.home.arpa", offered: "tls12" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      expect(within(v).getByText("old-printer (192.168.1.51)")).toBeInTheDocument();
      expect(within(v).getByText("lan-dot (DoT)")).toBeInTheDocument();
      expect(within(v).getByText("dns.home.arpa")).toBeInTheDocument();
      expect(within(v).getByText("TLS 1.2")).toBeInTheDocument();
      expect(v).toHaveTextContent("This client only supports TLS 1.2; Picket's listeners require TLS 1.3. Update the client, or point it at plain DNS on port 53.");
    });

    it("an unnamed device on DoH, no SNI, offering TLS 1.1 or older", async () => {
      alertPage(402, { device: null, source_addr: "192.168.1.60", listener: "lan-doh", transport: "doh", sni: null, offered: "tls11_or_older" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      expect(within(v).getByText("192.168.1.60")).toBeInTheDocument();
      expect(within(v).getByText("lan-doh (DoH)")).toBeInTheDocument();
      expect(within(v).getByText("none sent")).toBeInTheDocument();
      expect(within(v).getByText("TLS 1.1 or older")).toBeInTheDocument();
      expect(within(v).queryByText("MAC")).not.toBeInTheDocument();
      expect(v).toHaveTextContent("This client only supports TLS 1.1 or older; Picket's listeners require TLS 1.3.");
    });

    it("a device behind a client name, told apart by its MAC; a version list without TLS 1.3", async () => {
      alertPage(405, { device: "kids", mac: "02:00:00:00:00:01", source_addr: "192.168.1.51", listener: "lan-dot", transport: "dot", sni: "dns.home.arpa", offered: "no_tls13" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      expect(within(v).getByText("kids (192.168.1.51)")).toBeInTheDocument();
      expect(within(v).getByText("02:00:00:00:00:01")).toBeInTheDocument();
      expect(within(v).getByText("a version list without TLS 1.3")).toBeInTheDocument();
      expect(v).toHaveTextContent("This client doesn't support TLS 1.3, which Picket's listeners require.");
    });

    it("a handshake without signature algorithms: no version claimed, and no server name the edge could report (#157)", async () => {
      alertPage(406, { device: null, source_addr: "192.168.1.80", listener: "lan-dot", transport: "dot", sni: null, offered: "no_signature_algorithms" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      expect(within(v).getByText("Not reported for this refusal")).toBeInTheDocument();
      expect(within(v).queryByText("none sent")).not.toBeInTheDocument();
      expect(within(v).getByText("a handshake without signature algorithms")).toBeInTheDocument();
      expect(v).toHaveTextContent("This client's handshake has no signature algorithms, which Picket's listeners require. TLS 1.1 and older clients send such handshakes. Update the client, or point it at plain DNS on port 53.");
      expect(v).not.toHaveTextContent("only supports");
      expect(v).not.toHaveTextContent("TLS 1.3");
    });

    it("what a newer edge reports that this UI doesn't know is shown as given, with the general hint", async () => {
      alertPage(403, { device: "tv", source_addr: "192.168.1.70", listener: "lan-dot", transport: "dot", offered: "ssl3\u0007" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      // Control characters show escaped (core.md §12).
      expect(within(v).getByText("ssl3\\x07")).toBeInTheDocument();
      expect(v).toHaveTextContent("This client doesn't support TLS 1.3, which Picket's listeners require. Update the client, or point it at plain DNS on port 53.");
    });

    it("a value naming an Object.prototype member is unknown, not a lookup into the prototype (review r10 U6)", async () => {
      alertPage(404, { device: "tv", source_addr: "192.168.1.71", listener: "lan-dot", transport: "constructor", offered: "constructor" });
      const v = await screen.findByTestId("tls-version-refused", undefined, T);
      expect(within(v).getByText("constructor")).toBeInTheDocument();
      expect(within(v).getByText("lan-dot (constructor)")).toBeInTheDocument();
      expect(v).not.toHaveTextContent("undefined");
      expect(v).toHaveTextContent("This client doesn't support TLS 1.3, which Picket's listeners require.");
    });
  });
});
