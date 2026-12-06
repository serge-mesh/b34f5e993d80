// What the feed pages read beyond a feed's definition, and the rules they share: a feed's
// status and updates, what a held or rejected update waits for (feeds/gates.rs, feeds/check.rs),
// what an import sends, and which entry an Allow can name.
import { keepPreviousData, useInfiniteQuery, useQuery, type QueryClient } from "@tanstack/react-query";
import { ApiError, NO_SUCH_ENDPOINT } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { BundleDef, FeedDef, FeedFile, FeedStatus, ResolvedView, RunRow } from "@/api/types";
import type { Tone } from "@/components/patterns/status";
import { effectiveOptions, readsAlike } from "@/lib/feed-formats";
import type { DeclaredSettings, ImportKind } from "@/lib/import-file";

/** The key a feed's way to the edges is followed under. */
export const feedFollowKey = (id: string) => `feed:${id}`;

export const RULE_TYPES = ["dns", "ip", "browser"] as const;
export type RuleType = (typeof RULE_TYPES)[number];
type Counts = { dns?: number; ip?: number; browser?: number } | null | undefined;

/** Entries over all rule types. */
export const sum = (c: Counts) => (c?.dns ?? 0) + (c?.ip ?? 0) + (c?.browser ?? 0);

export function useFeedStatus(id: string) {
  return useQuery({
    queryKey: qk.feed(id, "status"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id } }, signal })),
  });
}

/** A feed's updates, newest first. */
export function useFeedUpdates(id: string) {
  return useInfiniteQuery({
    queryKey: qk.feed(id, "runs"),
    queryFn: ({ pageParam, signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/runs", { params: { path: { id }, query: { cursor: pageParam, limit: 50 } }, signal })),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (p) => p.next_cursor ?? undefined,
  });
}

export function useExportSize(id: string) {
  return useQuery({
    queryKey: qk.feed(id, "export-size"),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feeds/{id}/export-size", { params: { path: { id } }, signal })),
  });
}

/** A manual feed's file, or null while it has none (404 from a core that serves the endpoint). */
export async function fetchManualFile(id: string, signal?: AbortSignal): Promise<FeedFile | null> {
  try {
    return await unwrap(client.GET("/api/ui/v1/feeds/{id}/file", { params: { path: { id } }, signal }));
  } catch (e) {
    if (e instanceof ApiError && e.status === 404 && e.message !== NO_SUCH_ENDPOINT) return null;
    throw e;
  }
}

/**
 * A read of a manual feed's file still out when a recovery lands is cancelled and sent again
 * (TanStack's refetch replaces a read only for a query that already has data): whoever awaits it
 * (the editor's first download, before any editor is open to tell; a reload) gets the recovered
 * file, and the replaced file's answer never becomes the editor's text or base.
 */
export function rereadFileOut(qc: QueryClient, id: string) {
  const key = qk.manualFile(id);
  if (qc.getQueryState(key)?.fetchStatus !== "fetching") return;
  void qc.cancelQueries({ queryKey: key, exact: true }, { silent: true });
  void qc.refetchQueries({ queryKey: key, exact: true, type: "active" });
}

/** A feed's newest updates, newest first. */
export async function feedRuns(id: string): Promise<RunRow[]> {
  return (await unwrap(client.GET("/api/ui/v1/feeds/{id}/runs", { params: { path: { id }, query: { limit: 20 } } }))).items;
}

/**
 * An import's `base_version` (api.md §7): the manual file's version the page shows (the editor
 * keeps it in the cache); without it, or once it may be stale (a `feed_run` while the editor was
 * closed, a 409), the feed's status says the file's version without its content.
 */
export async function importBaseVersion(qc: QueryClient, id: string): Promise<string | null> {
  const state = qc.getQueryState<FeedFile | null>(qk.manualFile(id));
  if (state?.data !== undefined && !state.isInvalidated) return state.data?.version ?? null;
  const st = await unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id } } }));
  return st.version ?? null;
}

// ---------------------------------------------------------------------------------------------
// State in words

export type FeedState = "off" | "failing" | "held" | "retry" | "busy" | "empty" | "ok";

/** One word for where a feed stands, worst first. A provider feed is checked; a manual list is not. */
export function feedState(feed: Pick<FeedDef, "enabled">, st: FeedStatus | undefined): FeedState | null {
  if (!feed.enabled) return "off";
  if (!st) return null;
  if (st.failures > 0) return "failing";
  if (st.pending_update?.status === "held") return "held";
  if (st.manual_retry_at) return "retry";
  if (st.busy) return "busy";
  if (sum(st.totals) === 0) return "empty";
  return "ok";
}

export const FEED_STATE: Record<FeedState, { label: string; tone: Tone }> = {
  off: { label: "Off", tone: "neutral" },
  failing: { label: "Checks failing", tone: "critical" },
  held: { label: "Update held", tone: "attention" },
  retry: { label: "Update waiting to run", tone: "attention" },
  busy: { label: "Updating now", tone: "info" },
  empty: { label: "No entries", tone: "neutral" },
  ok: { label: "Up to date", tone: "ok" },
};

/** The bundles a feed is a member of. */
export function bundlesOf(id: string, bundles: BundleDef[] | undefined): BundleDef[] {
  return (bundles ?? []).filter((b) => (b.feeds ?? []).some((f) => f.feed === id));
}

/** The reference bundles a feed's entries are checked against where it blocks: its own choice, or what its category gives. */
export function checkedAgainst(feed: Pick<FeedDef, "safety_check_against" | "category">): string[] {
  return feed.safety_check_against ?? (feed.category === "security" ? ["warn-common"] : []);
}

// ---------------------------------------------------------------------------------------------
// Update gates (feeds/gates.rs, feeds/ingest.rs)

/** What a stored `gate` is: one of the feed's update gates, or the end of an update that no gate judged. */
export type GateKind = "gate" | "superseded" | "import";

export function gateKind(gate: string | null | undefined): GateKind | null {
  if (!gate) return null;
  if (gate === "superseded") return "superseded";
  if (gate === "import_stale" || gate === "import_dropped") return "import";
  return "gate";
}

/** The settings (`FeedDef.update_gates`) that decide a gate, for "Change the update gates". */
export const GATE_SETTINGS: Record<string, string[]> = {
  change_ratio: ["update_gates.max_change_ratio", "update_gates.min_change_allowance", "update_gates.confirm_after"],
  drop: ["update_gates.reject_drop_ratio", "update_gates.reject_drop_min_entries"],
  entries: ["update_gates.min_entries", "update_gates.max_entries"],
  parse_errors: ["update_gates.max_parse_error_ratio"],
};

/**
 * The update an address or an alert names, among the updates read: the update itself, or, when a
 * held or rejected update was judged again and stored under a new number, the update that came of
 * it (`source_run` is the number it had while it waited).
 */
export function resolveUpdate(runs: RunRow[], id: number): { run: RunRow; from: number | null } | null {
  const own = runs.find((r) => r.id === id);
  if (own) return { run: own, from: null };
  const later = runs.find((r) => r.source_run === id);
  return later ? { run: later, from: id } : null;
}

/** Most changes of one rule type an update may make against `previous` entries before it is held. */
export function changeAllowance(update_gates: FeedDef["update_gates"], previous: number): number {
  const byRatio = Math.floor((update_gates?.max_change_ratio ?? 0.5) * previous);
  return Math.max(Number.isFinite(byRatio) && byRatio > 0 ? byRatio : 0, update_gates?.min_change_allowance ?? 100);
}

// ---------------------------------------------------------------------------------------------
// Rule handling

export const POLICY_OPTIONS = ["redirects", "client_rules", "browser_changes"] as const;
export type PolicyOptionName = (typeof POLICY_OPTIONS)[number];

/** The option's default: manual feeds keep all three; others drop redirects and client rules. */
/** A feed's rule policy as it takes effect: an option left unset is its default. */
export function effectivePolicy(feed: { provider?: string | null; rule_policy?: unknown }): Record<PolicyOptionName, string> {
  const set = (feed.rule_policy ?? {}) as Partial<Record<PolicyOptionName, string | null>>;
  return Object.fromEntries(POLICY_OPTIONS.map((o) => [o, set[o] ?? policyDefault(o, !feed.provider)])) as Record<PolicyOptionName, string>;
}

export function policyDefault(option: PolicyOptionName, manual: boolean): "drop" | "keep" {
  if (manual) return "keep";
  return option === "browser_changes" ? "keep" : "drop";
}

/**
 * An edit whose re-read replaces the feed's open entries in every mode (feeds.md §3): another
 * format, or other effective options. Spelling out an option's default (a plain list's names
 * matching `exact`) reads the file as before, so it neither re-reads the feed nor warns.
 */
export function replacesEntries(draft: FeedDef, saved: FeedDef): boolean {
  return !readsAlike(draft, saved);
}

/**
 * The name or address an entry decides, for its one-click Allow (feeds.md §6), or null when it
 * decides no single one (patterns, regexes, `$badfilter`, CIDRs, browser rules) or no allow rule
 * can name it. `key` is core's storage key (picket-rules `Kind`): the reversed name for names and
 * hosts mappings (`org.example` for `||example.org^`), the address for IP literals and ranges.
 * Only an IPv4 address has an allow form (`@@||10.0.0.1^`); an IPv6 one (from a `plain` list, or
 * a block rule `|https://[2001:db8::1]^`) has none: `@@||2001:db8::1^` is a pattern over the
 * address text (rules.md §1).
 */
export function entryName(e: { kind: string; key: string }): string | null {
  switch (e.kind) {
    case "name":
    case "host_mapping":
      return e.key.split(".").reverse().join(".");
    case "ip_literal":
    case "ip_range":
      return e.key.includes("/") || e.key.includes(":") ? null : e.key;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------------------------
// Import (feeds.md §4, api.md §7)

/** The settings an import lets the reader pick for a file that declares none. */
export interface PickedSettings {
  id: string;
  name: string;
  format: string;
  category: string;
  domainsAs: string;
  strictHostnames?: boolean;
  /** Each option set explicitly; unset ones take the manual-feed default (keep). */
  rulePolicy?: FeedDef["rule_policy"];
  /** The reference bundles; null follows the category. */
  warnOn?: string[] | null;
}

/** True for a file read as a plain list (a line-format list, or JSON that is not an export). */
export const isPlainList = (kind: ImportKind) => kind === "list" || kind === "json";

/**
 * The query of `POST feeds/import` (api.md §7). An export brings its own name, format,
 * format_options, rule policy, category and safety_check_against (feeds.md §4), and core refuses (`422`) a
 * query setting that differs from one it declares, so they are sent only for a file that declares
 * none: a plain list (format, hostname options, category, rule_policy, safety_check_against) or a MISP list without
 * `picket_feed` (strict_hostnames, category, safety_check_against; its values are names and addresses, which no rule policy
 * covers).
 */
export function importNewQuery(kind: ImportKind, v: PickedSettings): Record<string, string | undefined> {
  const base = { id: v.id || undefined, name: v.name || undefined };
  const warnOn = v.warnOn === undefined || v.warnOn === null ? undefined : v.warnOn.join(",");
  const strict = v.strictHostnames ? { strict_hostnames: "true" } : {};
  if (isPlainList(kind)) {
    const rp = v.rulePolicy ?? {};
    return {
      ...base,
      ...strict,
      format: v.format,
      category: v.category,
      domains_as: v.format === "plain" ? v.domainsAs : undefined,
      safety_check_against: warnOn,
      redirects: rp.redirects ?? undefined,
      client_rules: rp.client_rules ?? undefined,
      browser_changes: rp.browser_changes ?? undefined,
    };
  }
  if (kind === "misp-list") return { ...base, ...strict, category: v.category, safety_check_against: warnOn };
  return base;
}

/**
 * The query settings of `POST feeds/{id}/import` (api.md §7) where they apply: a plain list (or
 * JSON that is not an export) is read in the feed's format, so the form sends the format (and a
 * `plain` feed's `domains_as`) it showed, and core refuses the import (`422`) if the feed's
 * changed meanwhile; a MISP warninglist without `picket_feed` is one only for a
 * `misp-warninglist` feed. An export declares its own settings, which core compares with the
 * feed's.
 */
export function importIntoQuery(kind: ImportKind, feed: Pick<FeedDef, "format" | "format_options">): { format?: string; domains_as?: string; strict_hostnames?: boolean } {
  if (kind === "misp-list") return { format: "misp-warninglist", strict_hostnames: feed.format_options?.strict_hostnames ?? false };
  if (kind !== "list" && kind !== "json") return {};
  return { format: feed.format, domains_as: effectiveOptions(feed).domains_as, strict_hostnames: feed.format_options?.strict_hostnames ?? false };
}

/**
 * The effective `domains_as` value an export declares for a `plain` list, normalized to a string
 * so malformed non-string header values (e.g. `{"domains_as": 42}`) still trigger a mismatch and
 * render safely without crashing.
 */
export function declaredDomainsAs(declared: Pick<DeclaredSettings, "format" | "format_options"> | null | undefined): string | undefined {
  if (!declared?.format || declared.format !== "plain") return undefined;
  const opts = declared.format_options;
  const raw =
    opts && typeof opts === "object" && !Array.isArray(opts) && Object.hasOwn(opts, "domains_as")
      ? (opts as Record<string, unknown>).domains_as
      : undefined;
  if (raw === undefined || raw === null) return "exact";
  return typeof raw === "string" ? raw : JSON.stringify(raw);
}

/**
 * Why core would refuse an export for this feed (feeds/transfer.rs `same_format`), from what the
 * export declares: the format its entries were read in, and that format's effective options. An
 * export without `domains_as` and one that says `exact` are the same to a plain feed. Null when
 * they read alike, or when the export does not say its format (core decides).
 */
export function importMismatch(declared: Pick<DeclaredSettings, "format" | "format_options"> | null | undefined, feed: Pick<FeedDef, "format" | "format_options">): string | null {
  if (!declared?.format) return null;
  const ours = feed.format ?? "adblock";
  if (declared.format !== ours) return `The export's entries were read as ${declared.format} and this feed reads ${ours}: replacing and merging need the same format.`;
  const options = declared.format_options;
  const strict = options && typeof options === "object" && "strict_hostnames" in options ? options.strict_hostnames : false;
  if (strict !== (feed.format_options?.strict_hostnames ?? false)) return "The export and feed use different strict hostname settings.";
  const [a, b] = [declaredDomainsAs(declared), effectiveOptions(feed).domains_as];
  if (a !== b) return `The export's names match ${a ?? ""} and this feed's ${b ?? ""} (format_options.domains_as): replacing and merging need the same.`;
  return null;
}

// ---------------------------------------------------------------------------------------------
// Live defaults (#70; core's `config::feed_live`)

/** The key of a feed's resolved view: under its entity's, so whatever reads the entity again reads it too. */
export const feedResolvedKey = (id: string) => [...qk.entity("feeds", id), "resolved"] as const;

/** `GET feeds/{id}/resolved`: its intent, what it inherits, what it runs with, and where each setting comes from. */
export function getFeedResolved(id: string, signal?: AbortSignal): Promise<ResolvedView> {
  return unwrap(client.GET("/api/ui/v1/feeds/{id}/resolved", { params: { path: { id } }, signal }));
}

export function useResolvedFeed(id: string) {
  return useQuery({ queryKey: feedResolvedKey(id), queryFn: ({ signal }) => getFeedResolved(id, signal) });
}

/**
 * What a feed of this format, manual or a provider's, inherits (`POST feed-drafts/resolve`): a new
 * manual list's defaults, or a saved feed's after its format is changed (a plain list's
 * `domains_as`). Changes nothing.
 */
export function useFeedDraftResolved(format: string | undefined, provider: string | null | undefined, enabled = true) {
  return useQuery({
    queryKey: ["feed-resolve", format ?? "", provider ?? null],
    queryFn: () => unwrap(client.POST("/api/ui/v1/feed-drafts/resolve", { body: { format, provider: provider ?? null } as unknown as Record<string, never> })),
    enabled: enabled && !!format,
    placeholderData: keepPreviousData,
    retry: false,
  });
}
