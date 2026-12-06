// The demo's System area (DESIGN §10, area 5): what Overview, Status, Settings, Secrets, History
// and the password form read and save, in core's shapes. Settings are kept per stored key the way
// core keeps them; secrets can be stored and deleted, and a delete is refused while a provider
// names the secret; the password can be changed. A backup and a recovery are refused: the demo
// has no instance to back up, and a recovery would replace its data and restart core.
// Charts of core's own resources get plausible values, so limits and headroom have something to
// show. Nothing here pretends a change it does not make: what it cannot do is refused.
import type { components } from "../src/api/schema";
import type { SecretView } from "../src/api/types";
import { hex, iso, type DemoState } from "./seed";
import { providerView } from "../src/test/feed-core";
import { savedIntent } from "./lists";

interface Answer {
  status: number;
  body: unknown;
}
type Inner = (s: DemoState, method: string, rawPath: string, q: URLSearchParams, body: unknown, now: number) => Answer;
type Rec = Record<string, unknown>;

const ok = (body: unknown): Answer => ({ status: 200, body });
const done: Answer = { status: 204, body: undefined };
const refuse = (status: number, code: string, message: string, issues?: unknown[]): Answer => ({ status, body: { error: { code, message, ...(issues ? { issues } : {}) } } });
const page = <T>(items: T[]) => ({ items, next_cursor: null });

const QUEUE_WINDOWS = new Map([["1h", 3600], ["6h", 21600], ["24h", 86400], ["72h", 259200]]);

type Queue = Omit<components["schemas"]["QueueRow"], "dropped">;

function lightQueue(id: string, name: string, ready: number): Queue {
  return {
    id, name, lane: "light", ready, delayed: 0, in_flight: 0, oldest_ready_s: ready ? 2 : null,
    status: { state: ready ? "ready" : "idle", waiting_reason: null },
  };
}

const RUNNING_JOB = {
  kind: "feed_ingest", name: "Feed ingest", target: "hagezi-tif", priority: 1, base_priority: 1,
  phase: "Read feed entries", completed_steps: 2, wait_ms: 5,
};
const HEAVY_LANE: Queue = {
  id: "heavy", name: "Heavy lane", lane: "heavy", ready: 0, delayed: 0, in_flight: 1,
  oldest_ready_s: null, status: { state: "running", waiting_reason: null },
};
// Heavy kinds have their own detail view, even when no work of that kind is queued.
const IDLE_HEAVY_KINDS = [
  ["bundle_build", "Bundle builds and compaction"], ["feed_store_maintenance", "Feed store maintenance"],
  ["feed_rebuild", "Feed store rebuilds"], ["retention", "Retention"], ["feed_reingest", "Feed re-ingest"],
  ["feed_confirm", "Feed confirmations"], ["feed_regate", "Feed gate checks"], ["feed_accept", "Accepted feed runs"],
  ["feed_expire", "Feed expiry"], ["feed_import", "Feed imports"], ["feed_purge", "Feed purges"],
  ["browser_list", "Browser list builds"], ["tier_dry_run", "Tier dry runs"], ["cold_share", "Cold share checks"],
  ["warnings_recheck", "Warning checks"], ["warnings_resolve", "Warning resolution"], ["verdict_base", "Verdict set bases"],
  ["verdict_delta", "Verdict set deltas"],
] as const;
const QUEUE_ROWS: Queue[] = [
  lightQueue("light", "Light lane", 2), HEAVY_LANE,
  lightQueue("crosscheck", "Cross-check", 0), lightQueue("dnssec", "DNSSEC validation", 6),
  lightQueue("lookup", "Async lookups", 0), lightQueue("attribution", "Log analysis", 14),
  lightQueue("feed_check", "Feed checks", 0), lightQueue("retro_match", "Retro-match", 0),
  { ...HEAVY_LANE, id: RUNNING_JOB.kind, name: RUNNING_JOB.name },
  ...IDLE_HEAVY_KINDS.map(([id, name]): Queue => ({
    ...HEAVY_LANE, id, name, in_flight: 0, status: { state: "idle", waiting_reason: null },
  })),
];

function queues(window: string, now: number, id?: string): Answer {
  const rows = QUEUE_ROWS.map(queue => ["attribution", "retro_match"].includes(queue.id) ? { ...queue, sampled_at: iso(now) } : queue);
  const row = rows.find(queue => queue.id === id);
  if (id !== undefined && !row) return refuse(404, "not_found", "unknown queue");
  const seconds = QUEUE_WINDOWS.get(window);
  if (seconds === undefined) return refuse(400, "bad_request", "window is 1h, 6h, 24h or 72h");
  const dropped = { window_s: seconds, by_reason: {} };
  if (!row) return ok(rows.map(queue => ({ ...queue, dropped })));
  const running = row.in_flight > 0 ? RUNNING_JOB : null;
  const detail: components["schemas"]["QueueDetail"] = {
    ...row, dropped, retries: 0, next_retry: null,
    wait_ms: running?.wait_ms ?? null, run_ms: null,
    heavy: row.lane === "heavy" ? { running, waiting: [], waiting_total: 0 } : null,
  };
  return ok(detail);
}

const MIB = 1024 * 1024;

interface SystemState {
  /** The settings as stored: core's captured ones with the demo's saves applied. */
  settings: Rec;
  /** The captured settings, for a key that is reset. */
  fresh: Rec;
  secrets: { name: string; has_value: boolean }[];
}

const states = new WeakMap<DemoState, SystemState>();

function system(s: DemoState): SystemState {
  let st = states.get(s);
  if (!st) {
    const fresh = structuredClone((s.fixtures["/settings"] as { settings: Rec }).settings);
    st = {
      fresh,
      settings: structuredClone(fresh),
      secrets: DEMO_SECRETS.map((name) => ({ name, has_value: name !== "quad9_key" })),
    };
    states.set(s, st);
  }
  return st;
}

/**
 * The demo's stored secrets: enough (52) that the secret picker shows the many-secrets case, one
 * without a value (`quad9_key`). The GitHub provider uses `github_token`.
 */
export const DEMO_SECRETS = [
  "github_token",
  "old_api_key",
  "quad9_key",
  "proxy-user",
  "proxy-password",
  "threat_api_token",
  "feed_api_key",
  "aws_access_key_id",
  "aws_secret_key",
  ...["abuseipdb", "alienvault", "censys", "crowdsec", "greynoise", "hybrid_analysis", "ipinfo", "maxmind", "misp", "opencti", "phishtank", "pulsedive", "safebrowsing", "securitytrails", "shodan", "spamhaus", "threatfox", "urlhaus", "urlscan", "virustotal", "whoisxml"].map((v) => `${v}_key`),
  ...["cabin", "home", "office"].flatMap((site) => [`${site}-proxy-user`, `${site}-proxy-password`]),
  ...["partner_a", "partner_b", "partner_c", "partner_d", "partner_e", "partner_f", "partner_g"].map((p) => `${p}_feed_token`),
  ...["s3_lists", "sqs_lists", "sqs_staging"].flatMap((q) => [`${q}_access_key`, `${q}_secret_key`]),
  "webhook_signing_key",
  "nextdns_api_key",
];

/** The settings core stores as one value each although they are objects (settings.rs `KEYS`). */
const WHOLE = new Set(["crosscheck", "resolver", "default_profile"]);

/** Applies a nested partial settings object the way core does: each named key replaced, `null` back to the default. */
function applyPatch(st: SystemState, patch: Rec) {
  for (const [section, v] of Object.entries(patch)) {
    if (WHOLE.has(section) || v === null || typeof v !== "object" || Array.isArray(v)) {
      st.settings[section] = v === null ? structuredClone(st.fresh[section]) : v;
      continue;
    }
    const now = { ...((st.settings[section] as Rec | undefined) ?? {}) };
    for (const [field, value] of Object.entries(v as Rec)) now[field] = value === null ? structuredClone((st.fresh[section] as Rec | undefined)?.[field]) : value;
    st.settings[section] = now;
  }
}

/** What core refuses of a settings patch, as far as the demo checks: a port out of range. */
function settingsIssues(patch: Rec) {
  const issues: unknown[] = [];
  for (const key of ["web.port", "web.http_redirect_port", "edge_api.port"]) {
    const [section, field] = key.split(".");
    const v = (patch[section] as Rec | null | undefined)?.[field];
    if (v === undefined || v === null) continue;
    if (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 65_535) issues.push({ severity: "error", entity: "settings", id: key, field: null, code: "bad_setting", message: `${key} must be a port from 1 to 65535` });
  }
  return issues;
}

/** The secret names a value refers to as `${secret:name}`. */
function refs(value: unknown, out = new Set<string>()): Set<string> {
  if (typeof value === "string") for (const m of value.matchAll(/\$\{secret:([^}]*)\}/g)) out.add(m[1]);
  else if (Array.isArray(value)) for (const v of value) refs(v, out);
  else if (value !== null && typeof value === "object") for (const v of Object.values(value)) refs(v, out);
  return out;
}

/**
 * The demo's GitHub provider signs in with a stored token, so one secret is in use. A provider
 * saved in the demo is what its save set (#70): a token taken out there stays out.
 */
const tokenOf =
  (s: DemoState) =>
  (p: Rec): Rec => {
    const id = typeof p.id === "string" ? p.id : "";
    if (p.module !== "github" || savedIntent(s, "feed-providers", id)) return p;
    return { ...p, config: { ...(p.config as Rec), token: "${secret:github_token}" } };
  };

/** A chart line of plausible values around `base`, one point per step, ending now. */
function line(name: string, labels: Record<string, string>, q: URLSearchParams, now: number, base: number, shape: (i: number, n: number) => number) {
  const span = ({ "1h": 3600, "6h": 21_600, "24h": 86_400, "72h": 259_200, "7d": 604_800, "30d": 2_592_000 } as Record<string, number>)[q.get("window") ?? "24h"] ?? 86_400;
  const step = span <= 3600 ? 60 : span <= 21_600 ? 300 : span <= 86_400 ? 900 : 3600;
  const start = Math.floor((now / 1000 - span) / step) * step;
  const n = Math.ceil(span / step);
  return { step, line: { name, labels, edge: null, points: Array.from({ length: n }, (_, i) => [start + i * step, Math.max(0, Math.round(base * shape(i, n)))] as [number, number]) } };
}

const flat = (wobble: number, phase = 0) => (i: number) => 1 + Math.sin(i * 0.37 + phase) * wobble;
const growing = (by: number) => (i: number, n: number) => 1 + (by * i) / Math.max(1, n - 1);

/** A line core keeps per edge: the edge is the line's own, as core answers it. */
function perEdge(name: string, edge: string, q: URLSearchParams, now: number, base: number, shape: (i: number, n: number) => number): ReturnType<typeof line> {
  const made = line(name, { edge }, q, now, base, shape);
  return { ...made, line: { ...made.line, edge } as unknown as typeof made.line };
}

/** The series of core's own state the demo gives values to. Any other series is the inner answer's. */
const CORE_SERIES: Record<string, (q: URLSearchParams, now: number) => ReturnType<typeof line>[]> = {
  core_rss: (q, now) => [line("core_rss", {}, q, now, 182 * MIB, flat(0.04))],
  core_cpu_ms: (q, now) => [line("core_cpu_ms", {}, q, now, 4_200, flat(0.5))],
  core_disk_used: (q, now) => [line("core_disk_used", {}, q, now, 2_300 * MIB, growing(0.03))],
  core_disk_free: (q, now) => [line("core_disk_free", {}, q, now, 41_000 * MIB, growing(-0.002))],
  db_bytes: (q, now) => [line("db_bytes", { db: "core" }, q, now, 38 * MIB, growing(0.01)), line("db_bytes", { db: "metrics" }, q, now, 410 * MIB, growing(0.02)), line("db_bytes", { db: "logs" }, q, now, 1_640 * MIB, growing(0.04))],
  evidence_bytes: (q, now) => [line("evidence_bytes", {}, q, now, 44 * MIB, growing(0.12))],
  // The log pipeline: records core took from each edge, and the names sent only for its checks
  // (#186: queries of profiles that do not log them; Office logs blocked and problem queries only).
  log_records: (q, now) => [perEdge("log_records", "e-home", q, now, 5_400, flat(0.3)), perEdge("log_records", "e-office", q, now, 310, flat(0.4, 1))],
  log_checks: (q, now) => [perEdge("log_checks", "e-home", q, now, 140, flat(0.5, 2)), perEdge("log_checks", "e-office", q, now, 1_250, flat(0.35, 3))],
  // The last maintenance of core.db, in bytes (retention.rs): it frees down to the reserve.
  core_db_maintenance: (q, now) =>
    (
      [
        ["free_before", 9 * MIB, flat(0.25)],
        ["freed", 3 * MIB, flat(0.6)],
        ["free_after", 6 * MIB, flat(0.05)],
        ["reserve", 6 * MIB, flat(0.05)],
        ["build_work", 5 * MIB, flat(0.1, 1)],
        ["wal_before", 4 * MIB, flat(0.5, 2)],
        ["wal_after", 0, flat(0)],
      ] as const
    ).map(([measure, base, shape]) => line("core_db_maintenance", { measure }, q, now, base, shape)),
  // The attribution self-check, by result and reason (logs/attribution.rs).
  attribution_self_checks: (q, now) =>
    (
      [
        ["ok", "", 78],
        ["unverified", "no_key", 2],
        ["skipped", "unavailable", 1],
      ] as const
    ).map(([result, reason, base], k) => line("attribution_self_checks", { result, reason }, q, now, base, flat(0.3, k))),
  queue_depth: (q, now) => QUEUE_ROWS.filter(row => row.lane === "light" || row.id === "heavy")
    .map((row, k) => line("queue_depth", { queue: row.id }, q, now, row.ready + row.in_flight, flat(0.8, k))),
  "job_ms.p50": (q, now) => ["feed_ingest", "bundle_build"].map((kind, k) => line("job_ms.p50", { kind }, q, now, [900, 2_400][k], flat(0.2, k))),
  "job_ms.p99": (q, now) => ["feed_ingest", "bundle_build"].map((kind, k) => line("job_ms.p99", { kind }, q, now, [3_800, 9_500][k], flat(0.3, k))),
  // The totals Overview computes, in proportion to each other.
  queries: (q, now) => [line("queries", {}, q, now, 82, flat(0.3))],
  cache_hits: (q, now) => [line("cache_hits", {}, q, now, 51, flat(0.3))],
  cache_misses: (q, now) => [line("cache_misses", {}, q, now, 24, flat(0.3, 1))],
  "by_decision.block": (q, now) => [line("by_decision.block", {}, q, now, 11, flat(0.4, 2))],
  "latency_us.p50": (q, now) => [line("latency_us.p50", {}, q, now, 900, flat(0.2))],
  "latency_us.p99": (q, now) => [line("latency_us.p99", {}, q, now, 14_000, flat(0.3, 1))],
  stale_served: (q, now) => [line("stale_served", {}, q, now, 1, (i) => (i % 37 === 0 ? 1 : 0))],
  queries_by_transport: (q, now) => ["udp", "dot", "doh"].map((transport, k) => line("queries_by_transport", { transport }, q, now, [40, 9, 22][k], flat(0.4, k))),
  "upstream.queries": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.queries", { upstream }, q, now, [30, 11][k], flat(0.4, k))),
  "upstream.hedges": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.hedges", { upstream }, q, now, [1, 2][k], flat(0.9, k))),
  "upstream.errors": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.errors", { upstream }, q, now, [0, 1][k], flat(0.9, k))),
  "upstream.rtt_ms.p50": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.rtt_ms.p50", { upstream }, q, now, [14, 19][k], flat(0.15, k))),
  "upstream.rtt_ms.p99": (q, now) => ["cloudflare--doh-v4a", "cloudflare--dot-v4a"].map((upstream, k) => line("upstream.rtt_ms.p99", { upstream }, q, now, [61, 88][k], flat(0.25, k))),
  "upstream.scrubbed": (q, now) => [line("upstream.scrubbed", { upstream: "cloudflare--doh-v4a", reason: "padding" }, q, now, 30, flat(0.4))],
};

/**
 * The demo's API with the System area: `inner` answers everything this does not, and gives the
 * answers this adds to.
 */
export function withSystem(inner: Inner): Inner {
  return (s, method, rawPath, q, body, now) => {
    const st = system(s);
    const path = rawPath.replace(/\/$/, "") || "/";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);
    /** The settings view: the inner one with the stored settings. Sections another part of the demo keeps (the default profile, the LAN CA's zones) stay its own. */
    const settingsView = (): Answer => {
      const a = inner(s, "GET", "/settings", new URLSearchParams(), undefined, now);
      if (a.status !== 200) return a;
      const v = a.body as { settings: Rec };
      return ok({ ...v, settings: { ...st.settings, default_profile: v.settings.default_profile, lanca: v.settings.lanca } });
    };

    if (method === "GET") {
      if (seg[0] === "queues" && seg.length <= 2) return queues(q.get("window") ?? "24h", now, seg[1]);
      if (path === "/secrets") {
        const items = st.secrets.map((secret): SecretView => ({
          ...secret,
          reference: `\${secret:${secret.name}}`,
          source: "local",
          writable: true,
          edges: [],
        }));
        return ok(page(items));
      }
      if (path === "/config/issues") {
        return ok(page([{ severity: "warning", entity: "profile", id: "guests", field: null, code: "unused", message: "no client entry uses this profile, so it filters nothing" }]));
      }
      if (path === "/jobs") return ok({ light_depth: 2, light_dropped: 0, heavy_depth: 1, heavy_dropped: 0, heavy_completed: 214, heavy_failed: 1, heavy_running: `${RUNNING_JOB.kind}:${RUNNING_JOB.target}` });
      if (path === "/dnssec/queue") return ok({ items: [], depth: 6, crosscheck_depth: 0, crosscheck_items: [] });
      // No recovery ever ran here (decision record 0240); a backup is refused.
      if (path === "/instance/recovery") {
        const dataset = (s.fixtures["/identity"] as { dataset?: string } | undefined)?.dataset ?? "d-0000000000000001";
        return ok({ current: null, recent: [], restarting: false, dataset });
      }
      if (path === "/instance/backup") return refuse(403, "forbidden", "the demo has no instance to back up");
      if (path === "/settings") return settingsView();
      const a = inner(s, method, rawPath, q, body, now);
      if (a.status !== 200) return a;
      if (path === "/feed-providers") return ok({ ...(a.body as Rec), items: ((a.body as { items: Rec[] }).items ?? []).map(tokenOf(s)) });
      if (seg[0] === "feed-providers" && seg.length === 2) return ok(tokenOf(s)(a.body as Rec));
      // Its view (#70) holds the token too, set here.
      // A provider not saved in the demo: its view holds the token too, set here. A saved one's
      // view is its saved intent's.
      if (seg[0] === "feed-providers" && seg[2] === "resolved" && !savedIntent(s, "feed-providers", seg[1] ?? "")) {
        const inner2 = inner(s, method, `/feed-providers/${seg[1]}`, q, body, now);
        if (inner2.status === 200) return ok(providerView(tokenOf(s)(inner2.body as Rec)));
      }
      if (path === "/metrics") {
        const m = a.body as { step_s: number; series: { name: string }[] };
        const names = (q.get("series") ?? "").split(",").filter((n) => n in CORE_SERIES);
        if (names.length === 0) return a;
        const made = names.flatMap((n) => CORE_SERIES[n](q, now));
        return ok({ ...m, series: [...m.series.filter((l) => !names.includes(l.name)), ...made.map((x) => x.line)] });
      }
      return a;
    }

    if (method === "PUT" && path === "/settings") {
      const patch = { ...(body as Rec) };
      // The default profile and the LAN CA's zones are changed on their own pages (demo/api.ts, demo/network.ts).
      if ("default_profile" in patch || "lanca" in patch) return inner(s, method, rawPath, q, body, now);
      const issues = settingsIssues(patch);
      if (issues.length > 0) return refuse(422, "invalid", "the settings were refused", issues);
      applyPatch(st, patch);
      return settingsView();
    }

    if (seg[0] === "secrets" && seg.length === 2) {
      const name = seg[1];
      const at = st.secrets.findIndex((x) => x.name === name);
      if (method === "PUT") {
        if (!/^[a-z0-9_-]{1,64}$/.test(name)) return refuse(422, "invalid", "a secret's name is 1 to 64 of a-z, 0-9, - and _");
        if (typeof (body as { value?: unknown } | undefined)?.value !== "string" || (body as { value: string }).value === "") return refuse(422, "invalid", "a secret's value must not be empty");
        if (at >= 0) st.secrets[at] = { name, has_value: true };
        else st.secrets.push({ name, has_value: true });
        return done;
      }
      if (method === "DELETE") {
        if (at < 0) return refuse(404, "not_found", "no such secret");
        const providers = inner(s, "GET", "/feed-providers", new URLSearchParams(), undefined, now).body as { items?: Rec[] } | undefined;
        const user = (providers?.items ?? []).map(tokenOf(s)).find((p) => refs([p.config, p.trigger]).has(name));
        if (user) return refuse(409, "conflict", `feed provider ${String(user.id)} refers to the secret ${name}`);
        st.secrets.splice(at, 1);
        return done;
      }
    }

    if (method === "POST" && path === "/instance/recovery") {
      return refuse(403, "forbidden", "the demo doesn't recover an instance: a recovery replaces core's data and restarts it");
    }

    if (method === "POST" && path === "/account/password") {
      const b = body as { current?: string; new?: string } | undefined;
      // Any current password is taken, except the word "wrong", to show core's refusal.
      if (b?.current === "wrong") return refuse(403, "forbidden", "the current password is wrong");
      if (typeof b?.new !== "string" || b.new.length < 12) return refuse(422, "invalid", "the password needs at least 12 characters");
      return done;
    }

    return inner(s, method, rawPath, q, body, now);
  };
}

/**
 * The settings' `version` as core gives one (A-50): it changes with every write that changes a
 * value, a LAN CA rotation included. A write that names another version as its
 * base (`?base_version=`) is refused with `409 settings_changed` and changes nothing. Wraps the
 * whole demo, so every part's settings count.
 */
export function withSettingsVersion(inner: Inner): Inner {
  const versionOf = (settings: unknown) => hex(`settings:${JSON.stringify(settings)}`, 16);
  return (s, method, rawPath, q, body, now) => {
    if ((rawPath.replace(/\/$/, "") || "/") !== "/settings") return inner(s, method, rawPath, q, body, now);
    const base = q.get("base_version");
    if (method === "PUT" && base !== null) {
      const cur = inner(s, "GET", "/settings", new URLSearchParams(), undefined, now);
      const has = cur.status === 200 ? versionOf((cur.body as { settings: unknown }).settings) : null;
      if (has !== null && has !== base) return refuse(409, "settings_changed", `the settings changed since they were read (version ${base}, now ${has}); load them again and make the change on the current values. Nothing changed`);
    }
    const a = inner(s, method, rawPath, q, body, now);
    const view = a.body as { settings?: unknown } | undefined;
    return a.status === 200 && view?.settings !== undefined ? ok({ ...view, version: versionOf(view.settings) }) : a;
  };
}
