// The settings of Picket itself as the Settings page shows them (DESIGN §6.3, §11): one entry per
// setting core stores (settings.rs `KEYS`), with its label, what it does, the tab it is on, when a
// change takes effect and what core accepts. The page is built from these entries and no schema
// form: a setting core adds fails `model.test.ts` until it is given words here.
//
// Core stores one row per key and a save replaces a key's value whole (`crosscheck`, `resolver`
// and `alerts.delays` are one key each): the page sends each changed key whole. Core answers
// the value in effect, a default the same as a value typed in (API-NEEDS A-11), so "Default" here
// means "equal to the default core's OpenAPI document states". Reset is the one way to remove a
// stored value: it sends `null` for the key, and the setting then follows core's default, also
// when a later version changes it. A value typed in that happens to equal the default is sent as
// typed.
import type { Issue, SettingsView, SourceRef } from "@/api/types";
import { ApiError } from "@/api/errors";
import { formatSeconds, parseDuration } from "@/lib/format";
import { deepEqual } from "@/lib/merge";
import { isSchemaDefault, schemaDefault } from "@/lib/provenance";
import { isAddressOrRange } from "@/components/patterns/inputs";
import { refWords } from "@/features/profiles/model";
import { delayLabel } from "./alert-delays";

export type Settings = SettingsView["settings"];

/** The tabs of Settings, in order. The first is the bare address. */
export const SETTINGS_TABS = [
  { id: "identity", label: "Identity" },
  { id: "web", label: "Access" },
  { id: "password", label: "Password" },
  { id: "retention", label: "Retention" },
  { id: "alerts", label: "Alerts" },
  { id: "dnssec", label: "Audits" },
  { id: "feeds", label: "Downloads and lookups" },
  { id: "edges", label: "Edges" },
  { id: "export", label: "Backup and recovery" },
] as const;

export type SettingsTab = (typeof SETTINGS_TABS)[number]["id"];

/** The tabs whose settings share one draft and one save. The others act on their own. */
export const FORM_TABS: readonly SettingsTab[] = ["web", "retention", "alerts", "dnssec", "feeds", "edges"];

/** Tab ids of the old Settings page that links and bookmarks may still carry. */
export const OLD_TABS: Record<string, SettingsTab> = { resolver: "feeds", crosscheck: "dnssec" };

/** When a saved change takes effect, where that is not "at once". */
export type Applies = "restart" | "sessions";

/**
 * In words. Core's document says when the session limits apply (in their descriptions, which
 * `model.test.ts` checks still say so); that the ports and the certificate are read when core
 * starts is known from core's source only, until its document states it (API-NEEDS A-12).
 */
export const APPLIES_TEXT: Record<Applies, string> = {
  restart: "Takes effect when picket-core is restarted. Until then core keeps using the previous value.",
  sessions: "Takes effect at once, for sign-ins that are already open too.",
};

export type Control =
  | { kind: "port" }
  | { kind: "optional-port" }
  /** `maxS` null: core sets no upper bound. */
  | { kind: "duration"; units: readonly ("s" | "m" | "h" | "d")[]; minS: number; maxS: number | null; range: string }
  | { kind: "int"; unit: string; min: number; max: number }
  /** References to networks (decision record 0220, "Networks"); `empty` says what none means. */
  | { kind: "networks"; empty: string; purpose: string }
  /** IP addresses as literals, no ranges (settings.rs `normalize_web_addresses`). */
  | { kind: "addresses"; placeholder?: string }
  | { kind: "names"; placeholder?: string }
  | { kind: "path" }
  /** Drawn by the tab itself. */
  | { kind: "custom" };

export interface SettingDef {
  /** Core's key (settings.rs `KEYS`): the unit a save names, and the one core's refusals name. */
  key: string;
  tab: SettingsTab;
  label: string;
  help: string;
  control: Control;
  applies?: Applies;
}

const RETENTION: Control = { kind: "duration", units: ["h", "d"], minS: 3600, maxS: 366 * 86_400, range: "between 1 hour and 366 days" };
/** settings.rs `check_window`: the bounds of both audits' "again after" times. */
export const WINDOW_S = { min: 60, max: 30 * 86_400 };
const WINDOW: Control = { kind: "duration", units: ["m", "h", "d"], minS: WINDOW_S.min, maxS: WINDOW_S.max, range: "between 1 minute and 30 days" };
const RATE: Control = { kind: "int", unit: "requests per minute", min: 1, max: 100_000 };

const retention = (name: string, label: string, help: string): SettingDef => ({ key: `retention.${name}`, tab: "retention", label, help, control: RETENTION });

export const SETTINGS: SettingDef[] = [
  // Access
  { key: "web.port", tab: "web", label: "Web port", help: "The port this page, the API, browser lists and the health check are served on.", control: { kind: "port" }, applies: "restart" },
  { key: "web.tls", tab: "web", label: "HTTPS certificate", help: "How the web port is secured.", control: { kind: "custom" }, applies: "restart" },
  { key: "web.cert_file", tab: "web", label: "Certificate file", help: "The PEM certificate chain, as an absolute path on the machine core runs on.", control: { kind: "path" }, applies: "restart" },
  { key: "web.key_file", tab: "web", label: "Private key file", help: "The PEM private key that belongs to the certificate, as an absolute path on the machine core runs on.", control: { kind: "path" }, applies: "restart" },
  { key: "web.names", tab: "web", label: "Names of this server", help: "DNS names people open this page by. They must be under one of the LAN CA's zones. The managed certificate is issued for them, and requests for any other name are refused.", control: { kind: "names", placeholder: "picket.home.arpa" } },
  { key: "web.addresses", tab: "web", label: "Extra addresses of this server", help: "IP addresses this server is reached at that it does not have itself, such as a forwarded or translated address. Private addresses are also put into the managed certificate; a public address needs a certificate file or a name.", control: { kind: "addresses", placeholder: "192.168.1.10" } },
  { key: "web.http_port", tab: "web", label: "Plain HTTP port for lists", help: "An extra port without encryption that serves only browser lists and the LAN CA certificate, for devices that do not trust the LAN CA yet. Leave empty to have none.", control: { kind: "optional-port" }, applies: "restart" },
  { key: "web.allow_networks", tab: "web", label: "Who may open this page", help: "Networks allowed to reach this page, the API and the health check. Everything else is refused.", control: { kind: "networks", empty: "Nobody: every request is refused", purpose: "Requests from these networks' addresses may reach this page, the API and the health check. Everything else is refused, this browser included if it is not on one of them." } },
  { key: "lists.allow_networks", tab: "web", label: "Who may download lists", help: "Networks allowed to download browser lists, the LAN CA certificate and the browser extension.", control: { kind: "networks", empty: "Nobody: downloads are refused", purpose: "Devices on these networks may download browser lists, the LAN CA certificate and the browser extension." } },
  { key: "metrics.allow_networks", tab: "web", label: "Who may read the metrics export", help: "Networks allowed to read the metrics export for monitoring systems (/metrics). With none, the export is off.", control: { kind: "networks", empty: "Nobody: the export is off", purpose: "Monitoring systems on these networks may read /metrics. With none, the export is off." } },
  { key: "web.session_idle", tab: "web", label: "Sign out after inactivity", help: "A sign-in ends this long after its last request from any open tab. Live updates do not count as activity.", control: { kind: "duration", units: ["m", "h", "d"], minS: 300, maxS: 7 * 86_400, range: "between 5 minutes and 7 days" }, applies: "sessions" },
  { key: "web.session_lifetime", tab: "web", label: "Longest sign-in", help: "A sign-in ends this long after it began, however active it is. At least the inactivity time.", control: { kind: "duration", units: ["m", "h", "d"], minS: 300, maxS: 30 * 86_400, range: "at least the inactivity time and at most 30 days" }, applies: "sessions" },
  { key: "edge_api.port", tab: "web", label: "Edge port", help: "The port edges connect to. Edges that are already set up keep using the port they were given: change it only together with them.", control: { kind: "port" }, applies: "restart" },
  // Retention
  retention("query_logs", "Query log", "Recorded queries with their attribution and what would have been blocked. Also how long published configurations and what edges could not yet send are kept."),
  retention("metrics", "Charts", "The series behind every chart. A chart cannot look further back than this."),
  retention("bundle_versions", "Old bundle versions", "Versions of bundles and lookup verdicts, counted from when the last edge stopped using them."),
  retention("raw_downloads", "Earlier feed downloads", "How long a feed's earlier downloads may be kept, to compare an update with the ones before. The download a feed's entries were last read from is always kept."),
  {
    key: "retention.raw_downloads_previous",
    tab: "retention",
    label: "Earlier downloads kept per feed",
    help: "The most earlier downloads a feed keeps beside the one its entries were last read from. With 0, an update cannot be compared with the one before, and damaged entries can be rebuilt from the current download only.",
    control: { kind: "int", unit: "files", min: 0, max: 64 },
  },
  retention("feed_entries", "Removed feed entries", "Entries a feed no longer contains, kept so a found-later check can still name the feed."),
  retention("feed_runs", "Feed download history", "The record of each download and what it changed."),
  retention("feed_checks", "Feed check history", "The record of each check for new content, which feed schedules are learned from."),
  retention("lookup_blocks", "Lookup provider blocks", "Queries a lookup provider blocked."),
  retention("dnssec_results", "DNSSEC audit results", "The outcome of each audited answer."),
  retention("temp_allows", "Ended temporary allows", "Temporary allows after they ended or were revoked."),
  retention("config_changes", "Change history", "The record of who changed which setting or object (Settings, History)."),
  retention("edge_events", "Edge events", "What edges reported about themselves: restarts, updates, failures."),
  retention("safety_findings", "Resolved list findings", "List safety findings and policy drops after they were resolved."),
  // Alerts
  { key: "alerts.delays", tab: "alerts", label: "Delay before alerting", help: "How long a condition must hold before its alert opens.", control: { kind: "custom" } },
  { key: "alerts.feed_stale_days", tab: "alerts", label: "Unchanged-feed alert, accepted false alarms", help: "A feed is reported as not changing when its content stays the same for longer than its own history makes likely. This sets how rarely that may be a false alarm: about one per feed in this many days. A larger number alerts later.", control: { kind: "int", unit: "days per false alarm", min: 1, max: 3650 } },
  { key: "alerts.evidence_per_alert", tab: "alerts", label: "Evidence kept per alert", help: "The most query records kept as evidence with one alert. Evidence stays with the alert until the alert is deleted, past the query log's retention.", control: { kind: "int", unit: "records", min: 10, max: 100_000 } },
  { key: "alerts.evidence_total_mib", tab: "alerts", label: "Evidence storage limit", help: "The most disk space all alert evidence may use. When it is full, new alerts keep no evidence, and an alert says so.", control: { kind: "int", unit: "MiB", min: 1, max: 65_536 } },
  // Audits
  { key: "dnssec.audit.enabled", tab: "dnssec", label: "DNSSEC audit", help: "Core checks the DNSSEC signatures of answers devices already received, and alerts when one fails. It never delays or changes an answer.", control: { kind: "custom" } },
  { key: "dnssec.group", tab: "dnssec", label: "Upstream group that answers the audit", help: "Core asks this group's upstreams itself for the keys that sign each audited answer, over DNS over TLS or DNS over HTTPS. No edge is involved.", control: { kind: "custom" } },
  { key: "dnssec.dedupe_window", tab: "dnssec", label: "Audit the same answer again after", help: "An answer already audited is not audited again within this time.", control: WINDOW },
  { key: "dnssec.max_per_minute", tab: "dnssec", label: "Audit lookup limit", help: "The most lookups per minute the audit may make. Answers beyond it wait in the queue.", control: RATE },
  { key: "crosscheck", tab: "dnssec", label: "Cross-check", help: "DNSSEC cannot prove answers in unsigned zones. With the cross-check on, core asks an independent resolver about answers that look like an upstream blocking or redirecting a name, and alerts when the two disagree.", control: { kind: "custom" } },
  // Downloads and lookups
  { key: "resolver", tab: "feeds", label: "Resolver for Picket's own lookups", help: "How core finds the servers of feeds and lookup providers.", control: { kind: "custom" } },
  { key: "feeds.max_download_mib", tab: "feeds", label: "Largest feed download", help: "A feed file larger than this, counted after decompression, is refused. It also bounds a file imported by hand.", control: { kind: "int", unit: "MiB", min: 1, max: 4096 } },
  { key: "feeds.max_per_provider", tab: "feeds", label: "Most feeds per provider", help: "A feed provider that lists more files than this gets only this many feeds, and an alert says so.", control: { kind: "int", unit: "feeds", min: 1, max: 1000 } },
  { key: "lookups.verdict_delta_s", tab: "feeds", label: "Send new lookup verdicts to edges every", help: "How often verdicts from lookup providers that changed are sent to edges. Shorter reacts faster and sends more often.", control: { kind: "int", unit: "seconds", min: 10, max: 86_400 } },
  { key: "lists.profile_recheck_interval", tab: "feeds", label: "Rebuild browser lists at most every", help: "A browser list is trimmed to the names that still resolve. This is the most often a DNS change rebuilds it.", control: { kind: "duration", units: ["m", "h", "d"], minS: 60, maxS: null, range: "of at least 1 minute" } },
  // Edges
  { key: "edges.min_firmware", tab: "edges", label: "Oldest supported UniFi OS", help: "An edge on a device with older UniFi OS than this is reported as unsupported. A Picket release can raise the minimum; it cannot be set lower than the release's own.", control: { kind: "custom" } },
];

/**
 * Settings core stores that this page shows without a control: what changing them means is
 * decided elsewhere. The LAN CA's zones make a new root (the LAN CA page); the default profile is
 * an assignment (Devices).
 */
export const MANAGED_KEYS = ["lanca.zones", "default_profile"] as const;

export const SETTING: Record<string, SettingDef> = Object.fromEntries(SETTINGS.map((s) => [s.key, s]));

/** Field path → label, for a form's error summary. */
export const LABELS: Record<string, string> = Object.fromEntries(SETTINGS.map((s) => [s.key, s.label]));

/** A form's values: each setting by its key, and under `RESET` the keys Reset was pressed for. */
export type Values = Record<string, unknown>;

/** The keys whose stored value the save removes (`null`): set by Reset, cleared by editing the setting again. */
export const RESET = "$reset";

export const resetKeys = (v: Values): string[] => (v[RESET] as string[] | undefined) ?? [];

function at(obj: unknown, key: string): unknown {
  let cur = obj;
  for (const k of key.split(".")) {
    if (cur === null || typeof cur !== "object" || !Object.hasOwn(cur, k)) return undefined;
    cur = Object.getOwnPropertyDescriptor(cur, k)?.value;
  }
  return cur;
}

/** The default core's OpenAPI document states for a setting. */
export function defaultOf(key: string): unknown {
  return schemaDefault("Settings", key);
}

/** Each setting's value in effect: what core answered, or its default for a key the answer leaves out. */
export function valuesOf(settings: Settings): Values {
  const out: Values = {};
  for (const s of SETTINGS) {
    const v = at(settings, s.key);
    out[s.key] = v === undefined ? defaultOf(s.key) : v;
  }
  out[RESET] = [];
  return out;
}

const isDuration = (key: string) => SETTING[key]?.control.kind === "duration";

/** Whether two values of a setting mean the same to core (`3d` and `72h` do). */
export function sameValue(key: string, a: unknown, b: unknown): boolean {
  if (isDuration(key)) {
    const [x, y] = [parseDuration(a as string), parseDuration(b as string)];
    if (x !== null && y !== null) return x === y;
  }
  return deepEqual(a, b);
}

/** Whether a value is what core would use with nothing stored. */
export function isDefault(key: string, value: unknown): boolean {
  if (isDuration(key)) return sameValue(key, value, defaultOf(key));
  return isSchemaDefault("Settings", key, value);
}

/** A value of a setting in words, where its control has plain ones (a number, a duration, a list, a switch). Undefined for a structured value. */
export function valueWords(key: string, value: unknown): string | undefined {
  const c = SETTING[key]?.control;
  if (!c) return undefined;
  if (c.kind === "duration") return typeof value === "string" ? formatSeconds(parseDuration(value)) : undefined;
  if (c.kind === "int") return `${Number(value).toLocaleString("en-US")} ${c.unit}`;
  if (c.kind === "port") return typeof value === "number" || typeof value === "string" ? String(value) : "";
  if (c.kind === "optional-port") return value === null ? "no port" : typeof value === "number" || typeof value === "string" ? String(value) : "";
  if (c.kind === "networks") return Array.isArray(value) && value.length > 0 ? (value as SourceRef[]).map(refWords).join(", ") : "none";
  if (c.kind === "addresses" || c.kind === "names") return Array.isArray(value) && value.length > 0 ? value.join(", ") : "none";
  if (c.kind === "path") return value === null ? "none" : typeof value === "string" ? value : "";
  if (typeof value === "boolean") return value ? "on" : "off";
  return undefined;
}

/** A setting's default in words, for "Default would be …". Undefined when words would not help (a structured value). */
export function defaultWords(key: string): string | undefined {
  if (!SETTING[key]) return undefined;
  if (key === "web.tls") return "a certificate from the LAN CA";
  if (key === "dnssec.group") return "the Cloudflare group";
  if (key === "resolver") return "the host's resolver";
  return valueWords(key, defaultOf(key));
}

/** The keys whose value differs between two sets of values. */
export function changedKeys(base: Values, values: Values): string[] {
  return SETTINGS.map((s) => s.key).filter((k) => !sameValue(k, base[k], values[k]));
}

/**
 * What a save sends for each changed key: its whole value, or `null` (remove the stored row) for
 * a key that was Reset and still holds the default.
 */
export function changesOf(base: Values, values: Values): Record<string, unknown> {
  const reset = resetKeys(values);
  return Object.fromEntries(changedKeys(base, values).map((k) => [k, reset.includes(k) && isDefault(k, values[k]) ? null : values[k]]));
}

/** `PUT settings` takes a nested object: `{"web.port": 1}` goes as `{web: {port: 1}}`; a key core stores whole (`crosscheck`) stays one value. */
export function patchOf(changes: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(changes)) {
    const parts = key.split(".");
    const leaf = parts.at(-1);
    if (leaf === undefined) continue;
    let cur = out;
    for (const p of parts.slice(0, -1)) cur = (cur[p] ??= {}) as Record<string, unknown>;
    cur[leaf] = value;
  }
  return out;
}

/**
 * Core names a refused setting by its key in the issue's `id` and leaves `field` empty
 * (settings.rs `validate`). A form shows problems by field, so each issue is given its key as
 * the field; several problems of one key are joined.
 */
export function settingsRefusal(e: unknown): unknown {
  if (!(e instanceof ApiError) || !e.issues.some((i) => i.entity === "settings" && i.id)) return e;
  const byKey = new Map<string, Issue>();
  const rest: Issue[] = [];
  for (const i of e.issues) {
    if (i.entity !== "settings" || !i.id || i.severity !== "error") {
      rest.push(i);
      continue;
    }
    // A key this page has no control for (`lanca.zones`) stays a problem of the whole save.
    const key = SETTING[i.id] ? i.id : null;
    if (!key) {
      rest.push({ ...i, field: null, message: `${i.id}: ${i.message}` });
      continue;
    }
    const had = byKey.get(key);
    byKey.set(key, had ? { ...had, message: `${had.message}; ${i.message}` } : { ...i, field: key });
  }
  return new ApiError(e.status, e.code, e.message, [...byKey.values(), ...rest], e.retryAfter, e.path);
}

const isPort = (v: unknown) => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 65_535;

/** An IP address written out, not a range (core parses these as `IpAddr`). */
export const isAddress = (text: string) => !text.includes("/") && isAddressOrRange(text);

/** Whether core takes an address as one this server is reached at: a unicast address (settings.rs `normalize_web_addresses`). */
function isUnicast(text: string): boolean {
  const t = text.trim().toLowerCase();
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(t);
  if (v4) {
    const first = Number(v4[1]);
    return t !== "0.0.0.0" && t !== "255.255.255.255" && !(first >= 224 && first <= 239);
  }
  // `::` and its longer spellings (only zeros), and multicast (ff00::/8).
  return !/^[0:]+$/.test(t) && !/^ff[0-9a-f]{2}:/.test(t);
}

/** A UniFi OS version as core reads it: numbers joined by dots, a leading `v` allowed (settings.rs `parse_firmware_version`). */
export function firmwareVersion(text: string): number[] | null {
  const t = text.trim().replace(/^v+/, "");
  if (!/^\d+(\.\d+)*$/.test(t) || t.length > 64) return null;
  return t.split(".").map(Number);
}

/**
 * The page's own checks, the same rules core applies (settings.rs `validate`), so a typo is
 * named beside its field without a round trip. Core's answer stays the authority.
 */
export function validate(v: Values): Record<string, string> {
  const bad: Record<string, string> = {};
  for (const s of SETTINGS) {
    const x = v[s.key];
    const c = s.control;
    if (c.kind === "port" && !isPort(x)) bad[s.key] = "Enter a port from 1 to 65535.";
    if (c.kind === "optional-port" && x !== null && !isPort(x)) bad[s.key] = "Enter a port from 1 to 65535, or leave it empty.";
    if (c.kind === "int" && !(typeof x === "number" && Number.isInteger(x) && x >= c.min && x <= c.max)) bad[s.key] = `Enter a whole number from ${c.min.toLocaleString("en-US")} to ${c.max.toLocaleString("en-US")}.`;
    if (c.kind === "duration") {
      const secs = parseDuration(x as string);
      if (secs === null || secs < c.minS || (c.maxS !== null && secs > c.maxS)) bad[s.key] = `Enter a time ${c.range}.`;
    }
    if (c.kind === "addresses" && Array.isArray(x)) {
      const notAddress = x.map(String).filter((r) => !isAddress(r));
      const notUnicast = x.map(String).filter((r) => isAddress(r) && !isUnicast(r));
      if (notAddress.length > 0) bad[s.key] = `Every entry must be one IP address, written out; a range is not accepted here. Not an address: ${notAddress.join(", ")}.`;
      else if (notUnicast.length > 0) bad[s.key] = `Not an address a server is reached at (unspecified, broadcast or multicast): ${notUnicast.join(", ")}.`;
    }
  }
  if (isPort(v["web.port"]) && v["web.port"] === v["edge_api.port"]) bad["edge_api.port"] = "The edge port must differ from the web port.";
  if (v["web.http_port"] !== null && (v["web.http_port"] === v["web.port"] || v["web.http_port"] === v["edge_api.port"])) bad["web.http_port"] = "The plain HTTP port must differ from the web port and the edge port.";
  if (v["web.tls"] === "file") {
    for (const k of ["web.cert_file", "web.key_file"]) {
      const p = v[k];
      if (typeof p !== "string" || !p.startsWith("/")) bad[k] = "Enter the file's absolute path, starting with /.";
    }
  }
  const [idle, life] = [parseDuration(v["web.session_idle"] as string), parseDuration(v["web.session_lifetime"] as string)];
  if (idle !== null && life !== null && life < idle && !bad["web.session_lifetime"]) bad["web.session_lifetime"] = "The longest sign-in cannot be shorter than the inactivity time.";
  // settings.rs `validate`: the audit names its group.
  if (typeof v["dnssec.group"] === "string" && v["dnssec.group"].trim() === "") bad["dnssec.group"] = "Choose the upstream group that answers the audit.";
  const cc = v.crosscheck as Crosscheck | undefined;
  if (cc) {
    const problems: string[] = [];
    // settings.rs `validate`: an upstream group (#11) while on; a group named, if any, by its id.
    if (typeof cc.group === "string" && cc.group.trim() === "") problems.push("choose the cross-check's upstream group");
    else if (cc.enabled && !cc.group) problems.push("the cross-check needs an upstream group");
    if (!(Number.isInteger(cc.max_per_minute) && cc.max_per_minute >= 1 && cc.max_per_minute <= 100_000)) problems.push("the lookup limit must be from 1 to 100,000 per minute");
    const w = parseDuration(cc.dedupe_window);
    if (w === null || w < WINDOW_S.min || w > WINDOW_S.max) problems.push("the repeat time must be between 1 minute and 30 days");
    if (problems.length > 0) bad.crosscheck = `${problems.join("; ")}.`.replace(/^./, (c) => c.toUpperCase());
  }
  const r = v.resolver as ResolverValue | undefined;
  if (r && r !== "system" && !r.group.trim()) bad.resolver = "Choose the upstream group core asks, or use the host's resolver.";
  const fw = v["edges.min_firmware"] as FirmwareMin[] | undefined;
  if (fw?.some((f) => !f.target.trim() || f.target.length > 64 || firmwareVersion(f.min) === null)) bad["edges.min_firmware"] = "Each row needs a device model and a version such as 6.0.17.";
  const delays = v["alerts.delays"] as Record<string, string> | undefined;
  const badDelays: string[] = [];
  for (const [kind, d] of Object.entries(delays ?? {})) {
    const secs = parseDuration(d);
    // A row whose number was cleared holds no time: say which one, by the name the row shows.
    if (secs === null) badDelays.push(`"${delayLabel(kind)}" has no time: enter one, or Reset it to its default`);
    else if (secs > 7 * 86_400) badDelays.push(`the delay for "${delayLabel(kind)}" must be at most 7 days`);
  }
  if (badDelays.length > 0) bad["alerts.delays"] = `${badDelays.join("; ")}.`.replace(/^./, (c) => c.toUpperCase());
  return bad;
}

export type Crosscheck = NonNullable<Settings["crosscheck"]> & {
  enabled: boolean;
  negative: boolean;
  sinkhole: boolean;
  dedupe_window: string;
  max_per_minute: number;
  group?: string | null;
};
export type ResolverValue = NonNullable<Settings["resolver"]>;
/** Core's resolver as a shared upstream group (#11): `{"group": "<id>"}`. */
export type ResolverGroup = Exclude<ResolverValue, string>;
export type FirmwareMin = { target: string; min: string };

/** The settings a change to which takes effect later or reaches open sign-ins, among `keys`. */
export function appliesLater(keys: string[]): { key: string; label: string; applies: Applies }[] {
  return keys.flatMap((k) => (SETTING[k]?.applies ? [{ key: k, label: SETTING[k].label, applies: SETTING[k].applies }] : []));
}
