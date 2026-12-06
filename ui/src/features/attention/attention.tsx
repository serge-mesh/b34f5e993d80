import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useConfigIssues, useEdges, useOpenAlerts, usePendingEdges, useSecrets, useSettings } from "@/api/queries";
import type { Alert, Issue, PendingEdge, SecretView } from "@/api/types";
import type { AttentionItem } from "@/components/patterns/attention";
import { useNow } from "@/components/patterns/time";
import type { AlertArea } from "@/lib/terms";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import { areaOfAlert } from "@/features/alerts/kinds";
import { watchedFromCore, watchedWords, type Watched } from "./watched";

// What needs a person (DESIGN §6.5): from the open alerts, and from what waits for a person
// without being an alert (configuration problems, edge keys to approve, secrets without a value,
// a clock that is not synchronised). Core's `GET /attention` (API-NEEDS A-20) gives the exact
// count of open alerts and the conditions on their way to an alert, counted as core counts them
// (from its own start too, A-51); the items keep their objects' words and links from the reads
// below. Alerts of one cause become one item:
// a provider's newly discovered feeds are one item per provider, not one per feed (#123), and a
// repeating failure of one object is one item with its count.

/** What an alert kind means for protection, and what Picket does next by itself. */
const EFFECT: Record<string, { effect: string; next?: string }> = {
  feed_held: {
    effect: "The feed's previous content stays in use. The held update is not delivered to edges.",
    next: "It is accepted automatically if a later download confirms it.",
  },
  feed_down: { effect: "The feed keeps its last accepted content, which is getting older.", next: "Picket keeps retrying on the feed's schedule." },
  feed_stale: { effect: "The feed keeps its last accepted content, which has not changed for longer than expected." },
  feed_provider_down: { effect: "The provider's feeds keep their last accepted content, which is getting older.", next: "Picket keeps retrying on the provider's schedule." },
  feed_provider_trigger_down: { effect: "The provider is not being told about new files; its feeds keep their last accepted content." },
  feed_added: { effect: "New feeds were added from this provider. They block nothing until they are in a bundle a profile uses." },
  feed_limit_reached: { effect: "The provider lists more files than the feed limit allows; the extra files were not added." },
  feed_provider_listing_incomplete: { effect: "Not every file of this provider could be listed; some feeds may be missing." },
  feed_rules_dropped: { effect: "Some rules of this feed were dropped by its rule policy and do not take effect." },
  feed_redirect_added: { effect: "This feed now contains rules that redirect names to other addresses." },
  feed_rebuilt: {
    effect: "This feed's stored entries were damaged on disk and were built again. How many entries could be read back is in the feed's update history.",
    next: "The bundles that use the feed are built again in full.",
  },
  bundle_build_failed: { effect: "Edges keep the last published version of this bundle. Newer feed content is not delivered.", next: "The build is tried again when its feeds change." },
  bundle_over_budget: { effect: "Part of a configuration does not fit an edge's memory budget, so that edge keeps what it runs until it fits." },
  bundle_cold_share: { effect: "Many blocks of this bundle come from disk, which is slower than memory." },
  broad_block: { effect: "A rule in this bundle blocks a very broad set of names." },
  broad_allow: { effect: "A rule in this bundle allows a very broad set of names, which can bypass blocking." },
  allow_override: { effect: "An allow bundle overrides blocks of this bundle for the profiles that use both." },
  safety_finding: { effect: "Blocking entries also appear on a reference list. They still block; review whether they should." },
  bundle_guardrail: { effect: "A guardrail found something to review in this bundle. It keeps working." },
  edge_offline: { effect: "The edge keeps filtering with the configuration it last applied. Changes wait until it reconnects.", next: "Core shows it online again as soon as it reconnects." },
  edge_upstream_down: { effect: "Devices on this edge may get no answers for names that are not cached." },
  edge_activation_failed: {
    effect: "The edge could not apply a published version. What it serves now is in its rollout status on the edge's page.",
    next: "If part of the version was already live, the edge undoes it and reports when it is back; a separate warning opens if the undo cannot finish.",
  },
  recovery_unavailable: {
    effect: "A rule activation failed on this edge and could not be undone. The edge keeps filtering with a mix of the previous and the new rules.",
    next: "The edge tries the undo again before each later activation, and may continue from the remaining parts. The warning clears when the edge completes an activation or finishes the undo, or when it restarts and checks in again.",
  },
  edge_update_failed: { effect: "The edge could not install its software update and keeps running the previous version." },
  edge_memory_low: { effect: "The edge is short of memory. Filtering continues, but the edge may be restarted by its host." },
  edge_fw_set_full: { effect: "The edge's firewall set is full. New destinations may not be let through for profiles that enforce it." },
  edge_listener_failed: { effect: "A listener on this edge is not serving. Devices using it get no answers." },
  edge_listener_rejected: { effect: "The edge refused a listener's configuration and is not serving it." },
  edge_spool_evicting: { effect: "The edge is dropping query records it could not send. Filtering continues; the query log has gaps." },
  edge_crash_loop: { effect: "The edge service keeps restarting. Filtering is interrupted while it is down." },
  edge_key_mismatch: { effect: "An edge connected with a key core does not expect. It is not trusted and gets no configuration." },
  lookup_provider_down: { effect: "Queries are answered without this provider's verdicts." },
  lookup_self_test_failed: { effect: "The provider's self-test failed. Its verdicts may be wrong or missing.", next: "A passing self-test clears the alert." },
  dnssec_unavailable: { effect: "DNSSEC audit is not progressing. Answers are still delivered; they are not being audited." },
  dnssec_bogus: { effect: "An answer a device received failed DNSSEC validation in core's audit. The device already got the answer." },
  upstream_disagrees: { effect: "An answer a device received differs from what independent resolvers give." },
  category_blocked: { effect: "A device asked for a name that a list or lookup provider your traffic alert rules cover blocked. The alert shows which of them blocked it, and the provider's reason." },
  category_answered: { effect: "A device got an answer for a name that a list or lookup provider marked bad afterwards. It was not blocked at the time." },
  core_disk_low: { effect: "Core is running out of disk space. Downloads, builds and logging will start to fail." },
  trust_store_certificate_expiring: { effect: "A certificate in a trust store expires within 30 days. Once it has, the servers it vouches for are refused by what uses the store.", next: "Add its replacement to the trust store; the alert clears once the old certificate is gone." },
  trust_store_certificate_expired: { effect: "A certificate in a trust store has expired: what uses the store refuses the servers it vouches for.", next: "Replace the certificate in the trust store, or choose another store; the alert clears once it is gone or the store is no longer used." },
  ui_auth_failures: { effect: "Repeated failed sign-in attempts to this UI." },
  wire_mismatch: { effect: "Core decoded an answer differently from what the edge logged about it: two DNS decoders disagree. The device already got the answer." },
  transition_false_block: { effect: "During a rule activation transition, an edge blocked a query that neither the previous nor the new manifest blocks. Core checks the transition's queries whatever the profile's query log keeps, about 100,000 of those the log doesn't keep (the alert counts the rest as not kept), and counts indeterminate results separately." },
  transition_false_allow: { effect: "During a rule activation transition, an edge allowed or answered a query both manifests block, or returned a rewrite neither gives. Core checks the transition's queries whatever the profile's query log keeps, about 100,000 of those the log doesn't keep (the alert counts the rest as not kept), and counts indeterminate results separately." },
  attribution_mismatch: { effect: "Core's replay of a decision disagrees with what the edge did." },
  attribution_unavailable: { effect: "Core could not replay a decision to check it, so that decision is not audited. Filtering is not affected." },
  alert_evidence_full: { effect: "The storage for alert evidence is full. Alerts are still raised, but copies of their records may not be kept." },
  upstream_invalid_spike: { effect: "An upstream returns many invalid answers. Devices may get failures for names it answers." },
  edge_redirect_missing: { effect: "The rule that sends plain DNS (port 53) to the edge is missing. Devices that use another resolver are not filtered." },
  edge_fw_catch_all: { effect: "A network's catch-all firewall rule does not reject, so destinations Picket has not let through may still be reachable on that network." },
  edge_fw_drift: { effect: "The firewall entries on the edge's device differ from the ones the edge keeps. What the firewall enforces may not match what Picket decided." },
  edge_fw_layout_unknown: { effect: "The edge found no place in the device's firewall for its check, so the destination firewall is not enforced there." },
  edge_fw_repairs: { effect: "The edge had to put its firewall rules back. Something else on the device keeps changing them." },
  edge_helper_disabled: { effect: "Picket's firewall rules on this edge are disabled. Names are still filtered; the destination firewall does not enforce." },
  edge_helper_unreachable: { effect: "The edge cannot reach its helper, so it cannot change firewall entries. Names are still filtered." },
  edge_ssd_unavailable: { effect: "The edge cannot use its SSD. What it keeps there is unavailable until the disk is back." },
  edge_secrets_unavailable: {
    effect: "The edge cannot open the secrets core sent it. Its lookup providers keep the values they had; one that has none makes no calls.",
    next: "Core encrypts the secrets to the edge's key again as soon as the edge reports a new one.",
  },
  edge_oom_killed: {
    effect: "The edge's process was killed because memory ran out, so the edge answered nothing until it restarted. It names the configuration it was activating, if any.",
    next: "After three such kills during the same configuration and bundle versions the edge stops trying them and keeps filtering with what it ran before; a smaller bundle budget, or fewer bundles, lets it try again.",
  },
  edge_cold_unchecked: { effect: "The edge could not read part of a bundle from its disk, so names only that part blocks were let through until the read works again." },
  edge_page_file_refetched: { effect: "The edge could not read or verify a page file used by a bundle or verdict set." },
  edge_panic: { effect: "A task on the edge failed with an internal error. The alert names the task: a query's failure answers that query with an error; other tasks restart, or stop the edge if it cannot run without them. The edge's status shows whether it is running." },
  edge_tls_version_refused: { effect: "An encrypted listener refused a device whose TLS handshake it cannot accept. That device gets no answers over DoT or DoH." },
  edge_unifi_conflict: { effect: "A UniFi setting on the edge's device conflicts with Picket and can undo or bypass what the edge sets up." },
  edge_firmware_check_failed: { effect: "The edge's self-check after a firmware change failed. Parts of its setup on the device may no longer be in place." },
  edge_firmware_unsupported: { effect: "The edge's device runs a firmware version Picket does not support. It may not work as expected." },
  release_invalid: { effect: "A software release failed verification and was not installed. Edges keep their current version." },
  lanca_listener_other_root: { effect: "An encrypted listener on an online edge still serves a certificate from another LAN CA root, or none, so devices that trust the current root refuse it. Often core's clock isn't synchronised, and the edge's certificate requests wait for it." },
};

/** A provider's selected files that got no feed because it has as many feeds as one provider may have. */
const SKIPPED_PAST_CAP = {
  effect: "The provider has as many feeds as one provider may have, so these files got no feed. Its feeds work as before.",
  next: "Deleting a feed of the provider, or excluding files it should not take, makes room; a file then gets its feed.",
};

const AREA_EFFECT = {
  traffic: "A device made a request that your traffic alert rules cover.",
  lists: "Something about your lists needs review. Filtering continues.",
  health: "Part of Picket needs attention.",
} as const;

/**
 * Core raises `feed_added` for two things: one alert per new feed (it names the feed), and one
 * per provider whose selected files got no feed past its cap (it names no feed, and holds the
 * files). The first are counted together per provider as feeds to review; the second is an item
 * of its own, and never one more "new feed".
 */
const isNewFeed = (a: Alert) => a.kind === "feed_added" && !!a.feed;
const isSkippedFiles = (a: Alert) => (a.kind === "feed_added" && !a.feed) || a.kind === "feed_limit_reached";

/** How many files an alert about skipped files counts (`feed_added`: `count`; `feed_limit_reached`: `skipped`). */
function skippedCount(a: Alert): number | null {
  const d = (a.details ?? {}) as { count?: unknown; skipped?: unknown };
  const n = a.kind === "feed_limit_reached" ? d.skipped : d.count;
  return typeof n === "number" && n > 0 ? n : null;
}

/**
 * What an alert of this kind means for protection, and what Picket does next by itself: the same
 * words in the attention list and on the alert's own page (features/alerts).
 */
export function alertEffect(kind: string, area: AlertArea = "health"): { effect: string; next?: string } {
  // A kind without words of its own (one core added since) gets its area's sentence; the area
  // is the alert's own (`Alert.area`).
  return EFFECT[kind] ?? { effect: AREA_EFFECT[area] };
}


function subject(a: Alert): { key: string; link?: (children: React.ReactNode, className: string) => React.ReactNode; label: string } {
  if ((isNewFeed(a) || isSkippedFiles(a)) && a.feed_provider) {
    // Both are settled where the provider's feeds are reviewed: the feeds that wait are listed
    // there, with the files that got no feed below them.
    const id = a.feed_provider;
    return {
      key: isNewFeed(a) ? `provider:${id}` : `provider-files:${id}`,
      label: isNewFeed(a) ? "Review" : "See the files",
      link: (c, cls) => (
        <Link to="/feed-providers/$providerId" params={{ providerId: id }} search={{ tab: "files", show: "review" }} className={cls}>
          {c}
        </Link>
      ),
    };
  }
  if (areaOfAlert(a) === "traffic") return { key: `alert:${a.id}`, label: "Open" };
  if (a.feed) {
    const id = a.feed;
    return {
      key: `feed:${id}`,
      label: "Open feed",
      link: (c, cls) => (
        <Link to="/feeds/$feedId" params={{ feedId: id }} className={cls}>
          {c}
        </Link>
      ),
    };
  }
  if (a.bundle) {
    const id = a.bundle;
    return {
      key: `bundle:${id}`,
      label: "Open bundle",
      link: (c, cls) => (
        <Link to="/bundles/$bundleId" params={{ bundleId: id }} className={cls}>
          {c}
        </Link>
      ),
    };
  }
  if (a.feed_provider) {
    const id = a.feed_provider;
    return {
      key: `provider:${id}`,
      label: "Open provider",
      link: (c, cls) => (
        <Link to="/feed-providers/$providerId" params={{ providerId: id }} className={cls}>
          {c}
        </Link>
      ),
    };
  }
  if (a.edge) {
    const id = a.edge;
    return {
      key: `edge:${id}`,
      label: "Open edge",
      link: (c, cls) => (
        <Link to="/edges/$edgeId" params={{ edgeId: id }} className={cls}>
          {c}
        </Link>
      ),
    };
  }
  return { key: `alert:${a.id}`, label: "Open" };
}

const TONE_ORDER = { critical: 0, attention: 1, info: 2 } as const;

/**
 * The attention items of the open alerts. Informational alerts are records, not calls to act, and
 * stay in Alerts — except newly discovered feeds, which wait for a review, and a provider's
 * selected files that got no feed, which wait for room.
 */
export function attentionFromAlerts(alerts: Alert[]): AttentionItem[] {
  const groups = new Map<string, { first: Alert; count: number; since: string; worst: Alert["severity"] }>();
  for (const a of alerts) {
    if (a.state !== "open") continue;
    if (a.severity === "info" && a.kind !== "feed_added") continue;
    const key = `${a.kind}:${subject(a).key}`;
    const g = groups.get(key);
    if (!g) groups.set(key, { first: a, count: 1, since: a.first_seen, worst: a.severity });
    else {
      g.count += 1;
      if (a.first_seen < g.since) g.since = a.first_seen;
      if (a.severity === "critical" || (a.severity === "warning" && g.worst === "info")) g.worst = a.severity;
    }
  }
  const items: AttentionItem[] = [];
  for (const [key, g] of groups) {
    const a = g.first;
    const s = subject(a);
    const area = areaOfAlert(a);
    const grouped = isNewFeed(a);
    const skipped = a.kind === "feed_added" && !a.feed;
    const e = skipped ? SKIPPED_PAST_CAP : alertEffect(a.kind, area);
    const files = skipped ? skippedCount(a) : null;
    const alertId = String(a.id);
    items.push({
      id: key,
      area,
      tone: g.worst === "critical" ? "critical" : g.worst === "warning" ? "attention" : "info",
      title: grouped
        ? `${g.count} new ${g.count === 1 ? "feed" : "feeds"} to review from ${a.feed_provider ?? "a provider"}`
        : files !== null
          ? `${files} selected ${files === 1 ? "file" : "files"} of ${a.feed_provider ?? "a provider"} got no feed`
          : a.title,
      effect: e.effect,
      next: e.next,
      since: g.since,
      count: grouped ? undefined : g.count,
      action: {
        label: s.label,
        link:
          s.link ??
          ((c, cls) => (
            <Link to="/alerts/$alertId" params={{ alertId }} className={cls}>
              {c}
            </Link>
          )),
      },
    });
  }
  return items.sort(byUrgency);
}

function byUrgency(x: AttentionItem, y: AttentionItem): number {
  return TONE_ORDER[x.tone] - TONE_ORDER[y.tone] || (y.since ?? "").localeCompare(x.since ?? "");
}

/** How far the list can be trusted: an empty list says "nothing needs you" only when the alerts were read. */
export function attentionState(q: { data: unknown; isPending: boolean; error: unknown }): { complete: boolean; loading: boolean; unknown: string[] } {
  return { complete: q.data !== undefined && !q.error, loading: q.isPending, unknown: q.error ? ["alerts"] : [] };
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * What waits for a person without being an alert: the configuration's problems, edge keys to
 * approve, secrets that have no value, and core's clock when it is not synchronised. One item per
 * cause.
 */
export function attentionFromState(state: { issues?: Issue[]; pending?: PendingEdge[]; secrets?: (Pick<SecretView, "name" | "has_value"> & Partial<Pick<SecretView, "source">>)[]; clockSynced?: boolean }): AttentionItem[] {
  const items: AttentionItem[] = [];
  if (state.clockSynced === false) {
    items.push({
      id: "core:clock",
      area: "health",
      tone: "attention",
      title: "Core's clock is not synchronised",
      effect: "Times in the query log, alerts and history may be wrong, certificates may be judged by the wrong time, and the LAN CA cannot be rotated. Filtering continues.",
      next: "Core notices by itself once the machine's clock is synchronised.",
      action: {
        label: "Open Status",
        link: (c, cls) => (
          <Link to="/system" className={cls}>
            {c}
          </Link>
        ),
      },
    });
  }
  const errors = (state.issues ?? []).filter((i) => i.severity === "error").length;
  const warnings = (state.issues ?? []).length - errors;
  const toIssues = (c: React.ReactNode, cls: string) => (
    <Link to="/" hash="configuration" className={cls}>
      {c}
    </Link>
  );
  if (errors > 0) {
    items.push({
      id: "config:errors",
      area: "health",
      tone: "critical",
      title: plural(errors, "configuration error", "configuration errors"),
      effect: "Core found errors in the saved configuration. Each one names the object it is in and what is wrong with it.",
      action: { label: "Show", link: toIssues },
    });
  }
  if (warnings > 0) {
    items.push({
      id: "config:warnings",
      area: "health",
      tone: "attention",
      title: plural(warnings, "configuration warning", "configuration warnings"),
      effect: "Core found things to review in the saved configuration. Each one names the object it is in.",
      action: { label: "Show", link: toIssues },
    });
  }
  const pending = state.pending ?? [];
  if (pending.length > 0) {
    items.push({
      id: "edges:pending",
      area: "health",
      tone: "attention",
      title: plural(pending.length, "edge is waiting for approval", "edges are waiting for approval"),
      effect: "An edge that is not approved gets no configuration and filters nothing. Approve it only if its key matches the one the edge shows.",
      since: pending.map((p) => p.first_seen).sort()[0],
      action: {
        label: "Open edges",
        link: (c, cls) => (
          <Link to="/edges" className={cls}>
            {c}
          </Link>
        ),
      },
    });
  }
  // A name no source lists (its source is down, or nothing provides it) is said per edge on the
  // Secrets page, not counted here as a value to set.
  const empty = (state.secrets ?? []).filter((s) => !s.has_value && s.source !== "");
  if (empty.length > 0) {
    items.push({
      id: "secrets:empty",
      area: "health",
      tone: "attention",
      title: plural(empty.length, "secret has no value", "secrets have no value"),
      effect: "What uses a secret without a value cannot sign in to its service until the value is set.",
      action: {
        label: "Open secrets",
        link: (c, cls) => (
          <Link to="/secrets" className={cls}>
            {c}
          </Link>
        ),
      },
    });
  }
  return items;
}

/** Most open alerts one read returns (api/entities.ts `fetchAllPages`: 40 pages of 500). */
export const OPEN_ALERTS_READ = 20_000;

export interface Attention {
  items: AttentionItem[];
  /** How far the list can be trusted: complete only when every source was read. */
  state: { complete: boolean; loading: boolean; unknown: string[] };
  /** The open alerts, as core counts them (exact); undefined until read. */
  openAlerts: number | undefined;
  /** True when the open alerts could only be counted from a read that stopped at its bound: there are at least `openAlerts`. */
  openAlertsAtLeast: boolean;
  /** Conditions on their way to an alert, as core states them; null until read. */
  watched: Watched[] | null;
  /** What an empty list says instead of "Nothing needs your attention." while conditions are being watched. */
  empty: string | undefined;
}

/**
 * How often what no event announces is read again. Core sends an event for alerts and for an
 * edge's status, none when an edge key starts waiting for approval or when the configuration's
 * problems change (API-NEEDS A-20), and both are in the top bar on every page.
 */
export const ATTENTION_POLL_MS = 60_000;

/**
 * What needs a person, for the top bar and Overview alike: one list, so both show the same items
 * (#123). Each source that could not be read is named, and the list is complete only when all
 * were read (#130). The edges are a source too: a condition on its way to an alert is not an item,
 * but while there is one the empty list does not say that nothing needs attention.
 */
export function useAttention(): Attention {
  // Under "alerts", so every alert event reads it again with the alerts.
  const core = useQuery({
    queryKey: ["alerts", "attention"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/attention", { signal })),
    refetchInterval: ATTENTION_POLL_MS,
  });
  const alerts = useOpenAlerts();
  const issues = useConfigIssues(ATTENTION_POLL_MS);
  const pending = usePendingEdges(ATTENTION_POLL_MS);
  const secrets = useSecrets();
  const settings = useSettings();
  const edges = useEdges();
  const now = useNow();
  const clockSynced = settings.data?.lanca.clock_synced;
  const watched = React.useMemo(() => (core.data ? watchedFromCore(core.data.watched, edges.data ?? [], now) : null), [core.data, edges.data, now]);
  const items = React.useMemo(
    () => [...attentionFromState({ issues: issues.data, pending: pending.data, secrets: secrets.data, clockSynced }), ...attentionFromAlerts(alerts.data ?? [])].sort(byUrgency),
    [alerts.data, issues.data, pending.data, secrets.data, clockSynced],
  );
  const sources = [
    { q: alerts, name: "alerts" },
    { q: issues, name: "configuration problems" },
    { q: pending, name: "edges waiting for approval" },
    { q: secrets, name: "secrets" },
    { q: settings, name: "core's clock and the delays before alerting" },
    { q: core, name: "conditions on their way to an alert" },
  ];
  // Core counts the open alerts exactly; the items come from the alerts read, which stop at a bound.
  const total = core.data?.counts.total;
  const cut = (alerts.data?.length ?? 0) >= OPEN_ALERTS_READ;
  const atLeast = total === undefined && cut;
  const unknown = sources.filter((s) => s.q.error).map((s) => s.name);
  if (cut) unknown.push(`alerts past the first ${OPEN_ALERTS_READ.toLocaleString("en-US")}`);
  return {
    items,
    state: { complete: sources.every((s) => s.q.data !== undefined && !s.q.error) && !cut, loading: sources.some((s) => s.q.isPending), unknown },
    openAlerts: total ?? alerts.data?.length,
    openAlertsAtLeast: atLeast,
    watched,
    empty: watched ? watchedWords(watched) : undefined,
  };
}
