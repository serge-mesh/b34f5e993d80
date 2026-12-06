import type { components, operations } from "./schema";

type S = components["schemas"];

/** An operation's query parameters as core's OpenAPI document types them (enums included). */
export type QueryParams<O extends keyof operations> = NonNullable<operations[O]["parameters"]["query"]>;

export type Alert = S["Alert"];
export type AlertDetail = S["AlertDetail"];
/** One alert kind as core's catalogue describes it (`GET alert-kinds`, A-9): its area, how it resolves, what it is raised from. */
export type AlertKindView = S["AlertKindView"];
export type BundleDef = S["BundleDef"];
export type BundleFeed = S["BundleFeed"];
export type BundleStatus = S["BundleStatus"];
export type BundleDetail = S["BundleDetail"];
export type BrowserListView = S["ListView"];
export type Chart = S["Chart"];
export type ChartLine = S["Line"];
export type CheckView = S["CheckView"];
export type ClientDef = S["ClientDef"];
export type ConfigChange = S["ConfigChange"];
export type EdgeDef = S["EdgeDef"];
export type EdgeView = S["EdgeView"];
export type EdgeConfigHeldReason = S["EdgeConfigHeldReason"];
export type EdgeStatusView = S["EdgeStatusView"];
export type EntryView = S["EntryView"];
export type FeedDef = S["FeedDef"];
export type FeedFile = S["FeedFile"];
export type SaveResult = S["SaveResult"];
export type FeedStatus = S["FeedStatus"];
export type FeedProviderDef = S["FeedProviderDef"];
export type FileSelect = S["FileSelect"];
export type ForwardZoneDef = S["ForwardZoneDef"];
export type IdentityInfo = S["IdentityInfo"];
export type Imported = S["Imported"];
export type Issue = S["Issue"];
export type JobEvent = S["JobEvent"];
export type JobsView = S["JobsView"];
export type ListenerDef = S["ListenerDef"];
/** A listener draft checked against one edge (`POST /listener-checks`). */
export type ListenerEdgeFit = S["ListenerEdgeFit"];
export type LookupProviderDef = S["LookupProviderDef"];
export type ModuleInfo = S["ModuleInfo"];
export type Outcome = S["Outcome"];
export type PendingEdge = S["PendingEdge"];
export type PresetView = S["PresetView"];
export type PresetPending = S["Pending"];
export type ProxyDef = S["ProxyDef"];
/** A named set of address ranges and MAC addresses (decision record 0220, "Networks"); `system`: built in, read-only. */
export type NetworkDef = S["NetworkDef"];
/** One entry of a list of networks and client entries: `{network}` or `{client}`. */
export type SourceRef = S["SourceRef"];
/** One entry of a list of networks only: `{network}`. */
export type NetworkRef = S["NetworkRef"];
export type ProfileDef = S["ProfileDef"];
export type ProviderCheckView = S["ProviderCheckView"];
export type ProviderFile = S["ProviderFile"];
export type ProviderStatus = S["ProviderStatus"];
export type KChoiceRecord = S["KChoiceRecord"];
export type PublicSuffixItem = S["PublicSuffixView"];
export type PublicSuffixRule = S["PublicSuffixRule"];
export type ReviewItem = S["ReviewItem"];
export type RunRow = S["RunRow"];
export type ScheduleView = S["ScheduleView"];
export type SecretMeta = S["SecretMeta"];
/** A secret as the Secrets page shows it (#122): never its value. */
export type SecretView = S["SecretView"];
export type SecretOnEdge = S["SecretOnEdge"];
export type Settings = S["Settings"];
export type SettingsView = S["SettingsView"];
export type TrustStoreDef = S["TrustStoreDef"];
export type UpstreamDef = S["UpstreamDef"];
export type UpstreamGroupDef = S["UpstreamGroupDef"];
export type VersionView = S["VersionView"];
export type SafetyFinding = S["SafetyFinding"];
export type SafetyFindingKind = S["SafetyFindingKind"];
export type SafetyFindingCounts = S["SafetyFindingCounts"];
export type SafetyCheck = S["SafetyCheck"];
export type ReferenceSafetyFindings = S["ReferenceSafetyFindings"];
export type Explanation = S["Explanation"];
export type RequestMade = S["RequestMade"];
export type DryRun = S["DryRun"];
// Wave 5 (core 826b4d6): the query log, attribution, trials, evidence, lookups, DNSSEC, the
// extension builds and the config export.
export type LogRecord = S["LogRecord"];
export type LogDetail = S["LogDetail"];
export type LogReply = S["Reply"];
export type AnswerView = S["AnswerView"];
export type LookupView = S["LookupView"];
export type AttributionView = S["AttributionView"];
export type AttributionMatch = S["Match"];
export type WouldBlockView = S["WouldBlockView"];
export type TopItem = S["TopItem"];
export type SeenDevice = S["Device"];
export type QuerySummary = S["Summary"];
export type TrialResults = S["TrialResults"];
export type EvidenceView = S["EvidenceView"];
export type EvidenceAnswer = S["EvidenceAnswer"];
export type EvidenceRule = S["EvidenceRule"];
export type WireExample = S["WireExample"];
export type LookupModuleInfo = S["LookupModuleInfo"];
export type LookupPresetBuilt = S["LookupPresetBuilt"];
export type LookupProviderStatus = S["LookupProviderStatus"];
export type SelfTestView = S["SelfTestView"];
export type VerdictSetView = S["VerdictSetView"];
export type TempAllowView = S["TempAllowView"];
export type BrowserExtensionBuild = S["BrowserExtensionBuild"];
export type DnssecQueue = S["DnssecQueue"];
export type DnssecResult = S["DnssecResult"];
// Instance backup and recovery (decision record 0240).
export type RecoveryOperation = S["Operation"];
export type RecoveryView = S["RecoveryView"];
// Core 720be97: allow states, typed evidence copies, the LAN CA's view and the UI event frames.
export type AllowView = S["AllowView"];
export type AllowState = S["AllowState"];
export type EvidenceRecord = S["EvidenceRecord"];
export type LancaView = S["LancaView"];
/** What one assigned managed listener serves, as its edge reports it now (#160: `lanca.listeners`). */
export type ListenerCertView = S["ListenerCertView"];
export type ListenerCertState = S["ListenerCertState"];
export type UiEventFrame = S["UiEventFrame"];
export type TempAllowEvent = S["TempAllowEvent"];
export type DnssecEvent = S["DnssecEvent"];
// Core 07acc1c: the typed `lanca` event naming the root a rotation replaced, and the
// `lanca_served` and `dnssec_queued` events.
export type LancaEvent = S["LancaEvent"];
export type LancaServedEvent = S["LancaServedEvent"];
export type DnssecQueuedEvent = S["DnssecQueuedEvent"];
// Core a3eb6d5: the coalesced `alert` and `feed_run` events (bounded lists of what changed).
export type AlertEvent = S["AlertEvent"];
export type AlertEventItem = S["AlertEventItem"];
export type FeedRunEvent = S["FeedRunEvent"];
export type FeedRunItem = S["FeedRunItem"];
// #12 (decision record 0220): a lookup provider's intent, what it inherits and from where (A-11).
/** `GET lookup-providers/{id}/resolved`, `POST lookup-modules/{module}/resolve`. */
export type ResolvedView = S["View"];
export type ResolvedLayer = S["Layer"];
export type FieldProvenance = S["Provenance"];

/** A page of a cursor-paginated list (api.md §7). */
export interface Page<T> {
  items: T[];
  next_cursor?: string | null;
}

export type Window = "1h" | "6h" | "24h" | "72h";
export const WINDOWS: Window[] = ["1h", "6h", "24h", "72h"];
export const WINDOW_SECONDS: Record<Window, number> = { "1h": 3600, "6h": 21600, "24h": 86400, "72h": 259200 };
