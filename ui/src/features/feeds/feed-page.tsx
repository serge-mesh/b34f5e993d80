// One feed (DESIGN §3 object page). A manual list leads with its File, since editing it is what
// its page is for; a provider's feed leads with its Overview. Settings come before the history
// tabs (Updates, then Advanced). The settings form is one form across the tabs, and the file's
// unsaved text stays, out of sight, while another tab shows.
import * as React from "react";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { PencilIcon, UploadIcon } from "lucide-react";
import { AttentionCallout } from "@/components/patterns/attention";
import { DraftScope, usePageDraftGuard } from "@/components/patterns/drafts";
import { ImpactNote } from "@/components/patterns/impact";
import { useInvestigation } from "@/components/patterns/investigation";
import { PageHeader } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ErrorState, LoadingState } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { isReplaced, useUiEvent } from "@/api/events";
import { invalidateConfig, useDeleteEntity, useDownloadModules, useEntities, useEntity, useFeedStatuses } from "@/api/queries";
import type { FeedDef, FeedStatus, ModuleInfo, ResolvedView } from "@/api/types";
import { formatsNote, moduleFormats } from "@/lib/feed-formats";
import { deepEqual } from "@/lib/merge";
import { CATEGORY, FEED_FORMAT, label } from "@/lib/terms";
import { ConfigRollout } from "@/features/rollout/rollout";
import { AddToBundleDialog } from "@/features/lists/add-to-bundle";
import { DraftMark, useAsk } from "@/features/lists/ask";
import { DeleteObject, useUses } from "@/features/lists/delete";
import { EditFrame, marked } from "@/features/lists/edit-frame";
import { useListsForm, type Inherit } from "@/features/lists/entity-form";
import { FEED_LAYERS } from "@/features/lists/inherit";
import type { FeedSearch } from "@/features/lists/search";
import { FeedAdvanced } from "./advanced";
import { FEED_STATE, bundlesOf, effectivePolicy, feedFollowKey, feedState, getFeedResolved, replacesEntries, rereadFileOut, useFeedDraftResolved, useResolvedFeed } from "./data";
import { Entries } from "./entries";
import { ImportIntoDialog } from "./import";
import { ManualFileEditor } from "./manual-file";
import { createLine, replaced } from "./manual-line";
import { FeedOverview } from "./overview";
import { RuleHandling, type FeedForm } from "./rule-handling";
import { FEED_LABELS, FeedBasics, SafetyCheckSetting, UpdateGates } from "./settings";
import { Updates } from "./updates";

/**
 * What saving a new format does to the entries, in the confirmation and beside the save bar. An
 * export keeps them, but Import takes an export only into a feed that reads the same way
 * (feeds/transfer.rs `same_format`), so it cannot go back into this feed under the new settings:
 * a provider's feed, whose history is not in its file, is told the two ways that do work.
 */
function replaceWords(feed: FeedDef): string[] {
  return [
    `Core re-reads the ${feed.provider ? "last accepted download" : "last accepted save"} with the new format and options. When applied, that update's entries replace all the feed has.`,
    ...(feed.provider ? ["A replacement drops accumulated entries missing from the download, even rules that satisfy the new settings. Changing the settings back only re-reads that download. If the feed has only accepted imports, saving these settings leaves its imported rules active."] : []),
    "Export the feed first to keep them. Export is on the Overview tab.",
    ...(feed.provider
      ? [
          "Import only merges an export made with the same format and options, so the export can't go back into this feed under the new settings. To use the history again, either change the settings back and merge the export with Import…, or import the export as a new manual feed (Feeds → Import…) and add that feed to the same bundles.",
        ]
      : []),
  ];
}

/** The download module of a provider feed's provider, once both are read; undefined for a manual list. */
function useFeedModule(feed: FeedDef): ModuleInfo | undefined {
  const provider = useEntity("feed-providers", feed.provider ?? undefined);
  const modules = useDownloadModules({ enabled: !!feed.provider });
  return feed.provider ? modules.data?.find((m) => m.id === provider.data?.module) : undefined;
}

function FeedImpact({ api, saved }: { api: FeedForm; saved: FeedDef }) {
  const bundles = useEntities("bundles");
  const mine = bundlesOf(saved.id ?? "", bundles.data);
  const v = api.v;
  const gates = !deepEqual(v.update_gates ?? {}, saved.update_gates ?? {});
  // An option unset and the same option set to its default are one policy: no new reading.
  const reread = !deepEqual(v.modes ?? {}, saved.modes ?? {}) || !deepEqual(effectivePolicy(v), effectivePolicy(saved));
  return (
    <ImpactNote
      title="What saving changes"
      unknown={bundles.data === undefined ? (bundles.error ? "Which bundles this feed is in is not known: the bundles could not be read." : "Which bundles this feed is in is still being read.") : null}
      lines={[
        ...(replacesEntries(v, saved) ? replaceWords(saved) : []),
        reread && !replacesEntries(v, saved) && "Core reads the feed's current file again with the new rule handling, as a new update. Nothing is downloaded.",
        gates && "Core judges the feed's newest held or rejected update again with the new gates, if there is one. Updates already accepted stay.",
        v.enabled !== saved.enabled && (v.enabled ? "The feed is checked and updated again." : "The feed is no longer updated. The bundles built from it keep the entries it has."),
        bundles.data !== undefined &&
          (mine.length === 0 ? "The feed is in no bundle, so no device is affected." : `Its entries reach devices through ${mine.map((b) => b.name || b.id).join(", ")}: a change to the entries is built into ${mine.length === 1 ? "that bundle" : "those bundles"} and applied by the edges.`),
      ]}
    />
  );
}

function DeleteFeed({ feed, api }: { feed: FeedDef; api: FeedForm }) {
  const id = feed.id ?? "";
  const remove = useDeleteEntity("feeds");
  const qc = useQueryClient();
  return (
    <DeleteObject
      what="feed"
      name={feed.name || id}
      system={feed.system}
      uses={useUses("feed", id)}
      taken="is no longer built from it"
      gone={
        feed.provider
          ? "The feed and its entries are removed. Its file is added to the provider's exclusions, so discovery does not add it back; remove the exclusion on the provider's Files tab to get it again."
          : "The feed, its file and its entries are removed. Export it first to keep them."
      }
      // Core also takes the feed out of its bundles and, for a provider's feed, adds its file to
      // the provider's excluded files: everything configured is read again.
      remove={() =>
        remove.mutateAsync(id).then((outcome) => {
          invalidateConfig(qc);
          return outcome;
        })
      }
      back="/feeds"
      guard={api.guard}
    />
  );
}

/**
 * Live defaults (#70): the form edits the feed's intent over what it inherits. A format chosen in
 * the draft has defaults of its own (a plain list's `domains_as`): core is asked what the draft
 * would inherit, and the form follows that. A `domains_as` set here goes when the format is no
 * longer plain (core refuses it there).
 */
function useFeedInherit(feed: FeedDef, view: ResolvedView, format: string | undefined): Inherit {
  const changed = (format ?? "adblock") !== (feed.format ?? "adblock");
  const asked = useFeedDraftResolved(format, feed.provider ?? null, changed);
  const draft = changed && asked.data && (asked.data.stored as { format?: unknown } | null)?.format === format ? asked.data : undefined;
  return React.useMemo<Inherit>(() => ({ view, draft, layers: FEED_LAYERS, read: (x) => getFeedResolved(x) }), [view, draft]);
}

/**
 * The format the draft reads the file in, followed from the form: the feed's defaults follow it
 * (`useFeedInherit`), and a `domains_as` set here goes once the format is not `plain`.
 */
function useDraftFormat(feed: FeedDef): [string, (api: FeedForm) => void] {
  const [format, setFormat] = React.useState(feed.format ?? "adblock");
  const follow = (api: FeedForm) => {
    const now = api.v.format ?? "adblock";
    if (now !== format) setFormat(now);
  };
  return [format, follow];
}

/** Takes out a `domains_as` set here once the draft's format no longer reads one. */
function useDomainsFollowFormat(api: FeedForm, format: string) {
  const domainsSet = api.inheritance?.isSet("format_options.domains_as") ?? false;
  React.useEffect(() => {
    if (format !== "plain" && domainsSet) api.reset("format_options.domains_as");
    // Once per format chosen.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [format, domainsSet]);
}

/** The run a gate change has core judge again, and whether it has been judged (it left where it waited). */
function useRejudging(status: FeedStatus | undefined) {
  const [rejudging, setRejudging] = React.useState<number | null>(null);
  const waits = status?.pending_update?.run ?? (status?.latest_run?.status === "rejected" ? status.latest_run.id : null);
  const judged = rejudging !== null && status !== undefined && !status.busy && status.pending_update?.run !== rejudging && status.latest_run?.id !== rejudging;
  return { waits, rejudging: rejudging !== null && !judged, start: setRejudging };
}

/**
 * Rename asked for: the Settings tab's Name field takes focus, with its text selected, once.
 * Returns what the Rename button does.
 */
function useRenameFocus(tab: string, nameId: string) {
  const renaming = React.useRef(false);
  const navigate = useNavigate();
  const [, setRenameAsked] = React.useState(0);
  React.useEffect(() => {
    if (!renaming.current || tab !== "settings") return;
    const input = document.getElementById(nameId);
    if (!(input instanceof HTMLInputElement)) return;
    renaming.current = false;
    input.focus();
    input.select();
    input.scrollIntoView({ block: "center" });
  });
  return () => {
    renaming.current = true;
    // Already on Settings: the effect above runs on the render this click causes.
    setRenameAsked((n) => n + 1);
    if (tab !== "settings") void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, tab: "settings" })) as never });
  };
}

/** The badges of a feed's page head: its id, its source, format and category, its state. */
function FeedBadges({ feed, state }: Readonly<{ feed: FeedDef; state: ReturnType<typeof feedState> }>) {
  return (
    <PairBadges>
      <PairBadge k="Feed id" mono>
        {feed.id ?? ""}
      </PairBadge>
      {feed.provider ? (
        <PairBadge k="Provider" to="/feed-providers/$providerId" params={{ providerId: feed.provider }} mono>
          {feed.provider}
        </PairBadge>
      ) : (
        <PairBadge k="Source">Manual list</PairBadge>
      )}
      <PairBadge k="Format">{label(FEED_FORMAT, feed.format ?? "adblock")}</PairBadge>
      <PairBadge k="Category">{label(CATEGORY, feed.category ?? "mixed")}</PairBadge>
      {state && <StatusBadge tone={FEED_STATE[state].tone}>{FEED_STATE[state].label}</StatusBadge>}
      {feed.system && <StatusBadge>System</StatusBadge>}
    </PairBadges>
  );
}

/** What a tab other than File and Settings shows. */
function FeedTabPanel({ tab, feed, update, inv, rejudging, onAdd }: Readonly<{ tab: string; feed: FeedDef; update: string | undefined; inv: ReturnType<typeof useInvestigation>; rejudging: boolean; onAdd: () => void }>) {
  if (tab === "file") return null;
  if (tab === "entries") return <Entries feedId={feed.id ?? ""} />;
  if (tab === "updates") return <Updates feed={feed} open={update === undefined ? undefined : Number(update)} />;
  if (tab === "advanced") return <FeedAdvanced feed={feed} inv={inv} />;
  return <FeedOverview feed={feed} rejudging={rejudging} onAdd={onAdd} />;
}

function FeedBody({ feed, view }: Readonly<{ feed: FeedDef; view: ResolvedView }>) {
  const id = feed.id ?? "";
  const manual = !feed.provider;
  const search: FeedSearch = useSearch({ strict: false });
  const qc = useQueryClient();
  // From the list every feed's state is read from: the feed's own status endpoint is the editor's
  // and the Overview's to read, each when it needs it.
  const statuses = useFeedStatuses();
  const status = { data: statuses.data?.find((s) => s.feed === id) };
  const asking = useAsk();
  const rejudge = useRejudging(status.data);
  const [dialog, setDialog] = React.useState<"import" | "bundle" | null>(null);
  const [said, setSaid] = React.useState<string | null>(null);
  /** The saves of a manual list this page knows of (manual-line.ts): kept across its tabs, dropped with the page. */
  const [line] = React.useState(createLine);
  const [fileDirty, setFileDirty] = React.useState(false);
  const fileGuard = usePageDraftGuard({ staysOnPage: true });
  // A recovery replaced core's data: a read of the file still out is sent again (its answer would
  // be the replaced file), what the page knew of the file's saves goes, and an open editor reads
  // the file (or takes that read).
  useUiEvent((ev) => {
    if (!isReplaced(ev)) return;
    rereadFileOut(qc, id);
    replaced(line);
  });
  const [format, followFormat] = useDraftFormat(feed);
  const inherit = useFeedInherit(feed, view, format);
  const api: FeedForm = useListsForm({
    kind: "feeds",
    saved: view.effective as FeedDef,
    inherit,
    what: "Feed",
    followKey: feedFollowKey,
    labels: FEED_LABELS,
    beforeSave: async (v, saved) =>
      saved && replacesEntries(v, saved)
        ? asking.ask({
            title: "Save settings that can replace entries?",
            body: replaceWords(saved).map((l, i) => <p key={i}>{l}</p>),
            confirmLabel: "Save format settings",
            destructive: true,
          })
        : true,
    onSaved: () => {
      // The gates changed while an update waited: core judges it again (feeds/mod.rs maybe_regate).
      if (rejudge.waits != null && !deepEqual(api.v.update_gates ?? {}, feed.update_gates ?? {})) rejudge.start(rejudge.waits);
    },
  });
  followFormat(api);
  useDomainsFollowFormat(api, format);
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  // A provider's feed is read as one of the formats its provider's module writes (core refuses another).
  const module = useFeedModule(feed);
  const state = feedState(feed, status.data);
  const tabs = [
    ...(manual ? [{ id: "file", label: fileDirty ? "File · unsaved" : "File" }] : []),
    { id: "overview", label: "Overview" },
    { id: "entries", label: "Entries" },
    { id: "settings", label: marked("Settings", api) },
    { id: "updates", label: "Updates", count: status.data?.pending_update?.status === "held" ? 1 : undefined },
    { id: "advanced", label: "Advanced" },
  ];
  const tab = useTab(tabs);
  const rename = useRenameFocus(tab, api.field("name").id);
  return (
    <div className="space-y-4">
      <PageHeader
        title={<SafeText>{feed.name || id}</SafeText>}
        documentTitle={feed.name || id}
        crumbs={[{ label: "Feeds", to: "/feeds" }, { label: <SafeText>{feed.name || id}</SafeText> }]}
        badges={<FeedBadges feed={feed} state={state} />}
        description={
          manual
            ? "A manual list: rules kept in a file on core and edited here. The bundles it is in decide what its entries do."
            : "One file of rules that a feed provider downloads. The bundles it is in decide what its entries do."
        }
        actions={
          <>
            <Button type="button" variant="outline" onClick={rename}>
              <PencilIcon /> Rename
            </Button>
            <Button type="button" variant="outline" onClick={() => setDialog("import")}>
              <UploadIcon /> Import…
            </Button>
          </>
        }
      />
      <ConfigRollout followKey={feedFollowKey(id)} title="This feed's settings on their way to the edges" />
      {api.warnings.length > 0 && <AttentionCallout item={{ tone: "attention", title: api.warnings.length === 1 ? "Saved, with a warning from core" : `Saved, with ${api.warnings.length} warnings from core`, effect: api.warnings.map((w) => w.message).join(" · ") }} />}
      {said && (
        <p role="status" data-slot="page-note" className="flex flex-wrap items-center gap-2 rounded-lg border border-info/40 bg-info-surface p-3 text-body">
          <span className="min-w-0 flex-1">{said}</span>
          <Button type="button" variant="ghost" size="sm" onClick={() => setSaid(null)}>
            Dismiss
          </Button>
        </p>
      )}
      <ObjectTabs tabs={tabs} value={tab} label="Feed" />
      {manual && (tab === "file" || fileDirty) && (
        <div {...(tab === "file" ? tabPanelProps(tab) : {})} hidden={tab !== "file"} className="outline-none">
          <DraftScope onDirty={setFileDirty}>
            <ManualFileEditor feed={feed} line={line} />
          </DraftScope>
        </div>
      )}
      {fileGuard.scope(<DraftMark dirty={fileDirty} />)}
      {fileGuard.dialog}
      <EditFrame
        api={api}
        tab={tab}
        label="Edit feed"
        saveLabel="Save feed"
        impact={<FeedImpact api={api} saved={feed} />}
        fields={
          <>
            <FeedBasics api={api} formats={moduleFormats(module)} formatsNote={formatsNote(module)} />
            <RuleHandling api={api} />
            <SafetyCheckSetting api={api} />
            <UpdateGates api={api} />
            <DeleteFeed feed={feed} api={api} />
          </>
        }
      >
        <FeedTabPanel tab={tab} feed={feed} update={search.update} inv={inv} rejudging={rejudge.rejudging} onAdd={() => setDialog("bundle")} />
      </EditFrame>
      {asking.dialog}
      {dialog === "import" && <ImportIntoDialog feed={feed} line={line} onClose={() => setDialog(null)} onDone={setSaid} />}
      {dialog === "bundle" && <AddToBundleDialog feeds={[id]} onClose={() => setDialog(null)} onDone={(text) => setSaid(text)} />}
    </div>
  );
}

export function FeedPage() {
  const { feedId = "" } = useParams({ strict: false });
  const feed = useEntity("feeds", feedId);
  const resolved = useResolvedFeed(feedId);
  // Once loaded, a failed refetch keeps the page mounted: the editor's text and the settings
  // form's draft stay.
  if (feed.data === undefined || resolved.data === undefined)
    return (
      <div className="space-y-4">
        <PageHeader title={<SafeText>{feedId}</SafeText>} documentTitle={feedId} crumbs={[{ label: "Feeds", to: "/feeds" }, { label: <SafeText>{feedId}</SafeText> }]} />
        {feed.error || resolved.error ? (
          <ErrorState
            error={feed.error ?? resolved.error}
            onRetry={() => {
              void feed.refetch();
              void resolved.refetch();
            }}
          />
        ) : (
          <LoadingState rows={8} />
        )}
        <p className="text-small text-muted-foreground">
          <Link to="/feeds" className="underline underline-offset-2">
            All feeds
          </Link>
        </p>
      </div>
    );
  return (
    <div>
      <FeedBody key={feedId} feed={feed.data} view={resolved.data} />
    </div>
  );
}
