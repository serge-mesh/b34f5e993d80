// A manual list's file and its editor (DESIGN §6.8, feeds.md §1). The logic is the editor's as it
// was (which save core holds is placed by save time: manual-line.ts); what it shows is rebuilt on
// the shared patterns, and what it used to say in passing messages stays on the page.
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Text } from "@codemirror/state";
import { RotateCcwIcon, SaveIcon } from "lucide-react";
import { CodeEditor, type CodeEditorHandle } from "@/components/patterns/code-editor";
import { useDraft } from "@/components/patterns/drafts";
import { Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/api/errors";
import { feedRunsOf, useUiEvent } from "@/api/events";
import { client, request, unwrap } from "@/api/http";
import { nextOrder } from "@/api/order";
import { qk } from "@/api/queries";
import type { FeedDef, FeedFile, FeedStatus, JobEvent, RunRow, SaveResult } from "@/api/types";
import { formatBytes, formatTime } from "@/lib/format";
import { utf8Length } from "@/lib/text";
import { feedRuns, fetchManualFile, rereadFileOut } from "./data";
import { DISABLED_NOTICE } from "./import";
import { learn, movedPast, pageWrite, placeable, recordSave, timeOrder, type Line, type Save, type SaveNotice } from "./manual-line";
import { UpdateResult } from "./updates";

interface FileMeta {
  version: string;
  saved_at: string;
  size: number;
}

const metaOf = (f: FeedFile): FileMeta => ({ version: f.version, saved_at: f.saved_at, size: f.size });
const saveOf = (f: FeedFile | null): Save => (f ? { version: f.version, at: f.saved_at } : { version: null, at: null });

/**
 * The save a run read (a stored run with its `updated_at`, or a `feed_run` event with its
 * `saved_at`), when it is a manual feed's save run (feeds.md §1): a re-ingest, an
 * expiry or a confirmation (`source_run`) applies an earlier save.
 */
function savedBy(r: { kind?: string | null; source_run?: number | null; version?: string | null }, at: string | null | undefined): Save | null {
  if (r.kind !== "save" || r.source_run != null || !r.version || !at) return null;
  return { version: r.version, at };
}

/** A save waiting for its run: the page's save of this version at this save time. */
interface Waiting {
  version: string;
  at: string | null;
}

interface EditorHandlers {
  onRun: (r: RunRow) => void;
  onFile: (f: FeedFile | null) => void;
  onStatus: (st: FeedStatus) => void;
  onPageSave: (n: SaveNotice) => void;
  onSaved: (m: FileMeta, snapshot: Text) => void;
  onIdle: (st: FeedStatus, items: RunRow[]) => void;
  onJob: (j: JobEvent, seen: number) => void;
  checkMoved: (fresh?: FeedFile | null, ours?: boolean) => void;
  onReplaced: (reread: boolean) => void;
}

const REPLACED_DISCARDED = "An instance recovery replaced the file before this save's run: the save was discarded.";
const REPLACED_UNCHECKED = "An instance recovery replaced the file before this save's run, and the file couldn't be read to check whether the save survived: reload it to see.";

export function ManualFileEditor({ feed, line }: { feed: FeedDef; line: Line }) {
  const id = feed.id ?? "";
  const file = useQuery<FeedFile | null>({
    queryKey: qk.manualFile(id),
    queryFn: ({ signal }) => fetchManualFile(id, signal),
    // Up to the download cap: read when the editor opens (again after the usual staleness, or
    // after a feed_run while it was closed, so a change made elsewhere shows) or when the editor
    // asks; never on focus, on reconnect or by the events that refresh feed views (its key is
    // outside the `feeds` prefix).
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
  if (file.data === undefined) return file.error ? <ErrorState error={file.error} onRetry={() => void file.refetch()} /> : <LoadingState rows={8} />;
  // Once open, a failed read never closes the editor (its text may be a draft): it says so above it.
  return (
    <div className="space-y-4">
      {file.error && <RefetchError error={file.error} onRetry={() => void file.refetch()} />}
      <ManualFileEditorInner
        key={id}
        feed={feed}
        line={line}
        latest={file.data}
        reload={async (join) => {
          const r = await file.refetch({ cancelRefetch: !join });
          if (r.error) throw r.error;
          return r.data ?? null;
        }}
      />
    </div>
  );
}

/**
 * The editor (core.md §12, feeds.md §1). Its base is the save the text was edited from: the one
 * a save returned (api.md §7 `base_version`, with its `saved_at`), never one read afterwards, so
 * another writer's change after the save makes the next save a 409 instead of being dropped.
 * Runs, events, file reads and the feed's status say which save core holds, by save time
 * (manual-line.ts); when that is later than the text's base (another writer's save, or a save of
 * the page made outside this editor) a clean editor takes the file and a dirty one says so. After
 * a save the page shows the run of that save, or of a later save that took its place, waiting for
 * it (event, or polling with backoff) however long the run takes, and says so when core makes no
 * run.
 */
function ManualFileEditorInner({ feed, line, latest, reload }: { feed: FeedDef; line: Line; latest: FeedFile | null; reload: (join?: boolean) => Promise<FeedFile | null> }) {
  const id = feed.id ?? "";
  const qc = useQueryClient();
  const editor = React.useRef<CodeEditorHandle>(null);
  const [initial] = React.useState(() => latest?.content ?? "");
  const [base, setBaseState] = React.useState<FileMeta | null>(latest ? metaOf(latest) : null);
  const [dirty, setDirtyState] = React.useState(false);
  // Unsaved text: its tab keeps it while another shows (components/patterns/drafts.tsx).
  useDraft(dirty);
  const [conflict, setConflict] = React.useState(false);
  const [elsewhere, setElsewhere] = React.useState<string | null>(null);
  const [waiting, setWaitingState] = React.useState<Waiting | null>(null);
  const [slow, setSlow] = React.useState(false);
  const [retryAt, setRetryAt] = React.useState<string | null>(null);
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<RunRow | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [reloading, setReloading] = React.useState(false);
  /** What the editor last did by itself or was told by core, said on the page. */
  const [said, setSaid] = React.useState<{ tone: "info" | "ok" | "failed"; text: string } | null>(null);
  // What the async handlers read: kept in step with the state above.
  const baseRef = React.useRef(base);
  /** The save the "changed elsewhere" banner was shown for: not shown again after Keep editing. */
  const bannerAt = React.useRef<string | null | undefined>(undefined);
  const dirtyRef = React.useRef(false);
  const waitingRef = React.useRef<Waiting | null>(null);
  const reloadingRef = React.useRef(false);
  /** The line moved while a reload ran: it is checked again after it. */
  const recheck = React.useRef(false);
  /** The wait a recovery found (a save waiting for its run): the file read after the recovery decides it (`endReplacedWait`). */
  const replacedWait = React.useRef<Waiting | null>(null);
  /** The file the page held when a recovery came (shown or not yet): what the recovery replaced, never placed (`onFile`). */
  const replacedFile = React.useRef<FeedFile | null | undefined>(undefined);
  /** Polls at once while a save waits (a job of the feed ended, or its end may have been missed). */
  const pollNow = React.useRef<(() => void) | null>(null);
  /** When the run shown as running now was reported to start, in the page's order of reports and reads (api/order.ts). */
  const runningSeen = React.useRef(0);
  /** The handlers below, as of the last render, for the async code (events, polls, writes). */
  const handlers = React.useRef<EditorHandlers | null>(null);
  /** Reads the newest runs and places them, oldest first. */
  const checkRuns = React.useCallback(async (): Promise<RunRow[] | null> => {
    const era = line.era;
    let items: RunRow[];
    try {
      items = await feedRuns(id);
    } catch {
      return null;
    }
    // Read before a recovery: runs it deleted, of saves later than the recovered file's.
    if (line.era !== era) return null;
    // A write of the page in flight may make runs of a save whose time the page doesn't know yet.
    if (!placeable(line)) return null;
    for (const r of [...items].reverse()) handlers.current?.onRun(r);
    handlers.current?.checkMoved();
    return items;
  }, [id, line]);

  const setBase = (m: FileMeta | null) => {
    baseRef.current = m;
    setBaseState(m);
  };
  const setWaiting = (w: Waiting | null) => {
    waitingRef.current = w;
    setWaitingState(w);
    setSlow(false);
    setRetryAt(null);
    setRunning(false);
  };
  const finish = (run: RunRow | null, text: string | null) => {
    setWaiting(null);
    setResult(run);
    setNotice(text);
  };
  const wait = (w: Waiting) => {
    if (!feed.enabled) {
      // A disabled feed gets no run (feeds.md §1): its saves are ingested once it is enabled.
      finish(null, DISABLED_NOTICE);
      return;
    }
    setResult(null);
    setNotice(null);
    setWaiting(w);
  };

  const adopt = (fresh: FeedFile | null) => {
    editor.current?.load(fresh?.content ?? "");
    setBase(fresh ? metaOf(fresh) : null);
    setConflict(false);
    setElsewhere(null);
  };
  const showBanner = (s: Save) => {
    if (bannerAt.current === s.at) return;
    bannerAt.current = s.at;
    setElsewhere(s.version ?? "none");
    // An import's base_version reads the version again rather than take this text's.
    void qc.invalidateQueries({ queryKey: qk.manualFile(id), refetchType: "none" });
  };
  /**
   * The newest save core holds is later than this text's base: a clean editor takes the file
   * (`fresh`, when the page has it, else read), a dirty one keeps its text and says so. `ours`: a
   * save of the page, so no "changed elsewhere" note.
   */
  const checkMoved = (fresh?: FeedFile | null, ours = false) => {
    const last = line.newest;
    if (!last || !movedPast(line, baseRef.current?.saved_at)) return;
    if (reloadingRef.current) {
      recheck.current = true;
      return;
    }
    if (dirtyRef.current) showBanner(last);
    else if (fresh !== undefined && timeOrder(fresh?.saved_at, last.at) === 0) {
      adopt(fresh);
      if (!ours) setSaid({ tone: "info", text: "The file changed elsewhere: reloaded." });
    } else void doReload(ours ? "ours" : "elsewhere");
  };
  /**
   * The file read after a recovery that found a save waiting for its run (`replacedWait`), if that
   * wait still runs: unless the file is that save (made after the recovery), the recovery discarded
   * the save, and no run of it comes. `fresh`: undefined when the file couldn't be read: then the
   * page can't tell, says so, and stops waiting (a run of the save, if it stood, isn't shown).
   */
  const endReplacedWait = (fresh: FeedFile | null | undefined) => {
    const w = replacedWait.current;
    replacedWait.current = null;
    if (!w || w !== waitingRef.current) return;
    if (fresh === undefined) finish(null, REPLACED_UNCHECKED);
    else if (!(fresh && fresh.version === w.version && timeOrder(fresh.saved_at, w.at) === 0)) finish(null, REPLACED_DISCARDED);
  };
  /**
   * Reads the file and takes it; `auto` when the line moved (not the Reload button), `replaced`
   * after a recovery: the line forgot its saves (manual-line.ts `replaced`) and takes this file's,
   * whatever its save time; a text not based on it is replaced when clean, else the banner says the
   * file changed (a save would be refused). A recovery while a reload is out sends its read again
   * (FeedDetail `rereadFileOut`): that reload gets the recovered file and takes it as `replaced`.
   */
  const doReload = async (auto?: "ours" | "elsewhere" | "replaced"): Promise<boolean> => {
    if (reloadingRef.current) return false;
    reloadingRef.current = true;
    setReloading(true);
    const doc = editor.current?.doc();
    const era = line.era;
    try {
      // The read is placed as any (onFile, as the query's data changes). After a recovery, a read
      // still out is the recovered file's (rereadFileOut): it is joined, not sent again.
      const fresh = await reload(auto === "replaced");
      if (auto === "replaced" || line.era !== era) {
        learn(line, saveOf(fresh));
        endReplacedWait(fresh);
        const b = baseRef.current;
        if ((b?.version ?? null) === (fresh?.version ?? null) && (b?.saved_at ?? null) === (fresh?.saved_at ?? null)) return true;
        if (dirtyRef.current || (editor.current && doc && editor.current.doc() !== doc)) {
          showBanner(saveOf(fresh));
          return false;
        }
        adopt(fresh);
        setSaid({ tone: "info", text: "An instance recovery replaced the file: reloaded." });
        return true;
      }
      // Applies only to the text it started from: text typed meanwhile stays, and the page says
      // the file changed. (A save during the download needs typing, or is refused with a 409:
      // the file moved.)
      if (editor.current && doc && editor.current.doc() !== doc) {
        if (line.newest && movedPast(line, baseRef.current?.saved_at)) showBanner(line.newest);
        return false;
      }
      adopt(fresh);
      if (auto === "elsewhere") setSaid({ tone: "info", text: "The file changed elsewhere: reloaded." });
      return true;
    } catch (e) {
      setSaid({ tone: "failed", text: `The file was not reloaded: ${errorMessage(e)}` });
      if (auto === "replaced" || line.era !== era) endReplacedWait(undefined);
      // The file moved and couldn't be read: the text stays, and the banner offers Reload.
      if (auto && line.newest && movedPast(line, baseRef.current?.saved_at)) showBanner(line.newest);
      return false;
    } finally {
      reloadingRef.current = false;
      setReloading(false);
      if (recheck.current) {
        recheck.current = false;
        void checkRuns();
      }
    }
  };

  /** One stored run: the save it read, by its time, and whether it ends the wait. */
  const onRun = (r: RunRow) => {
    const s = savedBy(r, r.updated_at);
    if (!s) return;
    learn(line, s);
    const w = waitingRef.current;
    if (!w) return;
    const order = timeOrder(s.at, w.at);
    if (order === 0) finish(r, null);
    else if (order > 0) {
      // Saves run one at a time and each run reads the file as it is then: a newer save before
      // this one's run started means only the newer file gets a run.
      finish(r, `The file changed again before this save's run started, so the run read the newer file (version ${s.version?.slice(0, 16)}).`);
    }
  };
  /**
   * The file the editor opened on, then each read of it (an inline Retry, a reload). One the page
   * held when a recovery came is what the recovery replaced (a save it overtook, a read that landed
   * just before it): its save isn't placed (reads still out then are sent again: FeedDetail).
   */
  const onFile = (f: FeedFile | null) => {
    if (placeable(line) && f !== replacedFile.current) learn(line, saveOf(f));
    checkMoved(f);
  };
  /** The feed's status, read by a poll: its file's version and save time without the content. */
  const onStatus = (st: FeedStatus) => {
    if (!placeable(line)) return;
    learn(line, { version: st.version ?? null, at: st.saved_at ?? null });
    checkMoved();
  };
  /**
   * A save of the page: this editor's own (its text is already based on it), an import, or a save
   * this editor's earlier instance made and that landed after a tab switch closed it. Every open
   * editor shows its run; one whose text isn't based on it takes it or says the file changed.
   */
  const onPageSave = (n: SaveNotice) => {
    wait({ version: n.version, at: n.at });
    const known = n.content !== null && n.at !== null ? { version: n.version, content: n.content, saved_at: n.at, size: utf8Length(n.content) } : undefined;
    checkMoved(known, true);
  };
  /** This editor's own save landed: the text it sent is the new base (its run is waited for as any save of the page's). */
  const onSaved = (m: FileMeta, snapshot: Text) => {
    setConflict(false);
    setElsewhere(null);
    setBase(m);
    editor.current?.markClean(snapshot);
  };
  /**
   * Core shows the feed idle and stored no run for the save waited on: say why (feeds.md §1). A
   * disabled feed gets none. No run is coming when the newest run already read the file core
   * holds (an import's aside; a pending retry then finds nothing to do). Else a run that couldn't
   * start (a full heavy lane) or failed is tried again at `manual_retry_at`, or the run is about
   * to start (core frees the feed just before it starts a save queued behind its run): keep
   * waiting.
   */
  const onIdle = (st: FeedStatus, items: RunRow[]) => {
    const w = waitingRef.current;
    // After a recovery, the file read after it decides first (endReplacedWait).
    if (!w || w === replacedWait.current) return;
    if (!st.enabled) {
      finish(null, DISABLED_NOTICE);
      return;
    }
    setRetryAt(st.manual_retry_at ?? null);
    const newestRun = items.find((r) => !!r.blob && r.kind !== "import");
    if (!(st.version && newestRun?.blob?.startsWith(st.version))) return;
    finish(
      newestRun,
      timeOrder(st.saved_at, w.at) > 0
        ? `The file changed again before this save's run started, and run ${newestRun.id} already read the newer text, so core made no new run.`
        : `Core made no new run: run ${newestRun.id} already read this text, so its result stands.`,
    );
  };
  /** A heavy job of this feed started or ended (a `job` event): an end is checked at once. */
  const onJob = (j: JobEvent, seen: number) => {
    if (!waitingRef.current) return;
    if (j.phase === "start") runningSeen.current = seen;
    setRunning(j.phase === "start");
    if (j.phase === "end") pollNow.current?.();
  };
  /** A recovery: the file is read again and taken as it is; a save waiting for its run waits for that read (endReplacedWait). */
  const onReplaced = (reread: boolean) => {
    replacedWait.current = waitingRef.current;
    replacedFile.current = qc.getQueryData<FeedFile | null>(qk.manualFile(id));
    // A save's answer told of the recovery (`reread`; the replacement's resync re-sends a read itself,
    // FeedDetail): a reload already out may have been answered before core took that save, so it
    // is sent again, and the file read that decides the wait is newer than the save.
    if (reread && reloadingRef.current) rereadFileOut(qc, id);
    void doReload("replaced");
  };
  React.useEffect(() => {
    handlers.current = { onRun, onFile, onStatus, onPageSave, onSaved, onIdle, onJob, checkMoved, onReplaced };
  });

  // The file the editor opened on, then each read of it while open.
  React.useEffect(() => {
    handlers.current?.onFile(latest);
  }, [latest]);

  React.useEffect(() => {
    // Runs stored since the file was read (or while the editor was closed).
    void checkRuns();
    const onNotice = (n: SaveNotice) => handlers.current?.onPageSave(n);
    // A write of the page that started no wait (failed, or changed nothing): runs stored while it
    // was in flight weren't placed (manual-line.ts).
    const onRecheck = () => void checkRuns();
    // A recovery: the file is read again and taken as it is.
    const onReplaced = (reread: boolean) => handlers.current?.onReplaced(reread);
    line.listeners.add(onNotice);
    line.rechecks.add(onRecheck);
    line.replacements.add(onReplaced);
    return () => {
      line.listeners.delete(onNotice);
      line.rechecks.delete(onRecheck);
      line.replacements.delete(onReplaced);
    };
  }, [line, checkRuns]);

  useUiEvent((ev) => {
    // `lagged` and `resync`: events may have been missed (api/events.ts). While a save waits, its
    // poll reads the feed's status too, which ends a run whose end was missed.
    if (ev.type === "lagged" || ev.type === "resync") {
      if (pollNow.current) pollNow.current();
      else void checkRuns();
      return;
    }
    if (ev.type === "job") {
      // Any run of the feed (feed_ingest, feed_reingest, …): a save's run waits behind it.
      const j = ev.data as JobEvent | null;
      if (typeof j?.kind === "string" && j.kind.startsWith("feed_") && j.target === id) handlers.current?.onJob(j, nextOrder());
      // Core dropped job reports before this one (JobEvent.dropped): this feed's end may be among them.
      if (typeof j?.dropped === "number" && j.dropped > 0) pollNow.current?.();
      return;
    }
    // Runs stored since the previous event (coalesced). One that lists only some may have left
    // this feed's out:
    // its runs are read and placed.
    if (ev.type !== "feed_run") return;
    const { runs, truncated } = feedRunsOf(ev.data);
    if (truncated) return void checkRuns();
    // Each of this feed's runs names the save it read (version, saved_at): placed without a
    // request; the runs are read only when one may be the run a save waits for (its result is
    // the stored row).
    let read = false;
    for (const d of runs) {
      if (d.feed !== id) continue;
      const s = savedBy(d, d.saved_at);
      if (!s) continue;
      if (placeable(line) && learn(line, s)) handlers.current?.checkMoved();
      const w = waitingRef.current;
      if (w && timeOrder(s.at, w.at) >= 0) read = true;
    }
    if (read) void checkRuns();
  });

  // Poll with backoff while a save waits for its run, in case the event stream is down; each poll
  // reads the feed's status first, so a feed core shows idle has stored every run it made.
  React.useEffect(() => {
    if (!waiting) return;
    const ctrl = new AbortController();
    const stopped = () => ctrl.signal.aborted;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let delay = 2000;
    let polls = 0;
    let inFlight = false;
    const tick = async () => {
      if (inFlight) return;
      inFlight = true;
      clearTimeout(timer);
      try {
        const sent = nextOrder();
        const era = line.era;
        const read = await unwrap(client.GET("/api/ui/v1/feeds/{id}/status", { params: { path: { id } } })).catch(() => null);
        if (stopped()) return;
        const items = await checkRuns();
        if (stopped() || waitingRef.current !== waiting) return;
        // Read before a recovery: the replaced file's version and save time, its busy state.
        const st = line.era === era ? read : null;
        // Read after the run shown as running was reported to start, and the feed isn't busy: that
        // run ended, though its end never came (a reconnect, `lagged`, `dropped`: api.md §7).
        if (st && !st.busy && sent > runningSeen.current) setRunning(false);
        if (st) handlers.current?.onStatus(st);
        if (st && items && !st.busy) handlers.current?.onIdle(st, items);
        else setRetryAt(null);
        if (stopped() || waitingRef.current !== waiting) return;
        polls++;
        if (polls >= 3) setSlow(true);
        timer = setTimeout(() => void tick(), delay);
        delay = Math.min(delay * 2, 30_000);
      } finally {
        inFlight = false;
      }
    };
    pollNow.current = () => void tick();
    void tick();
    return () => {
      ctrl.abort();
      clearTimeout(timer);
      pollNow.current = null;
    };
  }, [waiting, checkRuns, id, line]);

  const save = useMutation({
    mutationFn: async () => {
      const snapshot = editor.current?.doc() ?? Text.of([initial]);
      const content = snapshot.toString();
      const sent = baseRef.current?.version ?? null;
      return pageWrite(
        line,
        // The file as it is (api.md §7); base_version left out only for the first save.
        () =>
          request<SaveResult>("PUT", `/feeds/${encodeURIComponent(id)}/file`, {
            query: { base_version: sent ?? undefined },
            body: new Blob([content], { type: "text/plain;charset=utf-8" }),
          }),
        (r) => {
          // As it lands, whether or not this editor is still open (a tab switch closes it): the
          // line and the cache take the save (core's save time with it), this editor marks the
          // text it sent clean, and any other open editor of the feed takes the new file or says
          // it changed (manual-line.ts).
          const m: FileMeta = { version: r.version, saved_at: r.saved_at ?? baseRef.current?.saved_at ?? "", size: utf8Length(content) };
          qc.setQueryData<FeedFile>(qk.manualFile(id), { ...m, content });
          handlers.current?.onSaved(m, snapshot);
          if (r.changed) recordSave(line, { version: r.version, at: r.saved_at ?? null, content });
          return r;
        },
      );
    },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["feeds", id] });
      if (!r.changed) setSaid({ tone: "info", text: "Nothing changed: the file already holds this text." });
      else setSaid({ tone: "ok", text: feed.enabled ? "Saved. The update's result follows." : "Saved." });
    },
    onError: (e) => {
      // Runs stored meanwhile are read again as the write ends (pageWrite, manual-line.ts).
      if (e instanceof ApiError && e.status === 409) setConflict(true);
      setSaid({ tone: "failed", text: `Not saved: ${errorMessage(e)}` });
    },
  });
  return (
    <div className="space-y-4">
      {conflict && (
        <div role="alert" className="space-y-2 rounded-lg border border-critical/40 bg-critical-surface p-3 text-body">
          <p className="font-medium text-critical-foreground">The file changed since you opened it</p>
          <p>Someone saved, imported or appended to it in the meantime. Reload to see their version (your edits are lost), or copy your text first.</p>
          <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload()}>
            <RotateCcwIcon /> Reload the file
          </Button>
        </div>
      )}
      {!conflict && elsewhere && (
        <div role="alert" className="space-y-2 rounded-lg border border-attention/50 bg-attention-surface p-3 text-body">
          <p className="font-medium text-attention-foreground">The file changed elsewhere</p>
          <p>
            Someone saved, imported or appended to it (version <Mono>{elsewhere.slice(0, 16)}</Mono>) while you were editing. Your text is not based on it: saving it is refused until you reload. Copy what you want to keep, then reload.
          </p>
          <span className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={reloading} onClick={() => void doReload()}>
              <RotateCcwIcon /> Reload the file
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setElsewhere(null)}>
              Keep editing
            </Button>
          </span>
        </div>
      )}
      <Panel
        title="File"
        description={
          base ? (
            <>
              Version <Mono>{base.version.slice(0, 16)}</Mono>, saved {formatTime(base.saved_at)}, {formatBytes(base.size)}. A save is read into entries at once, as an update of its own.
            </>
          ) : (
            "No file yet. Type the first rules and save."
          )
        }
        actions={
          <>
            {dirty && (
              <Button variant="ghost" onClick={() => editor.current?.revert()}>
                Discard
              </Button>
            )}
            <Button onClick={() => save.mutate()} disabled={!dirty || save.isPending}>
              <SaveIcon /> {save.isPending ? "Saving…" : "Save"}
            </Button>
          </>
        }
      >
        <CodeEditor
          ref={editor}
          initial={initial}
          onDirtyChange={(d) => {
            dirtyRef.current = d;
            setDirtyState(d);
            // What was said about the text before it was typed in no longer describes it.
            if (d) setSaid(null);
          }}
          ariaLabel={`File of ${feed.name || id}`}
        />
        <p role="status" data-slot="editor-note" data-tone={said?.tone} className={said?.tone === "failed" ? "mt-2 text-small text-critical-foreground" : "mt-2 text-small text-muted-foreground"}>
          {said ? (
            <SafeText>{said.text}</SafeText>
          ) : dirty ? (
            "Unsaved changes"
          ) : null}
        </p>
      </Panel>
      {notice && (
        <p role="status" className="rounded-lg border border-info/40 bg-info-surface p-3 text-body">
          {notice}
        </p>
      )}
      {(waiting || result) && <UpdateResult run={waiting ? null : result} slow={slow} retryAt={retryAt} running={running} />}
    </div>
  );
}
