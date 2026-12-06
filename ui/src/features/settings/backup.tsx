// Settings → Backup and recovery (decision record 0240): "Back up this instance" downloads a
// backup of the whole instance; "Recover from a backup" replaces the instance with one. A
// recovery is destructive and restarts core: the page says what it replaces and what stays,
// asks before it sends anything, and follows the operation through core's restart (the
// operation is core's, in `GET instance/recovery`, whether or not this page stays).
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { download, request } from "@/api/http";
import { useConnection } from "@/api/events";
import { qk } from "@/api/queries";
import type { RecoveryOperation, RecoveryView } from "@/api/types";
import { Panel } from "@/components/patterns/page";
import { ErrorState } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { formatBytes, formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";

/** The backup download of this page (one at a time): kept while the page moves between tabs, so its progress and Cancel stay reachable. */
interface BackupJob {
  downloading: boolean;
  received: number;
  error: unknown;
  cancelled: boolean;
  doneAt: number | null;
  cancel: (() => void) | null;
}

const IDLE: BackupJob = { downloading: false, received: 0, error: null, cancelled: false, doneAt: null, cancel: null };
let backupJob: BackupJob = IDLE;
const backupListeners = new Set<() => void>();

function setBackupJob(patch: Partial<BackupJob>) {
  backupJob = { ...backupJob, ...patch };
  for (const l of backupListeners) l();
}

function useBackupJob(): BackupJob {
  return React.useSyncExternalStore(
    (cb) => {
      backupListeners.add(cb);
      return () => {
        backupListeners.delete(cb);
      };
    },
    () => backupJob,
  );
}

/** For tests: a page that never downloaded a backup. */
export function resetBackupJob() {
  backupJob = IDLE;
}

/**
 * Downloads a backup. Core writes it as it sends it (its size isn't known ahead), from a
 * snapshot it takes first. Cancel stops the body, which closes the connection: core frees its one
 * backup slot and the snapshot then.
 */
async function startBackup() {
  if (backupJob.downloading) return;
  const ctrl = new AbortController();
  setBackupJob({ downloading: true, received: 0, error: null, cancelled: false, cancel: () => ctrl.abort() });
  try {
    await download("/instance/backup", undefined, `picket-backup-${new Date().toISOString().slice(0, 10)}.tar.zst`, {
      signal: ctrl.signal,
      onProgress: (received) => setBackupJob({ received }),
    });
    setBackupJob({ doneAt: Date.now() });
  } catch (e) {
    if (ctrl.signal.aborted) setBackupJob({ cancelled: true });
    else setBackupJob({ error: e });
  } finally {
    setBackupJob({ downloading: false, cancel: null });
  }
}

/** What a refused request says, in words. */
function refusal(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  return e instanceof Error ? e.message : String(e);
}

function BackupPanel() {
  const job = useBackupJob();
  return (
    <Panel
      title="Back up this instance"
      description="One file with everything needed to recover this instance, as it is now: the configuration with its secrets, the feeds with their stored entries, the bundles and their versions, lookups and verdicts, alerts with their evidence, the change history, this server's identity and the LAN CA."
    >
      <div className="space-y-3">
        <div className="rounded-md border bg-muted/40 p-3 text-body">
          <p className="font-medium">A backup doesn't contain:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            <li>the query log and the charts (a recovered instance starts them anew)</li>
            <li>the browser lists (rebuilt when core starts)</li>
          </ul>
          <p className="mt-2 font-medium text-attention-foreground">
            The file holds this server's private keys, the LAN CA's key and the key that opens the stored secrets. Keep it as private as the server itself, and
            encrypt it where you store it.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" disabled={job.downloading} onClick={() => void startBackup()}>
            {job.downloading ? "Downloading the backup…" : "Download a backup"}
          </Button>
          {job.downloading && (
            <Button type="button" variant="ghost" onClick={() => job.cancel?.()}>
              Cancel the backup
            </Button>
          )}
          {job.downloading && (
            <span className="text-small tabular-nums text-muted-foreground" aria-hidden data-slot="backup-progress">
              {formatBytes(job.received)} so far
            </span>
          )}
          <output className="sr-only">{job.downloading ? "The backup is downloading." : ""}</output>
        </div>
        <p className="text-small text-muted-foreground">
          Core keeps serving while it writes the backup. The page holds the file until the browser saves it; for a very large instance, use{" "}
          <code>picket-core backup</code> on the server instead.
        </p>
        {!job.downloading && job.doneAt !== null && job.error === null && !job.cancelled && (
          <output className="block text-body text-ok-foreground" data-slot="backup-done">
            Backed up at {formatTime(job.doneAt)}. The file is in this browser's downloads.
          </output>
        )}
        {!job.downloading && job.cancelled && (
          <output className="block text-body text-muted-foreground">The backup was cancelled. No file was saved.</output>
        )}
        {job.error !== null && (
          <p role="alert" className="text-body text-attention-foreground" data-slot="backup-error">
            <SafeText>{`The backup failed: ${refusal(job.error)}`}</SafeText>
          </p>
        )}
      </div>
    </Panel>
  );
}

/** The phases an operation passes through while core serves (the others last only while it is down). */
/** The phases an operation ends in: any other is under way (`starting` too, until confirmed). */
const ENDED: ReadonlySet<string> = new Set(["rejected", "completed", "failed"]);
const underWayPhase = (phase: string) => !ENDED.has(phase);

/** What an operation's phase means, in words. */
export function phaseText(op: RecoveryOperation, restarting: boolean): string {
  switch (op.phase) {
    case "validating":
      return "Core is checking the backup. Nothing has changed yet.";
    case "accepted":
      return restarting
        ? "The backup was accepted. Core is restarting to install it: this page loses its connection, then asks you to sign in again."
        : "The backup was accepted. Core restarts in a moment to install it.";
    case "rejected":
      return "The backup was refused. Nothing changed.";
    case "completed":
      return "This instance was recovered from the backup.";
    case "failed":
      // Installed, then rolled back: what it installed went to recovery/failed/. Not installed:
      // the instance stays (or went back to) what it was.
      return op.installed_at
        ? "The recovered instance didn't start, so core went back to the state it had before. What it installed stays on the server (recovery/failed/) for at least 7 days; a start after that tries to remove it."
        : "Core couldn't install the backup, so this instance is as it was.";
    default:
      return "Core is installing the backup.";
  }
}

/** Whether `v` shows an operation under way, or not yet the end of the one this page sent. */
/** How long the page follows core's operations after a send whose answer was lost. */
const LOST_FOLLOW_MS = 30_000;

/**
 * Whether `v` (read at `readAt`) shows an operation under way, or not yet the end of the one this
 * page sent, or a send whose answer was lost (at `lostAt`) is recent or not followed by a read
 * yet: core may have taken it.
 */
function following(v: RecoveryView | undefined, readAt: number, sentId: string | null, lostAt: number | null): boolean {
  const current = v?.current ?? null;
  if (current !== null && underWayPhase(current.phase)) return true;
  if (lostAt !== null && (readAt <= lostAt || Date.now() - lostAt < LOST_FOLLOW_MS)) return true;
  if (sentId === null) return false;
  const ops = [...(current ? [current] : []), ...(v?.recent ?? [])];
  return !ops.some((o) => o.id === sentId && !underWayPhase(o.phase));
}

/** A read that failed on its way (core restarting): worth asking again; a refusal isn't. */
const transient = (e: unknown) => e instanceof ApiError && (e.status === 0 || e.status >= 500);

/**
 * Core's recovery operations. While one runs, or until the one this page sent (`sentId`) ends,
 * they are read every second: nothing else says when it moves on, and through core's restart a
 * read fails, so a failure on its way is asked again until core answers.
 */
function useRecovery(sentId: string | null, lostAt: number | null) {
  const qc = useQueryClient();
  return useQuery({
    queryKey: qk.recovery,
    queryFn: ({ signal }) => request<RecoveryView>("GET", "/instance/recovery", { signal }),
    refetchInterval: (q) => (following(q.state.data, q.state.dataUpdatedAt, sentId, lostAt) ? 1000 : false),
    retry: (n, e) => {
      const q = qc.getQueryState<RecoveryView>(qk.recovery);
      return following(q?.data, q?.dataUpdatedAt ?? 0, sentId, lostAt) ? transient(e) : n < 1;
    },
    retryDelay: 2000,
  });
}

/** A send that failed on its way (no answer, or a gateway's): core may have taken the file. */
const lostAnswer = (e: unknown) => e instanceof ApiError && (e.status === 0 || (e.status >= 500 && e.status !== 507));

/** The colour of an operation's phase: done, refused or failed, or under way. */
function phaseTone(phase: RecoveryOperation["phase"]): string {
  if (phase === "completed") return "text-ok-foreground";
  if (phase === "rejected" || phase === "failed") return "text-attention-foreground";
  return "text-foreground";
}

function OperationLine({ op, restarting }: Readonly<{ op: RecoveryOperation; restarting: boolean }>) {
  const tone = phaseTone(op.phase);
  return (
    <li className="space-y-0.5" data-slot="recovery-operation" data-phase={op.phase}>
      <p className={tone}>{phaseText(op, restarting)}</p>
      <p className="text-small text-muted-foreground">
        Received {formatTime(op.received_at)} ({formatBytes(op.archive_bytes)}
        {op.source === "cli" ? ", from picket-core recover" : ""})
        {op.backup ? ` · a backup of ${escapeControl(op.backup.instance_id)} taken ${formatTime(op.backup.created_at)} by core ${escapeControl(op.backup.core_version)}` : ""}
        {op.finished_at ? ` · ended ${formatTime(op.finished_at)}` : ""}
      </p>
      {op.error && (
        <p className="break-words text-small">
          <SafeText>{op.error}</SafeText>
        </p>
      )}
      {op.phase === "completed" && op.previous_kept_until && (
        <p className="text-small text-muted-foreground">
          The state it replaced is kept on the server until at least {formatTime(op.previous_kept_until)} (a start after that tries to remove it), unless
          another recovery replaces it first.
        </p>
      )}
    </li>
  );
}

function RecoverPanel({ draftDirty }: Readonly<{ draftDirty: boolean }>) {
  const qc = useQueryClient();
  const connection = useConnection();
  const [file, setFile] = React.useState<File | null>(null);
  const [confirming, setConfirming] = React.useState(false);
  const [sentId, setSentId] = React.useState<string | null>(null);
  const [lostAt, setLostAt] = React.useState<number | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const status = useRecovery(sentId, lostAt);
  const data = status.data;
  const current = data?.current ?? null;
  const recover = useMutation({
    mutationFn: (f: File) =>
      request<RecoveryOperation>("POST", "/instance/recovery", {
        body: f,
        headers: { "Content-Type": "application/octet-stream" },
      }),
    onMutate: () => setLostAt(null),
    onError: (e) => {
      if (!lostAnswer(e)) return;
      // Core may have taken it: follow its operations until that is known.
      setLostAt(Date.now());
      void qc.invalidateQueries({ queryKey: qk.recovery });
    },
    onSuccess: (op: RecoveryOperation | null | undefined) => {
      // No operation in the answer (none, or a body without one): as good as lost, so follow
      // core's operations.
      if (!op || typeof op.id !== "string") {
        setLostAt(Date.now());
        void qc.invalidateQueries({ queryKey: qk.recovery });
        return;
      }
      setSentId(op.id);
      setFile(null);
      if (input.current) input.current.value = "";
      void qc.invalidateQueries({ queryKey: qk.recovery });
    },
  });
  // Nothing is offered while core's operations are unknown (not read, the last read failed, or
  // not read since a send whose answer was lost): one may be under way.
  const unresolved = lostAt !== null && status.dataUpdatedAt <= lostAt;
  const underWay = data === undefined || status.isError || unresolved || (current !== null && underWayPhase(current.phase));
  // The restart: core asked for it, or the connection went once the backup was accepted.
  const restarting = !!data?.restarting || (current?.phase === "accepted" && connection !== "open");
  return (
    <Panel
      title="Recover from a backup"
      description="Replaces this whole instance with the one in a backup file, then restarts core."
    >
      <div className="space-y-3">
        <div className="rounded-md border bg-muted/40 p-3 text-body">
          <p className="font-medium">What a recovery does:</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">
            <li>Core checks the whole file first; a file it refuses changes nothing.</li>
            <li>
              Everything the backup holds replaces what this instance has now, including this server's identity and the LAN CA. The query log and the charts
              start empty.
            </li>
            <li>
              The administrator password stays the one you use now. For each edge the backup knows with the same key, what it reported and the requests and
              temporary allows waiting for it stay too: the edges don't go back in time with core. An edge added or paired again since the backup keeps none
              of that.
            </li>
            <li>Core restarts: every open page loses its connection and asks for the password again. Pages that read the old data reload.</li>
            <li>
              The state it replaces is kept on the server for 7 days, or until another recovery replaces it. If the recovered instance doesn't start, core goes
              back to it by itself.
            </li>
          </ul>
          <p className="mt-2 text-small text-muted-foreground">
            Core recovers only backups made by a release with the same database version. On the server, <code>picket-core recover</code> does the same with
            core stopped.
          </p>
        </div>
        {draftDirty && (
          <output className="block text-body text-attention-foreground">
            The settings form has unsaved changes. A recovery replaces the settings they were made from.
          </output>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={input}
            type="file"
            accept=".zst,.tar.zst,application/zstd"
            aria-label="Backup file"
            disabled={underWay || recover.isPending}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="max-w-full text-body file:mr-3 file:rounded-md file:border file:bg-background file:px-3 file:py-1"
          />
          <Button type="button" variant="destructive" disabled={!file || underWay || recover.isPending} onClick={() => setConfirming(true)}>
            {recover.isPending ? "Sending the backup…" : "Recover from this backup"}
          </Button>
        </div>
        {recover.isError && !lostAnswer(recover.error) && (
          <p role="alert" className="text-body text-attention-foreground" data-slot="recovery-refused">
            <SafeText>{`Core didn't take the backup: ${refusal(recover.error)}`}</SafeText>
          </p>
        )}
        {recover.isError && lostAnswer(recover.error) && (
          <p role="alert" className="text-body text-attention-foreground" data-slot="recovery-unknown">
            <SafeText>{`Core's answer was lost (${refusal(recover.error)}): it may have taken the backup. Its operations below say so once core answers.`}</SafeText>
          </p>
        )}
        {status.isError && <ErrorState error={status.error} onRetry={() => void status.refetch()} />}
        {data && (current || data.recent.length > 0) && (
          <ol className="space-y-3 border-t pt-3 text-body" aria-live="polite">
            {current && <OperationLine op={current} restarting={restarting} />}
            {data.recent.map((op) => (
              <OperationLine key={op.id} op={op} restarting={false} />
            ))}
          </ol>
        )}
      </div>
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Replace this instance with the backup?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2 text-body text-foreground">
                <p>
                  Once core accepts the file, it restarts and everything this instance holds now is replaced, as listed on the page. Core keeps the current state
                  for 7 days, or until another recovery replaces it. Download a backup of it first if you may want it later.
                </p>
                <p className="font-mono text-small break-all">{file ? `${escapeControl(file.name)} (${formatBytes(file.size)})` : ""}</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction destructive onClick={() => file && recover.mutate(file)}>
              Recover from this backup
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Panel>
  );
}

export function BackupTab({ draftDirty }: { draftDirty: boolean }) {
  return (
    <div className="space-y-4">
      <BackupPanel />
      <RecoverPanel draftDirty={draftDirty} />
    </div>
  );
}
