// Core itself: identity, settings, the LAN CA rotation, config issues, secrets, jobs. (System area.)
import { CancelledError, useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { client, request, unwrap } from "../http";
import { ApiError } from "../errors";
import { DEFAULT_DOWNLOAD_MIB, type DownloadCap } from "@/lib/import-file";
import { fetchAllPages } from "../entities";
import type { Issue, Page, SecretView, SettingsView } from "../types";
import { qk, READ_ON_OPEN } from "./keys";
import { serialised } from "./entities";

/** Core's identity; read again whenever the event socket opens, for its version (READ_ON_OPEN, app-shell.tsx). */
export function useIdentity() {
  return useQuery({
    queryKey: qk.identity,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/identity", { signal })),
    staleTime: 5 * 60_000,
    meta: READ_ON_OPEN,
  });
}

/**
 * This browser's session (`GET session`): who, since when, and when it ends at the latest. The
 * shell reads it once at startup, so a browser without a session is asked for the password at
 * once (the 401 opens the sign-in: api/session.ts), and again after a sign-in or a password
 * change.
 */
export function useSession() {
  return useQuery({
    queryKey: qk.session,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/session", { signal })),
    staleTime: Infinity,
    retry: false,
  });
}

/**
 * The settings view. `refetchInterval` polls it while this view's observer is mounted, from the
 * view read last (e.g. the LAN CA tab while core's clock isn't synchronised: no event says when
 * it is).
 */
export function useSettings(opts: { refetchInterval?: (view: SettingsView | undefined) => number | false } = {}) {
  const poll = opts.refetchInterval;
  return useQuery({
    queryKey: qk.settings,
    queryFn: ({ signal }) => fetchSettings(signal),
    refetchInterval: poll ? (q) => poll(q.state.data) : undefined,
  });
}


export function fetchSettings(signal?: AbortSignal) {
  return unwrap(client.GET("/api/ui/v1/settings", { signal }));
}

/**
 * The download size cap an import is bounded by (api.md §7), read from the settings
 * (`feeds.max_download_mib`) as an import starts; core's default (core.md §5) when they can't be
 * read, which the refusal then says.
 */
export async function downloadCap(qc: QueryClient): Promise<DownloadCap> {
  // A recovery or reconnect cancels reads in flight (api/events.ts invalidateAll): asked again.
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const s = await qc.query({ queryKey: qk.settings, queryFn: ({ signal }) => fetchSettings(signal), staleTime: 0, retry: false });
      // Left out, core's default applies (settings.rs serde defaults).
      return { bytes: (s.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB) * MIB, fromSettings: true };
    } catch (e) {
      // Unreadable settings: core's default below.
      if (!(e instanceof CancelledError)) break;
    }
  }
  return { bytes: DEFAULT_DOWNLOAD_MIB * MIB, fromSettings: false };
}

const MIB = 1024 * 1024;

/** Core's `409` code for a settings write whose `base_version` is no longer the settings' version (settings.rs, A-50). */
export const SETTINGS_CHANGED = "settings_changed";

/**
 * A settings save core refused because the settings are no longer the ones the form was edited
 * from (`409 settings_changed`: another tab, another admin). Nothing was changed.
 * `current` is the settings view read right after, null when it couldn't be read.
 */
export class StaleSettings extends Error {
  constructor(
    readonly refusal: ApiError,
    readonly current: SettingsView | null,
  ) {
    super("These settings changed since you started editing: reload them or keep your changes, then save again.");
  }
}

/**
 * Saves a partial nested settings object, in one write queue for the settings. Core stores one
 * value per key (settings.rs `KEYS`; `crosscheck`, `resolver` and `alerts.delays` are one key
 * each), replaces every key a patch names, and removes the stored value of a key sent as `null`.
 *
 * `baseVersion` is the `version` of the settings the change was decided on: core refuses the
 * write when the settings moved since, whichever key moved (`PUT /settings?base_version=`, `409
 * settings_changed`, checked in the write's own transaction). That refusal is `StaleSettings`
 * with the settings read again. Without `baseVersion` the write is unconditional: for a save that
 * names one key and means it whatever the others hold, and for "Save mine over it".
 * Resolves to core's answer, the settings view after the write.
 */
export function useSaveSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ patch, baseVersion }: { patch: Record<string, unknown>; baseVersion?: string }) =>
      serialised("settings", async () => {
        try {
          return await request<SettingsView | undefined>("PUT", "/settings", { body: patch, query: baseVersion === undefined ? undefined : { base_version: baseVersion } });
        } catch (e) {
          if (e instanceof ApiError && e.status === 409 && e.code === SETTINGS_CHANGED) throw new StaleSettings(e, await fetchSettings().catch(() => null));
          throw e;
        }
      }),
    // Core answers with the settings as they are now: shown at once, and the next save is based
    // on their version without waiting for a read.
    onSuccess: (view) => {
      if (isSettingsView(view)) qc.setQueryData(qk.settings, view);
    },
    onError: (e) => {
      // What the settings are now, at once: the form says what changed under its draft.
      if (e instanceof StaleSettings && e.current) qc.setQueryData(qk.settings, e.current);
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.settings });
      void qc.invalidateQueries({ queryKey: qk.issues });
      // The default profile is a setting: what each device gets is core's (`configured`, A-4).
      void qc.invalidateQueries({ queryKey: ["devices"] });
      // The sign-in limits are settings (`web.session_idle`, `web.session_lifetime`), and they
      // apply to open sign-ins at once: what this browser's session says about itself is read again.
      void qc.invalidateQueries({ queryKey: qk.session });
      void qc.invalidateQueries({ queryKey: qk.identity });
      // The delays in effect are part of the alert kinds' catalogue (`alerts.delays`).
      void qc.invalidateQueries({ queryKey: qk.alertKinds });
    },
  });
}

const isSettingsView = (v: unknown): v is SettingsView => v !== null && typeof v === "object" && typeof (v as SettingsView).version === "string" && typeof (v as SettingsView).settings === "object";

/**
 * Core's `409` code for a rotation whose `lanca.rotate_from` is no longer the current root
 * (lanca::rotation `ROOT_CHANGED`, core 07acc1c): another change replaced it.
 */
export const LANCA_ROOT_CHANGED = "lanca_root_changed";

/**
 * A LAN CA rotation refused because the root it named in `lanca.rotate_from` is no longer the
 * current one (core's `409 lanca_root_changed`: another change replaced it). `current` is the
 * settings view read right after (null when it couldn't be read).
 */
export class StaleRoot extends Error {
  constructor(
    readonly refusal: ApiError,
    readonly current: SettingsView | null,
  ) {
    super(refusal.message);
  }
}

/** Core's own `503 unavailable` (web/error.rs `CoreError::Unavailable`; on PUT settings, its clock isn't synchronised). */
export function isCoreUnavailable(e: unknown): boolean {
  return e instanceof ApiError && e.status === 503 && e.code === "unavailable";
}

/**
 * Whether a write's answer was lost, so it may have taken effect: no answer at all (status 0: the
 * connection dropped) or a 5xx other than core's own `503 unavailable` (a proxy's 502, 503 or
 * timeout, or core failing after its commit). Core's refusals (4xx, its 503) change nothing.
 */
export function answerLost(e: unknown): boolean {
  return e instanceof ApiError && (e.status === 0 || (e.status >= 500 && !isCoreUnavailable(e)));
}

/**
 * A LAN CA rotation whose answer was lost (`answerLost`, or a 2xx without the settings view):
 * core may have rotated. `now` is the settings view read right after (null when it couldn't be
 * read either), to judge by the root core has.
 */
export class RotationAnswerLost extends Error {
  constructor(
    readonly lost: ApiError,
    readonly now: SettingsView | null,
  ) {
    super(lost.message);
  }
}

/**
 * Rotates the LAN CA (core.md §11; PUT settings, core c58ba80): `{lanca: {zones, rotate_from}}`
 * alone, `rotate_from` the root the admin decided on, in the settings' write queue. Core's `409`
 * says by its code why: `lanca_root_changed` when that root is no longer the current one
 * (`StaleRoot`, with the settings read again); since #160 no rotation waits for a previous root.
 * An answer lost after core may have committed is `RotationAnswerLost` with the
 * settings read again. Resolves to core's answer, the settings view (a root that is still `from`
 * means core kept it: the zones were the ones it has).
 */
export function useRotateLanca() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ zones, from }: { zones: string[]; from: string }) =>
      serialised("settings", async () => {
        let lost: ApiError;
        try {
          const view = await request<Partial<SettingsView> | undefined>("PUT", "/settings", { body: { lanca: { zones, rotate_from: from } } });
          if (typeof view?.lanca?.fingerprint === "string") return view as SettingsView;
          lost = new ApiError(200, "no_view", "Core's answer didn't carry the settings.");
        } catch (e) {
          if (e instanceof ApiError && e.status === 409 && e.code === LANCA_ROOT_CHANGED) throw new StaleRoot(e, await fetchSettings().catch(() => null));
          if (!answerLost(e)) throw e;
          lost = e as ApiError;
        }
        throw new RotationAnswerLost(lost, await fetchSettings().catch(() => null));
      }),
    // Core answers with the settings view on the new root: the page has it at once. Core sends
    // its `lanca rotated` event before this answer, so the settings read that event causes can show
    // the new root while the request is out (the LAN CA form says nothing of a moved root then).
    // The same for the settings read after a lost answer.
    onSuccess: (view) => qc.setQueryData(qk.settings, view),
    onError: (e) => {
      if (e instanceof RotationAnswerLost && e.now) qc.setQueryData(qk.settings, e.now);
      // The root core has now, at once: the form names it with the refusal.
      if (e instanceof StaleRoot && e.current) qc.setQueryData(qk.settings, e.current);
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.settings });
      void qc.invalidateQueries({ queryKey: qk.issues });
      void qc.invalidateQueries({ queryKey: qk.identity });
    },
  });
}

/** The configuration's problems. No event announces a change to them: `refetchInterval` reads them again while a view shows them on every page (the top bar). */
export function useConfigIssues(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
    queryKey: qk.issues,
    queryFn: ({ signal }) =>
      // Core answers every issue in one page (no `limit`; next_cursor stays null).
      fetchAllPages<Issue>((cursor) => request<Page<Issue>>("GET", "/config/issues", { query: { cursor }, signal })),
  });
}

export function useSecrets() {
  return useQuery({
    queryKey: qk.secrets,
    queryFn: ({ signal }) =>
      fetchAllPages<SecretView>((cursor) =>
        unwrap(client.GET("/api/ui/v1/secrets", { params: { query: { cursor, limit: 500 } }, signal })),
      ),
  });
}

export function useJobs(refetchInterval?: number) {
  return useQuery({
    queryKey: qk.jobs,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/jobs", { signal })),
    refetchInterval,
  });
}
