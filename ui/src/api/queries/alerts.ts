// Alerts. (Investigate area.)
import * as React from "react";
import { hashKey, keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { fetchAllPages } from "../entities";
import type { Alert, AlertKindView, Page, QueryParams } from "../types";
import { qk } from "./keys";
import { pagesLoaded } from "./paged";

/** `GET alerts` filters, typed by core's OpenAPI document. */
export type AlertFilter = Omit<QueryParams<"listAlerts">, "cursor" | "limit">;

/**
 * The shortest time between two reads of an alert list with more than one page loaded that `alert`
 * events cause. Core sends up to one event a second, and a read of the list is one request a page.
 */
export const ALERT_PAGES_GAP_MS = 15_000;

/**
 * Core's list of alerts, a page at a time (newest seen first). With one page loaded an `alert`
 * event reads it again at once, as every alert view (api/events.ts). With more, the event only
 * marks the list changed, and the list reads every loaded page again at most once per
 * ALERT_PAGES_GAP_MS: during a storm of alerts each event would otherwise send a request for
 * every page. All pages are read, not the first alone (`usePagedList`): an alert raised again
 * moves to the top and one resolved or deleted leaves its place, anywhere in the list.
 */
export function useAlerts(filter: AlertFilter, opts: { enabled?: boolean } = {}) {
  const qc = useQueryClient();
  const queryKey = qk.alerts(filter);
  const hash = hashKey(queryKey);
  React.useEffect(() => {
    // Whether a change was marked after the last read of the whole list was sent: by order, not by time.
    let seq = 0;
    let marked = 0;
    let sent = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = () => {
      timer = undefined;
      const query = qc.getQueryCache().get(hash);
      if (!query || marked < sent || pagesLoaded(query) <= 1) return;
      // A read that is out (a next page, or one sent before the change) does not cover it: after it.
      if (query.state.fetchStatus !== "idle") timer = setTimeout(read, 1_000);
      else void qc.refetchQueries({ queryKey: query.queryKey, exact: true });
    };
    const unsubscribe = qc.getQueryCache().subscribe((e) => {
      if (e.type !== "updated" || e.query.queryHash !== hash) return;
      if (e.action.type === "fetch" && !e.action.meta?.fetchMore) sent = ++seq;
      if (e.action.type !== "invalidate") return;
      marked = ++seq;
      if (timer === undefined && pagesLoaded(e.query) > 1) timer = setTimeout(read, Math.max(0, e.query.state.dataUpdatedAt + ALERT_PAGES_GAP_MS - Date.now()));
    });
    return () => {
      unsubscribe();
      clearTimeout(timer);
    };
  }, [qc, hash]);
  return useInfiniteQuery({
    enabled: opts.enabled,
    queryKey,
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/alerts", {
          params: { query: { ...filter, cursor: pageParam, limit: 100 } },
          signal,
        }),
      ) as Promise<Page<Alert>>,
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: keepPreviousData,
  });
}

/**
 * Core's catalogue of alert kinds (`GET alert-kinds`, one list): each kind's area, how its alerts
 * resolve, whether it is raised from query records and whether it keeps evidence. It changes with
 * core's version, and its delays with the settings: read once, and again after a settings save,
 * a reconnect or an instance recovery (which mark every read stale).
 */
export function useAlertKinds() {
  return useQuery({
    queryKey: qk.alertKinds,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/alert-kinds", { signal })) as Promise<AlertKindView[]>,
    staleTime: Infinity,
    // Many views read it at once (every alert row does): a read that failed is not started again
    // by each one that mounts. It is read again with everything else on a reconnect or a focus.
    retryOnMount: false,
  });
}

/** Open alerts (all pages, bounded), for counts and dashboard lists. */
export function useOpenAlerts(refetchInterval?: number) {
  return useQuery({
    refetchInterval,
    queryKey: qk.alerts({ state: "open", all: true }),
    queryFn: ({ signal }) =>
      fetchAllPages<Alert>((cursor) =>
        unwrap(client.GET("/api/ui/v1/alerts", { params: { query: { state: "open", cursor, limit: 500 } }, signal })),
      ),
  });
}

export function useAlertMutation<V>(fn: (v: V) => Promise<unknown>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: qk.review });
    },
  });
}
