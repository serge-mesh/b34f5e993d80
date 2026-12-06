import * as React from "react";
import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import { CircleAlertIcon, CircleCheckIcon, LoaderIcon, MenuIcon, MonitorIcon, MoonIcon, RefreshCwIcon, SunIcon, TriangleAlertIcon, WifiIcon, WifiOffIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { AttentionList } from "@/components/patterns/attention";
import { ErrorState } from "@/components/patterns/states";
import { useQueryClient } from "@tanstack/react-query";
import { resync, useEventStream, type ConnectionState } from "@/api/events";
import { notePageDataset } from "@/api/dataset";
import { useIdentity, useOpenAlerts } from "@/api/queries";
import { busiestAreaSearch } from "@/features/alerts/search";
import { useAttention, type Attention } from "@/features/attention/attention";
import { page } from "@/lib/page";
import { escapeControl } from "@/lib/text";
import { useTheme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { SignInDialog, SignOutButton, useSessionState } from "@/features/session/sign-in";
import { NAV, navItemFor, type NavCount } from "./nav";

/** An item's figure. `n` null is "could not be read": shown as "?", never as nothing (#130). */
function NavCountBadge({ useCount }: { useCount: () => NavCount | null }) {
  const count = useCount();
  if (!count || count.n === 0) return null;
  return (
    <span
      data-slot="nav-count"
      aria-label={count.label}
      title={count.label}
      className={cn(
        "ml-auto rounded-full border px-1.5 text-caption font-semibold tabular-nums",
        count.n === null ? "border-border bg-muted text-muted-foreground" : "border-critical/50 bg-critical-surface text-critical-foreground",
      )}
    >
      {count.n === null ? "?" : count.n > 99 ? "99+" : count.n}
    </span>
  );
}

function NavLinks({ onNavigate }: { onNavigate?: () => void }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const current = navItemFor(path);
  return (
    <nav aria-label="Main" className="space-y-4">
      {NAV.map((g) => (
        <div key={g.id}>
          {g.label && <div className="mb-1 px-3 text-caption font-semibold text-muted-foreground">{g.label}</div>}
          <ul className="space-y-0.5">
            {g.items.map((it) => {
              const active = it.to === current;
              return (
                <li key={it.to}>
                  <Link
                    to={it.to}
                    onClick={onNavigate}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "flex min-h-9 items-center gap-2.5 rounded-md px-3 py-1.5 text-body text-sidebar-foreground transition-colors hover:bg-sidebar-accent",
                      active && "bg-sidebar-accent font-medium text-foreground",
                    )}
                  >
                    <it.icon className="size-4 shrink-0" aria-hidden />
                    <span className="truncate">{it.label}</span>
                    {it.useCount && <NavCountBadge useCount={it.useCount} />}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

function ThemeMenu() {
  const { choice, setChoice } = useTheme();
  const Icon = choice === "dark" ? MoonIcon : choice === "light" ? SunIcon : MonitorIcon;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label="Theme">
          <Icon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={() => setChoice("light")}>
          <SunIcon /> Light
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => setChoice("dark")}>
          <MoonIcon /> Dark
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => setChoice("system")}>
          <MonitorIcon /> System
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/**
 * Whether this page hears from core as things change. Its words are about the connection
 * ("Connected"), never "Live", which is a time range that ends now (DESIGN §6.1). The icon's
 * shape changes with the state, so it reads without colour and at phone width.
 */
function ConnectionIndicator({ state }: { state: ConnectionState }) {
  const text =
    state === "open"
      ? "Connected to core: pages refresh as things change"
      : state === "connecting"
        ? "Connecting to core for updates…"
        : "Not connected to core: pages refresh on a timer until it reconnects";
  const Icon = state === "open" ? WifiIcon : state === "connecting" ? LoaderIcon : WifiOffIcon;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          tabIndex={0}
          role="status"
          aria-label={text}
          data-state={state}
          className={cn("flex items-center gap-1.5 text-caption", state === "open" ? "text-muted-foreground" : state === "connecting" ? "text-attention-foreground" : "text-critical-foreground")}
        >
          <Icon className={cn("size-3.5", state === "connecting" && "animate-spin motion-reduce:animate-none")} aria-hidden />
          <span className="hidden sm:inline">{state === "open" ? "Connected" : state === "connecting" ? "Connecting" : "Reconnecting"}</span>
        </span>
      </TooltipTrigger>
      <TooltipContent>{text}</TooltipContent>
    </Tooltip>
  );
}

/** How many items the top bar's panel lists before it sends the reader to Alerts. */
const ATTENTION_SHOWN = 6;

/**
 * What needs a person, from any page (DESIGN §6.5). The button always says the count in words;
 * the panel says the effect of each item and where to act. An unread or failed alert list is
 * "not known", never "nothing" (#130).
 */
function AttentionButton({ items, state, openAlerts, openAlertsAtLeast, watched, empty }: Attention) {
  const [open, setOpen] = React.useState(false);
  // The read the attention list made (one cache entry): "All alerts" opens the tab that holds most of them.
  const allAlerts = busiestAreaSearch(useOpenAlerts().data);
  const critical = items.some((i) => i.tone === "critical");
  const n = items.length;
  const watching = watched?.length ?? 0;
  const label = !state.complete
    ? state.loading
      ? "Checking what needs attention"
      : "What needs attention is not known"
    : n === 0
      ? // Something on its way to an alert is not "nothing" (#130).
        watching > 0
        ? `No alert is open; ${watching === 1 ? "1 condition is" : `${watching} conditions are`} being watched`
        : "Nothing needs attention"
      : `${n} ${n === 1 ? "item needs" : "items need"} attention`;
  const Icon = n === 0 && watching === 0 ? CircleCheckIcon : critical ? CircleAlertIcon : TriangleAlertIcon;
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="sm"
          aria-label={label}
          className={cn("gap-1.5 px-2", n > 0 && (critical ? "text-critical-foreground" : "text-attention-foreground"), n === 0 && "text-muted-foreground")}
        >
          <Icon aria-hidden />
          <span className="hidden sm:inline">{!state.complete ? (state.loading ? "Checking…" : "Not known") : n === 0 ? (watching > 0 ? `${watching} watched` : "All clear") : `${n} need attention`}</span>
          <span className="sm:hidden" aria-hidden>
            {state.complete ? n : "?"}
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[min(28rem,calc(100vw-1.5rem))] space-y-2 p-3">
        <div>
          <div className="text-section font-semibold">Needs attention</div>
          {/* The sidebar counts alerts; this panel groups them by cause and adds what waits without an alert. Say both, so the figures agree. */}
          {openAlerts !== undefined && openAlerts !== n && (
            <p className="text-small text-muted-foreground">{`${n} ${n === 1 ? "item" : "items"}; ${openAlertsAtLeast ? "at least " : ""}${openAlerts.toLocaleString("en-US")} open ${openAlerts === 1 ? "alert" : "alerts"}, grouped by cause.`}</p>
          )}
        </div>
        {/* A click on an item goes to where it is fixed; the panel closes behind it. */}
        <div onClick={(e) => (e.target as HTMLElement).closest("a") && setOpen(false)}>
          <AttentionList items={items.slice(0, ATTENTION_SHOWN)} state={state} empty={empty} />
        </div>
        <div className="flex items-center justify-between gap-2 text-small">
          {n > ATTENTION_SHOWN ? (
            <Link to="/" className="font-medium underline underline-offset-2" onClick={() => setOpen(false)}>
              {`${n - ATTENTION_SHOWN} more on Overview`}
            </Link>
          ) : (
            <span />
          )}
          <Link to="/alerts" search={allAlerts} className="font-medium underline underline-offset-2" onClick={() => setOpen(false)}>
            All alerts
          </Link>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/**
 * Core's version now and the one this page loaded with (its first identity read), when they
 * differ: a page loaded before a core upgrade may not understand the new core's events and answers
 * (README §2 Compatibility) and would quietly stop refreshing. Core's identity is read again each
 * time the event socket opens (a reconnect reads everything; the first open, READ_ON_OPEN).
 */
function useCoreUpdate(version: string | undefined): { from: string; to: string } | null {
  const [loadedWith, setLoadedWith] = React.useState<string | null>(null);
  if (version === undefined) return null;
  if (loadedWith === null) {
    setLoadedWith(version);
    return null;
  }
  return loadedWith === version ? null : { from: loadedWith, to: version };
}

/**
 * Reads the page made before it knew its dataset, after core's identity failed, may be of another
 * one (an instance recovery meanwhile, decision record 0240): once the dataset is known they are
 * all read again, and the page takes input only when every one it shows was read again (`failed`
 * with Retry otherwise).
 */
function useReadAgainOnceKnown(known: boolean, identityFailed: boolean) {
  const qc = useQueryClient();
  const [state, setState] = React.useState<"idle" | "owed" | "reading" | "failed">("idle");
  // Set while rendering, so the render that first knows the dataset already takes no input.
  if (identityFailed && !known && state === "idle") setState("owed");
  const readAgain = React.useCallback(async () => {
    await qc.invalidateQueries();
    const failed = qc
      .getQueryCache()
      .getAll()
      .some((q) => q.getObserversCount() > 0 && q.state.status === "error");
    return failed ? "failed" : "idle";
  }, [qc]);
  React.useEffect(() => {
    if (known && state === "owed") void readAgain().then(setState);
  }, [known, state, readAgain]);
  const retry = React.useCallback(() => {
    setState("reading");
    void readAgain().then(setState);
  }, [readAgain]);
  return { blocked: state !== "idle", failed: state === "failed", retry };
}

/**
 * True once core serves another dataset than this page read (decision record 0240: an instance
 * recovery replaced core's data and restarted it). Core's identity is read again each time the
 * event socket opens, so a tab that was closed or offline during the recovery sees it on
 * reconnect. Everything the page read is read again at once and an open manual-feed editor reads
 * its file again (`resync`, as replaced). The page's changes still carry the dataset it loaded
 * with (api/http.ts), so core refuses them until it is reloaded: a draft made from the replaced
 * data stays in its form but can't overwrite what the recovery brought back.
 */
function useDatasetReplaced(dataset: string | undefined): { known: boolean; replaced: boolean } {
  const qc = useQueryClient();
  const loadedWith = notePageDataset(dataset);
  const replaced = loadedWith !== null && dataset !== undefined && dataset !== loadedWith;
  React.useEffect(() => {
    // Each dataset that replaced the page's: a second recovery while it stays open reads again.
    if (replaced) resync(qc, true);
  }, [replaced, dataset, qc]);
  return { known: loadedWith !== null, replaced };
}

export function AppShell({ children }: { children?: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  const signedIn = useSessionState() === "ok";
  // No socket while signed out: core refuses its upgrade. Signing in connects it again.
  const live = useEventStream(signedIn);
  const identity = useIdentity();
  const update = useCoreUpdate(identity.data?.version);
  const { known, replaced } = useDatasetReplaced(identity.data?.dataset);
  const reread = useReadAgainOnceKnown(known, identity.isError);
  const attention = useAttention();
  return (
    <div className="flex min-h-screen">
      {/* Signed out, the page stays mounted (its drafts with it) but hidden and out of reach. */}
      <a
        href="#main"
        inert={!signedIn}
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-background focus:p-2"
      >
        Skip to content
      </a>
      <aside
        inert={!signedIn}
        className={cn(
          "sticky top-0 hidden h-screen w-56 shrink-0 overflow-y-auto border-r border-sidebar-border bg-sidebar px-2 py-3 lg:block",
          !signedIn && "invisible",
        )}
      >
        <Link to="/" className="mb-4 flex items-center gap-2 px-3 font-semibold">
          <img src="/favicon.svg" alt="" className="size-6" /> Picket
        </Link>
        <NavLinks />
      </aside>
      <div inert={!signedIn} className={cn("flex min-w-0 flex-1 flex-col", !signedIn && "invisible")}>
        <header className="sticky top-0 z-30 flex h-12 items-center gap-2 border-b bg-background/95 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/80 sm:px-5">
          <Sheet open={open} onOpenChange={setOpen}>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon-sm" className="lg:hidden" aria-label="Open navigation">
                <MenuIcon />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="w-64 overflow-y-auto bg-sidebar px-2 py-4">
              <SheetTitle className="mb-4 px-3">Picket</SheetTitle>
              <NavLinks onNavigate={() => setOpen(false)} />
            </SheetContent>
          </Sheet>
          <span className="font-semibold lg:hidden">Picket</span>
          <div className="ml-auto flex items-center gap-2 sm:gap-3">
            <AttentionButton {...attention} />
            {identity.data && <span className="hidden text-caption text-muted-foreground md:inline">core {identity.data.version}</span>}
            <ConnectionIndicator state={live} />
            <ThemeMenu />
            <SignOutButton />
          </div>
        </header>
        {update && (
          // Persistent, and never a reload by itself: the page may hold drafts.
          <div role="alert" className="flex flex-wrap items-center gap-2 border-b border-info/40 bg-info-surface px-5 py-2 text-body">
            <RefreshCwIcon className="size-4 shrink-0 text-info-foreground" aria-hidden />
            <span>{`Picket was updated (${escapeControl(update.from)} → ${escapeControl(update.to)}). Reload to use the new version.`}</span>
            <Button size="sm" variant="outline" className="ml-auto" onClick={() => page.reload()}>
              Reload
            </Button>
          </div>
        )}
        {replaced && (
          // Persistent, and never a reload by itself: the page may hold drafts, which core now refuses.
          <div role="alert" data-slot="dataset-replaced" className="flex flex-wrap items-center gap-2 border-b border-attention/50 bg-attention-surface px-5 py-2 text-body">
            <TriangleAlertIcon className="size-4 shrink-0 text-attention-foreground" aria-hidden />
            <span>
              This instance was recovered from a backup, which replaced the data this page had read. What it shows now is read again;
              changes made from the earlier data are refused. Reload before changing anything.
            </span>
            <Button size="sm" variant="outline" className="ml-auto" onClick={() => page.reload()}>
              Reload
            </Button>
          </div>
        )}
        {identity.data?.plain_http && (
          <div role="alert" className="flex items-center gap-2 border-b border-attention/50 bg-attention-surface px-5 py-2 text-body">
            <TriangleAlertIcon className="size-4 shrink-0 text-attention-foreground" aria-hidden />
            <span>
              <strong>web.tls is off:</strong> the admin password, the session cookie and everything on this page cross the network in clear. Turn
              TLS on under <Link to="/settings" className="underline">Settings</Link>.
            </span>
          </div>
        )}
        {!known && identity.isError && (
          <div className="px-3 pt-3 sm:px-5">
            <ErrorState error={identity.error} onRetry={() => void identity.refetch()} />
          </div>
        )}
        {/* Out of reach until the page knows which dataset it reads (decision record 0240): every
            change carries that dataset, so no draft is made before it is known. */}
        {reread.failed && (
          <div className="px-3 pt-3 sm:px-5">
            <ErrorState
              error={new Error("What this page read before core's identity answered couldn't all be read again, so it takes no input yet.")}
              onRetry={reread.retry}
            />
          </div>
        )}
        <main id="main" inert={!known || reread.blocked} className="mx-auto w-full max-w-[1600px] min-w-0 flex-1 p-3 text-body sm:p-5">
          {children ?? <Outlet />}
        </main>
      </div>
      <SignInDialog />
    </div>
  );
}
