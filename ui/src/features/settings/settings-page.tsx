// Settings of Picket itself (DESIGN §11 area 5). The tabs with settings share one draft and one
// save; Password and Backup and recovery act on their own and sit apart from them. Every setting
// says what it does, where its value comes from and when a change takes effect.
import * as React from "react";
import { Link, Navigate, useNavigate, useSearch } from "@tanstack/react-router";
import { useIdentity, useSettings } from "@/api/queries";
import type { SettingsView } from "@/api/types";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { DraftMark, FormShell } from "@/components/patterns/form-shell";
import { ImpactNote } from "@/components/patterns/impact";
import { Facts, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, RefetchError } from "@/components/patterns/states";
import { Mono } from "@/components/patterns/text";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { ObjectTabs } from "@/components/patterns/tabs";
import { BackupTab } from "./backup";
import { APPLIES_TEXT, FORM_TABS, LABELS, OLD_TABS, SETTING, SETTINGS_TABS, appliesLater, validate, type SettingsTab } from "./model";
import { PasswordTab } from "./password";
import { useSettingsForm, type SettingsFormApi } from "./settings-form";
import { AUDIT_KEYS, AccessTab, AlertsTab, AuditsTab, DownloadsTab, EdgesTab, RetentionTab } from "./settings-tabs";

/** Where the old page's other tabs went. */
const MOVED = new Map<string, "/lan-ca" | "/secrets" | "/history">([
  ["lanca", "/lan-ca"],
  ["secrets", "/secrets"],
  ["changes", "/history"],
]);

/** The tabs acting on their own, shown after the ones that share the draft. */
const OWN_TABS: readonly SettingsTab[] = ["password", "export"];

/** Changes to these can cut this browser off from the page: the save asks first. */
const LOCK_OUT_KEYS = ["web.names", "web.addresses", "web.tls", "web.cert_file", "web.key_file", "web.port", "web.allow_networks"];

function useSettingsTab(): { tab: SettingsTab; moved: "/lan-ca" | "/secrets" | "/history" | null } {
  const search: { tab?: unknown } = useSearch({ strict: false });
  const asked = typeof search.tab === "string" ? search.tab : "";
  const id = Object.hasOwn(OLD_TABS, asked) ? OLD_TABS[asked] : asked;
  return { tab: SETTINGS_TABS.find((t) => t.id === id)?.id ?? SETTINGS_TABS[0].id, moved: MOVED.get(asked) ?? null };
}

/**
 * The page's tabs: one row that scrolls sideways when it does not fit (a phone), the tabs that
 * act on their own after a divider. A tab holding unsaved changes or problems says so in words.
 */
function SettingsTabs({ value, marks }: { value: SettingsTab; marks: Partial<Record<SettingsTab, string>> }) {
  const ordered = [...SETTINGS_TABS.filter(t => !OWN_TABS.includes(t.id)), ...SETTINGS_TABS.filter(t => OWN_TABS.includes(t.id))];
  const tabs = ordered.map(t => ({
    id: t.id,
    label: marks[t.id] ? `${t.label} · ${marks[t.id]}` : t.label,
    groupStart: t.id === OWN_TABS[0],
  }));
  return <ObjectTabs tabs={tabs} value={value} label="Settings" />;
}

function IdentityTab({ view }: { view: SettingsView | undefined }) {
  const identity = useIdentity();
  const id = identity.data;
  return (
    <div className="space-y-4">
      <Panel title="This server" description="What identifies this Picket core to its edges and to you.">
        {id ? (
          <Facts
            items={[
              ["Version", `picket-core ${id.version}`],
              ["Instance", <Mono key="i">{id.instance_id}</Mono>],
              ["Key that edges check", <Mono key="k">{id.fingerprint}</Mono>],
              ["Release keys", view ? view.release_keys.length > 0 ? <span key="r" className="space-y-0.5">{view.release_keys.map((k) => <Mono key={k} className="block">{k}</Mono>)}</span> : "None" : "…"],
            ]}
          />
        ) : identity.isPending ? (
          <Skeleton className="h-20 w-full" aria-label="Loading" />
        ) : (
          <ErrorState error={identity.error} onRetry={() => void identity.refetch()} />
        )}
        <p className="mt-3 text-small text-muted-foreground">
          An edge is set up with this server's key and refuses any other server. Updates are accepted only when signed by a release key; both are fixed when Picket is installed and cannot be changed here.
        </p>
      </Panel>
      <Panel title="Certificates for your network">
        <p className="text-body">
          The certificate authority that signs the certificates of listeners and of this page, and the DNS zones it may sign names under, are on the{" "}
          <Link to="/lan-ca" className="font-medium underline underline-offset-2">
            LAN CA
          </Link>{" "}
          page. Changing the zones makes a new root that every device must trust again, so it is not a setting on this page.
        </p>
      </Panel>
    </div>
  );
}

function tabOf(key: string): SettingsTab {
  return SETTING[key]?.tab ?? "web";
}

const tabLabel = (id: SettingsTab) => SETTINGS_TABS.find((t) => t.id === id)?.label ?? id;

/** What the save is about to send, by tab, and what of it takes effect later. */
function ChangeList({ api }: { api: SettingsFormApi }) {
  if (api.changed.length === 0) return null;
  const tabs = FORM_TABS.filter((t) => api.changed.some((k) => tabOf(k) === t));
  const later = appliesLater(api.changed);
  return (
    <ImpactNote
      title="Unsaved changes"
      lines={[
        ...tabs.map((t) => (
          <>
            <span className="font-medium">{tabLabel(t)}:</span>{" "}
            {api.changed
              .filter((k) => tabOf(k) === t)
              .map((k) => LABELS[k])
              .join(", ")}
          </>
        )),
        ...later.map((l) => (
          <>
            {l.label}: {APPLIES_TEXT[l.applies].charAt(0).toLowerCase() + APPLIES_TEXT[l.applies].slice(1)}
          </>
        )),
      ]}
    />
  );
}

/**
 * What changed elsewhere under the draft (A-50): core refuses a save based on settings that have
 * moved since, so the page reads them again, keeps the draft and says which settings moved, what
 * each holds now, and which of them the draft changes too. It sits under the form's "changed
 * elsewhere" choice, whose two actions it explains for settings: "Save mine over it" sends only
 * the settings the draft changed.
 */
function MovedNote({ api }: { api: SettingsFormApi }) {
  if (api.moved.length === 0 && !api.movedUnread) return null;
  const clashes = api.moved.filter((m) => m.clash);
  const mine = api.changed.map((k) => LABELS[k]).join(", ");
  return (
    // Not a live region: it appears already filled, and the form's conflict alert announces the refusal.
    <div data-slot="settings-moved" className="space-y-2 rounded-md border border-attention/50 p-3 text-body">
      {api.movedUnread ? (
        <p>Core refused the save because the settings changed since this form read them, and they could not be read again to show what changed. Your changes are still in the form.</p>
      ) : (
        <>
          <p className="font-medium">Changed elsewhere since you started editing</p>
          <ul className="list-disc space-y-0.5 pl-5">
            {api.moved.map((m) => (
              <li key={m.key}>
                <span className="font-medium">
                  {tabLabel(tabOf(m.key))}: {LABELS[m.key]}
                </span>
                {m.now !== undefined ? `, now ${m.now}` : ", changed"}
                {m.clash && ". You changed it too: saving yours replaces this value"}
              </li>
            ))}
          </ul>
          <p>
            {clashes.length === 0 ? "None of these is a setting you changed. " : ""}
            Save mine over it sends only what you changed ({mine}){clashes.length === 0 ? " and keeps these as they are now" : `: ${clashes.map((m) => LABELS[m.key]).join(", ")} ${clashes.length === 1 ? "gets" : "get"} your value${clashes.length < api.moved.length ? ", the others listed here stay as they are now" : ""}`}. Load the latest shows the settings as they are now and drops your changes.
          </p>
        </>
      )}
    </div>
  );
}

/**
 * The tabs and the open one. One component whether or not the settings are read, so the open
 * tab (a password being typed) is not rebuilt when they arrive or fail.
 */
function SettingsBody({ settings, tab }: { settings: ReturnType<typeof useSettings>; tab: SettingsTab }) {
  const view = settings.data;
  const api = useSettingsForm(view);
  const guard = usePageDraftGuard({ staysOnPage: true });
  const navigate = useNavigate();
  const [asking, setAsking] = React.useState(false);
  const problems = Object.keys(api.form.errors);
  const marks: Partial<Record<SettingsTab, string>> = {};
  for (const t of FORM_TABS) {
    const bad = problems.filter((k) => tabOf(k) === t).length;
    if (bad > 0) marks[t] = `${bad} ${bad === 1 ? "problem" : "problems"}`;
    else if (api.changed.some((k) => tabOf(k) === t)) marks[t] = "changed";
  }
  // A problem's link in the summary leads to its field, on whichever tab that is.
  const onProblemLink = (e: React.MouseEvent) => {
    const a = (e.target as HTMLElement).closest<HTMLAnchorElement>("[data-slot=error-summary] a[href^='#']");
    const href = a?.getAttribute("href");
    if (!href) return;
    const id = decodeURIComponent(href.slice(1));
    const key = id.slice(api.form.id.length + 1);
    const to = tabOf(key);
    if (to === tab) return;
    e.preventDefault();
    e.stopPropagation();
    void navigate({ to: ".", search: ((prev: Record<string, unknown>) => ({ ...prev, tab: to })) as never }).then(() => window.setTimeout(() => document.getElementById(id)?.focus(), 0));
  };
  const risky = api.changed.filter((k) => LOCK_OUT_KEYS.includes(k));
  // The save bar's submit: a change that can cut this browser off is confirmed first. A draft the
  // form refuses anyway goes straight to the form, which says what is wrong with it.
  const onSubmit = (e: React.SubmitEvent) => {
    if (risky.length === 0 || asking || Object.keys(validate(api.v)).length > 0) return;
    e.preventDefault();
    e.stopPropagation();
    setAsking(true);
  };
  // Problems of settings the form shows no control for now: said in the summary with why, not as
  // a link to a field that is not there.
  const unshown: Record<string, string> = {};
  if (api.v["dnssec.audit.enabled"] !== true) for (const k of AUDIT_KEYS) unshown[k] = "under Audits, shown while the DNSSEC audit is on";
  if (api.v["web.tls"] !== "file") for (const k of ["web.cert_file", "web.key_file"]) unshown[k] = "under Access, shown while the certificate comes from files";
  const formTab = FORM_TABS.includes(tab);
  const others = FORM_TABS.filter((t) => t !== tab && marks[t]);
  return guard.scope(
    <div className="space-y-4">
      <DraftMark dirty={api.form.dirty} />
      {guard.dialog}
      <SettingsTabs value={tab} marks={marks} />
      {view && settings.error ? <RefetchError error={settings.error} onRetry={() => void settings.refetch()} /> : null}
      <div role="tabpanel" id={`tabpanel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0} className="outline-none" onClickCapture={onProblemLink} onSubmitCapture={onSubmit}>
        {tab === "identity" && <IdentityTab view={view} />}
        {tab === "password" && <PasswordTab />}
        {/* Without the settings, the tabs that do not need them still work: a recovery is the way
            back from a configuration core cannot serve. */}
        {tab === "export" && !view && !settings.isPending && <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />}
        {tab === "export" && <BackupTab draftDirty={api.form.dirty} />}
        {!view && tab !== "identity" && tab !== "password" && tab !== "export" && (settings.isPending ? <Skeleton className="h-64 w-full" aria-label="Loading" /> : <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />)}
        {!formTab && api.form.dirty && (
          <p role="status" className="mt-4 rounded-md border border-dashed px-3 py-2 text-body" data-slot="draft-elsewhere">
            Unsaved changes to settings on {others.map(tabLabel).join(", ")}. They are saved from one of those tabs.
          </p>
        )}
        {formTab && view && (
          // Fields the sticky save bar would cover are scrolled clear of it when focused.
          <FormShell form={api.form} label="Settings" labels={LABELS} unshown={unshown} saveLabel="Save settings" savingLabel="Saving…" className="[&_:is(input,select,textarea,button,[tabindex])]:scroll-mb-28">
            <MovedNote api={api} />
            {tab === "web" && <AccessTab api={api} />}
            {tab === "retention" && <RetentionTab api={api} />}
            {tab === "alerts" && <AlertsTab api={api} />}
            {tab === "dnssec" && <AuditsTab api={api} />}
            {tab === "feeds" && <DownloadsTab api={api} />}
            {tab === "edges" && <EdgesTab api={api} defaultProfile={view.settings.default_profile} />}
            <ChangeList api={api} />
          </FormShell>
        )}
      </div>
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Save changes to how this page is reached?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2 text-body text-foreground">
                <p>You changed: {risky.map((k) => LABELS[k]).join(", ")}.</p>
                <p>If a value is wrong, this browser can lose access to Picket: by a name or address that is no longer accepted, from an address that is no longer allowed, or after the restart that applies a new port or certificate. The settings can then only be corrected from a browser that still gets in, or on the machine picket-core runs on.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep editing</AlertDialogCancel>
            <AlertDialogAction onClick={() => void api.form.submit()}>Save settings</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export function SettingsPage() {
  const { tab, moved } = useSettingsTab();
  const settings = useSettings();
  if (moved) return <Navigate to={moved} replace />;
  return (
    <div>
      <PageHeader title="Settings" description="Settings of Picket itself: how this page is reached, how long data is kept, when alerts open, and what core does on its own. What applies to one profile, edge or feed is set on that object's page." />
      <SettingsBody settings={settings} tab={tab} />
    </div>
  );
}
