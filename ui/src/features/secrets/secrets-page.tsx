// Secrets (#122): named credentials that providers and proxies use. A value can be
// set and replaced, never read back. The page shows which secrets have a value, where each comes
// from, what uses each, where each stands on each edge that needs it (#169: a new value is in
// use only once the edge reports using it), and which names are used but not stored.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useEntities, useSecrets } from "@/api/queries";
import type { SecretOnEdge, SecretView } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Field } from "@/components/patterns/field";
import { ConfirmImpact } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, RefetchError } from "@/components/patterns/states";
import { StatusText, type Tone } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { SECRET_DELIVERY, term } from "@/lib/terms";
import { SECRET_NAME, secretUsers, type SecretUser } from "@/lib/secret-refs";

export { SECRET_NAME, secretRefs, secretUsers, type SecretUser } from "@/lib/secret-refs";

interface Row {
  name: string;
  /** Stored with a value, stored without one, or used but no source lists it. */
  state: "set" | "empty" | "missing";
  /** The source that provides it (`local`: Picket's own store); empty when none lists it. */
  source: string;
  /** Its value is set here; a read-only source's is managed where it lives. */
  writable: boolean;
  /** Each edge whose config needs it. */
  edges: SecretOnEdge[];
  users: SecretUser[] | null;
}

/** Where a value comes from, in words. */
function sourceLabel(source: string): string {
  if (source === "local") return "Picket";
  return source === "" ? "No source lists it" : source;
}

const DELIVERY_TONE: Record<string, Tone> = { applied: "ok", pending: "info", waiting_for_key: "attention", source_unavailable: "attention", no_value: "critical" };

/** Where the secret stands on each edge that needs it. */
function EdgeStates({ edges }: { edges: SecretOnEdge[] }) {
  if (edges.length === 0) return <span className="text-muted-foreground">No edge</span>;
  return (
    <ul className="space-y-0.5">
      {edges.map((e) => {
        const t = term(SECRET_DELIVERY, e.state);
        const revisions = [e.sent_revision ? `sent revision ${e.sent_revision}` : null, e.applied_revision ? `in use: revision ${e.applied_revision}` : null].filter(Boolean).join("; ");
        return (
          <li key={e.edge} className="flex flex-wrap items-center gap-x-2" title={[t.help, revisions].filter(Boolean).join(" ")}>
            <Link to="/edges/$edgeId" params={{ edgeId: e.edge }} className="underline underline-offset-2">
              <SafeText>{e.name || e.edge}</SafeText>
            </Link>
            <StatusText tone={DELIVERY_TONE[e.state] ?? "neutral"}>{t.label}</StatusText>
            {!e.online && e.state !== "applied" && <span className="text-small text-muted-foreground">offline</span>}
          </li>
        );
      })}
    </ul>
  );
}

function SecretUserLink({ user }: Readonly<{ user: SecretUser }>) {
  const label = <SafeText>{user.label}</SafeText>;
  const className = "underline underline-offset-2";
  if (user.kind === "Proxy") return <Link to="/proxies" className={className}>{label}</Link>;
  const to = user.kind === "Feed provider" ? "/feed-providers/$providerId" : "/lookup-providers/$providerId";
  return <Link to={to} params={{ providerId: user.id }} className={className}>{label}</Link>;
}

function UserLinks({ users }: { users: SecretUser[] | null }) {
  if (users === null) return <span className="text-muted-foreground">Not known</span>;
  if (users.length === 0) return <span className="text-muted-foreground">Nothing</span>;
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-0.5">
      {users.map((u) => (
        <span key={`${u.kind}:${u.id}`}>
          <span className="text-small text-muted-foreground">{u.kind} </span>
          <SecretUserLink user={u} />
        </span>
      ))}
    </span>
  );
}

/** A stored secret's state: listed by no source (it is down, or nothing provides it), stored with a value, or stored without one. */
function stateOf(s: SecretView): Row["state"] {
  if (s.source === "") return "missing";
  return s.has_value ? "set" : "empty";
}

/**
 * The page's rows, by name: each stored secret, and (once what uses secrets is read) each name
 * something uses that no source stores.
 */
function rowsOf(stored: SecretView[], users: Map<string, SecretUser[]> | null): Row[] {
  const rows = stored.map(
    (s): Row => ({
      name: s.name,
      state: stateOf(s),
      source: s.source,
      // Listed by no source (it is down, or nothing provides it): stored here, it is Picket's.
      writable: s.writable || s.source === "",
      edges: s.edges,
      users: users ? (users.get(s.name) ?? []) : null,
    }),
  );
  const unstored = users ? [...users.keys()].filter((n) => !stored.some((s) => s.name === n)).map((n): Row => ({ name: n, state: "missing", source: "", writable: true, edges: [], users: users.get(n) ?? [] })) : [];
  return [...rows, ...unstored].sort((a, b) => a.name.localeCompare(b.name));
}

/** Why a name cannot be stored, or null: its form, or a read-only source that provides it. */
function nameProblem(name: string, stored: SecretView[]): string | null {
  if (!SECRET_NAME.test(name)) return "Use 1 to 64 lower-case letters, digits, hyphens or underscores.";
  const elsewhere = stored.find((s) => s.name === name && !s.writable && s.source !== "");
  return elsewhere ? `${elsewhere.source} provides this secret: change its value there.` : null;
}

const STATE_TEXT: Record<Row["state"], { tone: Tone; text: string }> = {
  set: { tone: "ok", text: "Has a value" },
  empty: { tone: "attention", text: "No value" },
  missing: { tone: "attention", text: "Not stored" },
};

function SourceCell({ row }: { row: Row }) {
  return (
    <span className={row.source === "" ? "text-muted-foreground" : undefined}>
      {sourceLabel(row.source)}
      {row.source !== "" && !row.writable && <span className="text-small text-muted-foreground"> (read-only)</span>}
    </span>
  );
}

/** Set or replace the value of a secret managed here, and delete one Picket stores; a read-only source's is managed there. */
function RowActions({ row, busy, onEdit, onDelete }: { row: Row; busy: boolean; onEdit: (name: string) => void; onDelete: (row: Row) => void }) {
  if (!row.writable) return <span className="text-small text-muted-foreground">Managed in {row.source}</span>;
  const used = row.users !== null && row.users.length > 0;
  const set = row.state === "set";
  return (
    <span className="flex flex-wrap justify-end gap-2">
      <Button type="button" variant="outline" size="sm" className="max-sm:h-auto max-sm:max-w-full max-sm:py-1 max-sm:whitespace-normal" onClick={() => onEdit(row.name)} aria-label={`${set ? "Replace the value of" : "Set the value of"} ${row.name}`}>
        {set ? "Replace value" : "Set value"}
      </Button>
      {row.state !== "missing" && row.source === "local" && (
        <Button type="button" variant="outline" size="sm" disabled={used || busy} title={used ? "Still used. Remove it from what uses it first." : undefined} onClick={() => onDelete(row)} aria-label={`Delete ${row.name}`}>
          Delete
        </Button>
      )}
    </span>
  );
}

/** The table's columns; `onEdit` and `onDelete` are the row actions. */
function secretColumns(busy: boolean, onEdit: (name: string) => void, onDelete: (row: Row) => void): Column<Row>[] {
  return [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (r) => <Mono>{r.name}</Mono>,
      sort: (a, b) => a.name.localeCompare(b.name),
    },
    { id: "state", header: "Value", priority: "status", cell: (r) => <StatusText tone={STATE_TEXT[r.state].tone}>{STATE_TEXT[r.state].text}</StatusText> },
    { id: "source", header: "Source", priority: "detail", from: "md", cell: (r) => <SourceCell row={r} /> },
    { id: "users", header: "Used by", priority: "detail", from: "md", cell: (r) => <UserLinks users={r.users} /> },
    { id: "edges", header: "On edges", priority: "detail", from: "md", cell: (r) => <EdgeStates edges={r.edges} /> },
    { id: "actions", header: "Actions", headerHidden: true, priority: "action", cell: (r) => <RowActions row={r} busy={busy} onEdit={onEdit} onDelete={onDelete} /> },
  ];
}

type Read = { error: unknown };

/**
 * The secrets in a table, once read: a failed read with Retry, or a skeleton while it is read. Says
 * when what uses each secret is not known, and why a used secret cannot be deleted. `onEdit` and
 * `onDelete` are the row actions.
 */
function SecretsList({ secrets, sources, usersKnown, rows, busy, onEdit, onDelete }: { secrets: ReturnType<typeof useSecrets>; sources: Read[]; usersKnown: boolean; rows: Row[]; busy: boolean; onEdit: (name: string) => void; onDelete: (row: Row) => void }) {
  if (secrets.data === undefined) {
    if (secrets.error) return <ErrorState error={secrets.error} onRetry={() => void secrets.refetch()} />;
    return <Skeleton className="h-32 w-full" aria-label="Loading" />;
  }
  return (
    <>
      {secrets.error && <RefetchError error={secrets.error} onRetry={() => void secrets.refetch()} />}
      {!usersKnown && sources.some((q) => q.error) && (
        <p role="status" className="rounded-md border border-dashed px-3 py-2 text-body text-muted-foreground">
          The providers or proxies could not be read, so what uses each secret is not known, and names that are used but not stored cannot be listed.
        </p>
      )}
      <CollectionTable
        label="Secrets"
        columns={secretColumns(busy, onEdit, onDelete)}
        rows={rows}
        rowKey={(r) => r.name}
        rowLabel={(r) => r.name}
        empty={<Empty title="No secrets yet">Add one below when a provider needs a token or password. Until a provider's settings name it, a secret is not used by anything.</Empty>}
      />
      {rows.some((r) => r.users !== null && r.users.length > 0 && r.state !== "missing") && <Explain>A secret that is still used cannot be deleted: core refuses it. Remove it from the provider or proxy settings first.</Explain>}
      {rows.some((r) => r.edges.length > 0) && <Explain>A new value shows as in use on an edge only once the edge reports using it. Until then the edge keeps using the value it had.</Explain>}
    </>
  );
}

/** Deletes a secret; core refuses one a provider still names, and says so. */
async function deleteSecret(name: string): Promise<void> {
  try {
    await unwrap(client.DELETE("/api/ui/v1/secrets/{name}", { params: { path: { name } } }));
  } catch (e) {
    // Core refuses to delete a secret a provider still names.
    if (e instanceof ApiError && e.status === 409) throw new Error(`It is still used: ${errorMessage(e)}. Remove it from what uses it first.`, { cause: e });
    throw e;
  }
}

export function SecretsPage() {
  const qc = useQueryClient();
  const secrets = useSecrets();
  const feedProviders = useEntities("feed-providers");
  const proxies = useEntities("proxies");
  const lookupProviders = useEntities("lookup-providers");
  const [name, setName] = React.useState("");
  const [value, setValue] = React.useState("");
  const [tried, setTried] = React.useState(false);
  const [deleting, setDeleting] = React.useState<Row | null>(null);
  const valueInput = React.useRef<HTMLInputElement>(null);
  const { outcome, run, clear, busy } = useOutcome();
  const usersKnown = feedProviders.data !== undefined && lookupProviders.data !== undefined && proxies.data !== undefined;
  const users = usersKnown ? secretUsers(feedProviders.data, lookupProviders.data, proxies.data) : null;
  const stored = secrets.data ?? [];
  const rows = rowsOf(stored, users);
  const replacing = stored.some((s) => s.name === name && s.has_value && s.writable);
  const problems = { name: nameProblem(name, stored), value: value === "" ? "Enter the value." : null };
  const edit = (n: string) => {
    setName(n);
    setValue("");
    setTried(false);
    valueInput.current?.focus();
  };
  const store = (e: React.SubmitEvent) => {
    e.preventDefault();
    setTried(true);
    if (problems.name || problems.value) return;
    const n = name;
    void run({ doing: `Storing ${n}…`, done: replacing ? `The value of ${n} was replaced` : `${n} was stored`, failed: `${n} was not stored` }, async () => {
      await unwrap(client.PUT("/api/ui/v1/secrets/{name}", { params: { path: { name: n } }, body: { value } }));
      setName("");
      setValue("");
      setTried(false);
      await Promise.all([qc.invalidateQueries({ queryKey: qk.secrets }), qc.invalidateQueries({ queryKey: qk.issues })]);
    });
  };
  const remove = (row: Row) => {
    setDeleting(null);
    void run({ doing: `Deleting ${row.name}…`, done: `${row.name} was deleted`, failed: `${row.name} was not deleted` }, () => deleteSecret(row.name).finally(() => qc.invalidateQueries({ queryKey: qk.secrets })));
  };
  return (
    <div>
      <PageHeader
        title="Secrets"
        description="A secret is a named credential, such as an API token, that a provider or proxy needs to sign in to its service. A provider's or proxy's settings choose it by name. A value can be set and replaced but never read back: it is not shown, exported or written to the history. An edge gets only the secrets its own lookup providers need, encrypted to that edge's key."
      />
      <div className="space-y-4">
        <SecretsList secrets={secrets} sources={[feedProviders, lookupProviders, proxies]} usersKnown={usersKnown} rows={rows} busy={busy} onEdit={edit} onDelete={setDeleting} />
        <OutcomeNote outcome={outcome} onDismiss={clear} />
        <Panel
          title={replacing ? "Replace a secret's value" : "Add a secret or set its value"}
          description="Storing a value under a name that exists replaces its value. Core uses the new value at its next request; each edge that needs it gets it encrypted to its own key and uses it once it has it."
        >
          <form className="max-w-md space-y-4" noValidate onSubmit={store} aria-label="Store a secret">
            <Field label="Name" help="Lower-case letters, digits, hyphens and underscores, up to 64. Providers and proxies choose it by this name." error={tried ? problems.name : null} required>
              {(c) => <Input {...c} className="font-mono" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value.trim())} />}
            </Field>
            <Field label="Value" help="It cannot be read back once it is stored." error={tried ? problems.value : null} required>
              {(c) => <Input {...c} ref={valueInput} type="password" autoComplete="new-password" value={value} onChange={(e) => setValue(e.target.value)} />}
            </Field>
            <Button type="submit" disabled={busy}>
              {replacing ? "Replace value" : "Store secret"}
            </Button>
          </form>
        </Panel>
      </div>
      <ConfirmImpact
        open={deleting !== null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={`Delete the secret ${deleting?.name ?? ""}?`}
        effect="Its value is deleted and cannot be recovered from Picket."
        consumers={deleting?.users === null ? { state: "unknown", why: "the providers or proxies could not be read" } : { state: "known", items: [] }}
        none="No provider or proxy uses it."
        confirmLabel="Delete secret"
        destructive
        onConfirm={() => deleting && remove(deleting)}
      />
    </div>
  );
}
