// A profile's saved changes, from the configuration journal. The journal is read without a
// filter by object (core has none yet: API-NEEDS), so this shows the profile's changes among the
// journal's newest rows and says so, rather than passing for the profile's whole history.
import { Link } from "@tanstack/react-router";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, Explain, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { JsonBlock, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import type { ConfigChange } from "@/api/types";
import { formatTime } from "@/lib/format";
import { CHANGES_READ, useNewestChanges } from "./data";
import { FIELDS, type ProfileField } from "./model";

const GROUP_LABEL: Record<string, string> = {
  block_response: "blocked replies",
  temporary_allows: "temporary allows",
  firewall: "edge firewall",
  ttl: "answer lifetimes",
  browser_list: "browser lists",
};

/** What a journal row changed, in words. */
export function changeWords(c: ConfigChange): string {
  const diff = c.diff as { op?: string; changes?: Record<string, unknown> } | null;
  if (diff?.op === "create") return "Created";
  if (diff?.op === "delete") return "Deleted";
  const fields = Object.keys(diff?.changes ?? {});
  if (diff?.op !== "update" || fields.length === 0) return "Saved";
  return `Changed ${fields
    .map((f) => (Object.hasOwn(GROUP_LABEL, f) ? GROUP_LABEL[f] : undefined) ?? (Object.hasOwn(FIELDS, f) ? FIELDS[f as ProfileField].label.toLowerCase() : undefined) ?? f)
    .join(", ")}`;
}

const COLUMNS: Column<ConfigChange>[] = [
  {
    id: "at",
    header: "When",
    priority: "primary",
    cell: (c) => (
      <span>
        {formatTime(c.at)}{" "}
        <span className="text-small text-muted-foreground">
          (<TimeAgo value={c.at} />)
        </span>
      </span>
    ),
  },
  { id: "what", header: "What changed", priority: "status", cell: (c) => changeWords(c) },
  { id: "from", header: "From address", priority: "detail", from: "md", cell: (c) => (c.source_ip ? <SafeText mono className="break-all">{c.source_ip}</SafeText> : <span className="text-muted-foreground">Picket itself</span>) },
  {
    id: "diff",
    header: "Before and after",
    priority: "detail",
    from: "xl",
    cell: (c) => (
      <details>
        <summary className="cursor-pointer text-small underline-offset-2 hover:underline">Show the recorded change</summary>
        <JsonBlock value={c.diff} className="mt-1" />
      </details>
    ),
  },
];

export function ProfileHistory({ profileId }: { profileId: string }) {
  const changes = useNewestChanges(profileId);
  return (
    <Panel
      title="Changes to this profile"
      description="Newest first, as the change journal keeps them. Secrets are left out of the recorded values."
    >
      <QueryView query={changes} what="The change journal" rows={4}>
        {(page) => {
          const rows = page.items.filter((c) => c.entity === "profile" && c.entity_id === profileId);
          const whole = !page.next_cursor;
          return (
            <div className="panel-table-group space-y-3">
              <CollectionTable
                label="Changes to this profile"
                columns={COLUMNS}
                rows={rows}
                rowKey={(c) => String(c.id)}
                rowLabel={(c) => `the change of ${formatTime(c.at)}`}
                empty={<Empty title="No change to this profile is recorded.">The journal holds no change to this profile: it was made before the journal's retention.</Empty>}
              />
              <Explain>
                {whole ? "These are all the changes to this profile the journal holds." : `These are its newest ${CHANGES_READ} changes; older ones are on the History page.`} The whole journal is on the{" "}
                <Link to="/history" className="underline underline-offset-2">
                  History
                </Link>{" "}
                page.
              </Explain>
            </div>
          );
        }}
      </QueryView>
    </Panel>
  );
}
