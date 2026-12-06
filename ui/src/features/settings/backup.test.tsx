// Settings → Backup and recovery (decision record 0240): the backup download, the recovery's
// confirmation, and the operation followed through core's restart.
import { beforeEach, describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, reply } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { captureDownloads } from "@/test/downloads";
import { resetBackupJob, phaseText } from "./backup";
import type { RecoveryOperation } from "@/api/types";

const T = { timeout: 8000 };
const backupFile = (name = "picket-backup-a1b2-20261124-120000.tar.zst") => new File([new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3])], name);

const op = (patch: Partial<RecoveryOperation>): RecoveryOperation => ({
  id: "r-0123456789abcdef",
  phase: "validating",
  source: "upload",
  archive_bytes: 7,
  received_at: "2026-11-24T12:00:00.000000Z",
  updated_at: "2026-11-24T12:00:00.000000Z",
  backup: null,
  error: null,
  accepted_at: null,
  installed_at: null,
  finished_at: null,
  previous_kept_until: null,
  dataset: null,
  ...patch,
});

const view = (current: RecoveryOperation | null, recent: RecoveryOperation[] = [], restarting = false) => ({
  current,
  recent,
  restarting,
  dataset: "d-0000000000000001",
});

beforeEach(() => {
  resetBackupJob();
});

async function chooseAndConfirm(user: ReturnType<typeof userEvent.setup>, f: File) {
  const input = await screen.findByLabelText("Backup file", undefined, T);
  // Offered once core's operations are known: none is under way.
  await waitFor(() => expect(input).toBeEnabled(), T);
  await user.upload(input, f);
  await user.click(screen.getByRole("button", { name: "Recover from this backup" }));
  const dialog = await screen.findByRole("alertdialog", undefined, T);
  expect(within(dialog).getByText(/Core keeps the current state for 7 days, or until another recovery replaces it/)).toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Recover from this backup" }));
}

describe("the backup", () => {
  it("downloads under core's file name, says what it leaves out and that the file holds the keys", async () => {
    const user = userEvent.setup();
    const saved = captureDownloads();
    mockApi([
      { method: "GET", path: "/instance/recovery", body: view(null) },
      {
        method: "GET",
        path: "/instance/backup",
        body: "zstd bytes",
        headers: { "content-type": "application/zstd", "content-disposition": 'attachment; filename="picket-backup-a1b2-20261124-120000.tar.zst"' },
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("A backup doesn't contain:", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/holds this server's private keys/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Download a backup" }));
    await waitFor(() => expect(saved).toHaveLength(1), T);
    expect(saved[0]!.name).toBe("picket-backup-a1b2-20261124-120000.tar.zst");
    expect(await screen.findByText(/Backed up at/, undefined, T)).toBeInTheDocument();
  });

  it("says core's refusal in words", async () => {
    const user = userEvent.setup();
    captureDownloads();
    mockApi([
      { method: "GET", path: "/instance/recovery", body: view(null) },
      { method: "GET", path: "/instance/backup", body: reply(409, { error: { code: "busy", message: "another backup is being downloaded; wait for it to finish" } }) },
    ]);
    renderApp("/settings?tab=export");
    await user.click(await screen.findByRole("button", { name: "Download a backup" }, T));
    expect(await screen.findByText(/The backup failed: another backup is being downloaded/, undefined, T)).toBeInTheDocument();
  });
});

describe("a recovery", () => {
  it("asks first, sends the file as it is, and follows the operation until core restarts", async () => {
    const user = userEvent.setup();
    let state = view(null);
    const { calls } = mockApi([
      { method: "GET", path: "/instance/recovery", body: () => state },
      {
        method: "POST",
        path: "/instance/recovery",
        status: 202,
        body: () => {
          state = view(op({}));
          return op({});
        },
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("What a recovery does:", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/The administrator password stays the one you use now/)).toBeInTheDocument();
    await chooseAndConfirm(user, backupFile());
    const post = mutations(calls).find((c) => c.path === "/instance/recovery")!;
    expect(post.headers.get("content-type")).toBe("application/octet-stream");
    expect(await screen.findByText("Core is checking the backup. Nothing has changed yet.", undefined, T)).toBeInTheDocument();
    state = view(op({ phase: "accepted", accepted_at: "2026-11-24T12:00:05.000000Z" }), [], true);
    expect(await screen.findByText(/Core is restarting to install it/, undefined, T)).toBeInTheDocument();
    // While core is down nothing answers; once it is back, the recovery is in `recent`.
    state = view(null, [op({ phase: "completed", finished_at: "2026-11-24T12:00:20.000000Z", previous_kept_until: "2026-12-01T12:00:20.000000Z" })]);
    expect(await screen.findByText("This instance was recovered from the backup.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/The state it replaced is kept on the server until/)).toBeInTheDocument();
  });

  it("shows a refused backup and that nothing changed", async () => {
    const user = userEvent.setup();
    let state = view(null);
    const { calls } = mockApi([
      { method: "GET", path: "/instance/recovery", body: () => state },
      {
        method: "POST",
        path: "/instance/recovery",
        status: 202,
        body: () => {
          state = view(null, [op({ phase: "rejected", error: "the backup's core.db has schema version 27; this picket-core restores version 28 only", finished_at: "2026-11-24T12:00:02.000000Z" })]);
          return op({});
        },
      },
    ]);
    renderApp("/settings?tab=export");
    await chooseAndConfirm(user, backupFile());
    expect(await screen.findByText("The backup was refused. Nothing changed.", undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/schema version 27/)).toBeInTheDocument();
    // Its end is the last thing read: nothing is read again every second once it ended.
    const reads = () => calls.filter((c) => c.method === "GET" && c.path === "/instance/recovery").length;
    const n = reads();
    await new Promise((r) => setTimeout(r, 2500));
    expect(reads()).toBe(n);
  });

  it("says core didn't take the file when it refuses the upload, and offers nothing while one runs", async () => {
    const user = userEvent.setup();
    mockApi([
      { method: "GET", path: "/instance/recovery", body: view(null) },
      { method: "POST", path: "/instance/recovery", body: reply(507, { error: { code: "no_room", message: "the data disk has too little free space for the backup" } }) },
    ]);
    renderApp("/settings?tab=export");
    await chooseAndConfirm(user, backupFile());
    expect(await screen.findByText(/Core didn't take the backup: the data disk has too little free space/, undefined, T)).toBeInTheDocument();
  });

  it("says the outcome is unknown when core's answer is lost, and follows its operations until one shows", async () => {
    const user = userEvent.setup();
    let state = view(null);
    mockApi([
      { method: "GET", path: "/instance/recovery", body: () => state },
      {
        method: "POST",
        path: "/instance/recovery",
        body: () => {
          // Core took it, but its answer never arrives.
          state = view(op({ phase: "validating" }));
          throw new TypeError("the connection was reset");
        },
      },
    ]);
    renderApp("/settings?tab=export");
    await chooseAndConfirm(user, backupFile());
    expect(await screen.findByText(/Core's answer was lost/, undefined, T)).toBeInTheDocument();
    expect(screen.queryByText(/Core didn't take the backup/)).toBeNull();
    expect(await screen.findByText(phaseText(op({ phase: "validating" }), false), undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("Backup file")).toBeDisabled();
  });

  it("follows core's operations when the answer that arrives holds no operation (as from a proxy)", async () => {
    const user = userEvent.setup();
    let state = view(null);
    const { fetchMock } = mockApi([{ method: "GET", path: "/instance/recovery", body: () => state }]);
    // Core never answers so (the contract says an operation): a proxy between them may.
    const core = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, init) => {
      const req = new Request(input, init);
      if (req.method !== "POST" || !req.url.endsWith("/instance/recovery")) return core(input, init);
      state = view(op({ phase: "validating" }));
      return new Response(null, { status: 204 });
    });
    renderApp("/settings?tab=export");
    await chooseAndConfirm(user, backupFile());
    expect(await screen.findByText(phaseText(op({ phase: "validating" }), false), undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("Backup file")).toBeDisabled();
  });

  it("says when core's operations can't be read, offers nothing meanwhile, and reads them again on Retry", async () => {
    const user = userEvent.setup();
    let fail = true;
    mockApi([
      {
        method: "GET",
        path: "/instance/recovery",
        body: () => (fail ? reply(503, { error: { code: "unavailable", message: "core can't read its recovery state now" } }) : view(null)),
      },
    ]);
    renderApp("/settings?tab=export");
    expect(await screen.findByText("core can't read its recovery state now", undefined, T)).toBeInTheDocument();
    expect(screen.getByLabelText("Backup file")).toBeDisabled();
    fail = false;
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByLabelText("Backup file")).toBeEnabled(), T);
  });

  it("says each phase in words", () => {
    expect(phaseText(op({ phase: "accepted" }), false)).toMatch(/restarts in a moment/);
    expect(phaseText(op({ phase: "failed", installed_at: "2026-11-24T12:00:05.000000Z" }), false)).toMatch(
      /went back to the state it had before\. What it installed stays on the server \(recovery\/failed\/\) for at least 7 days/,
    );
    expect(phaseText(op({ phase: "failed" }), false)).toBe("Core couldn't install the backup, so this instance is as it was.");
    expect(phaseText(op({ phase: "completed" }), false)).toBe("This instance was recovered from the backup.");
  });
});
