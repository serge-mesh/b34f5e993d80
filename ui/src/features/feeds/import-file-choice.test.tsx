// Choosing a file to import: a file export's header is read as core reads it, past the head; the
// latest chosen file is the one sent, and the reading note follows it.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Call } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { EMPTY_SOURCE, HEADER_LINES, HeaderReader, hasSource, importBody, inspectFile, inspectImport, readHeader } from "@/lib/import-file";
import { ImportSource } from "@/features/feeds/import";
import { importNewQuery } from "@/features/feeds/data";

const T = { timeout: 8000 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("a file export's header is read as core reads it, past the head", () => {
  const longComments = Array.from({ length: 5 }, () => "! " + "x".repeat(60000) + "\n").join("");
  const lateHeader = longComments + "! picket-feed-export: 1\n! feed: late-header\n! format: adblock\n! category: security\n||ads.example^\n";

  it("tells an export whose marker is past 256 KiB but within 64 lines, and sends none of its settings", async () => {
    const file = new File([lateHeader], "late-header.txt");
    const info = await inspectFile(file);
    expect(info).toMatchObject({ kind: "list", partial: true });
    const built = await importBody({ file, text: "", info });
    expect(built.kind).toBe("file-export");
    expect(importNewQuery(built.kind, { id: "late-header", name: "", format: "plain", category: "mixed", domainsAs: "exact" })).toEqual({ id: "late-header" });
    // Pasted text the same way.
    expect((await importBody({ file: null, text: lateHeader, info: null })).kind).toBe("file-export");
  });

  it("sends no format or category from the Import dialog for such a file", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi([{ method: "POST", path: "/feeds/import", status: 201, body: (c: Call) => ({ feed: c.query.get("id"), created: true, version: "x", changed: true, run_queued: false, entries: null }) }]);
    renderApp("/new/feed?start=import");
    const dialog = await screen.findByRole("form", { name: "Import a list" }, T);
    await user.upload(within(dialog).getByLabelText("File"), new File([lateHeader], "late.txt"));
    expect(await within(dialog).findByText(/Its comment header goes on past them/, undefined, T)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(mutations(calls).some((c) => c.path === "/feeds/import")).toBe(true), T);
    expect(Object.fromEntries(mutations(calls).find((c) => c.path === "/feeds/import")!.query)).toEqual({ id: "late" });
  });

  it("still treats a long plain list as one, and a header settled in the head as final", async () => {
    const list = new File(["a.example\n" + "b.example\n".repeat(30000)], "list.txt");
    const l = await inspectFile(list);
    expect([l.kind, l.partial]).toEqual(["list", undefined]);
    const exp = new File(["! picket-feed-export: 1\n! format: hosts\n! category: privacy\n0.0.0.0 a.example\n" + "0.0.0.0 b.example\n".repeat(20000)], "e.txt");
    const e = await inspectFile(exp);
    expect(e).toMatchObject({ kind: "file-export", declared: { format: "hosts", category: "privacy" } });
    expect(e.partial).toBeUndefined();
  });

  it("mirrors core's read_header: 64 lines of any length, Unicode trim, first-seen and blank lines end it", () => {
    const comments = (n: number) => "! c\n".repeat(n);
    expect(readHeader(comments(63) + "! picket-feed-export: 1\n")).not.toBeNull();
    expect(HEADER_LINES).toBe(64);
    expect(readHeader(comments(64) + "! picket-feed-export: 1\n")).toBeNull();
    // A last line without a line break is a line.
    expect(readHeader(comments(63) + "! picket-feed-export: 1")).not.toBeNull();
    expect(readHeader("! picket-first-seen: 2026-01-01\n! picket-feed-export: 1\n")).toBeNull();
    expect(readHeader("! a\n\n! picket-feed-export: 1\n")).toBeNull();
    expect(readHeader("a.example\n! picket-feed-export: 1\n")).toBeNull();
    // Rust's trim: U+0085 is whitespace, U+FEFF isn't.
    expect(readHeader("\u0085# picket-feed-export: 1\n")).not.toBeNull();
    expect(readHeader("﻿# picket-feed-export: 1\n")).toBeNull();
    // Key and value trimmed, split at the first colon, CRLF lines, `#` comments; a key with text after it isn't the key.
    expect(readHeader("#\t picket-feed-export \t: 1\r\n# name:  a: b  \r\n# format_options: {\"x\": 1}\r\n")).toMatchObject({ name: "a: b", format_options: { x: 1 } });
    expect(readHeader("! picket-feed-export-x: 1\n")).toBeNull();
    expect(readHeader("!:picket-feed-export\n")).toBeNull();
    // Any line length: a long value is left out, the rest still read.
    expect(readHeader(`! name: ${"n".repeat(70000)}\n! picket-feed-export: 1\n! format: plain\n`)).toMatchObject({ name: undefined, format: "plain" });
    expect(readHeader(`! ${" ".repeat(100000)}picket-feed-export   ${" ".repeat(70000)}: 1\n`)).not.toBeNull();
  });

  it("reads across chunks, and stops at the end of the header", () => {
    const r = new HeaderReader();
    for (const c of ["!", " picket-fe", "ed-export", ": 1\n! cat", "egory: secu", "rity\nlist.example\n! format: hosts\n"]) r.push(c);
    expect(r.finished).toBe(true);
    r.end();
    expect(r.result()).toMatchObject({ category: "security", format: undefined });
    const open = new HeaderReader();
    open.push("! a\n! b");
    expect(open.finished).toBe(false);
    expect(inspectImport("! a\n! b", false).partial).toBe(true);
    expect(inspectImport("! a\n! b", true).partial).toBeUndefined();
  });
});

describe("the latest chosen file is the one sent", () => {
  function Host() {
    const [source, setSource] = React.useState(EMPTY_SOURCE);
    return (
      <>
        <ImportSource value={source} onChange={setSource} />
        <p data-testid="chosen">{source.file?.name}</p>
        <p data-testid="sendable">{String(hasSource(source))}</p>
      </>
    );
  }
  /** A file whose head read waits for `release`. */
  function slowFile(name: string) {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const f = new File(["a.example"], name);
    const slice = f.slice.bind(f);
    vi.spyOn(f, "slice").mockImplementation((...args) => {
      const b = slice(...args);
      const text = b.text.bind(b);
      vi.spyOn(b, "text").mockImplementation(async () => {
        await gate;
        return text();
      });
      return b;
    });
    return { f, release: () => release() };
  }

  it("ignores an earlier file's inspection that ends after a later choice's", async () => {
    const user = userEvent.setup();
    const a = slowFile("first.txt");
    render(<Host />);
    await user.upload(screen.getByLabelText("File"), a.f);
    await user.upload(screen.getByLabelText("File"), new File(["b.example"], "second.txt"));
    await waitFor(() => expect(screen.getByTestId("chosen")).toHaveTextContent("second.txt"), T);
    await act(async () => {
      a.release();
      await sleep(10);
    });
    expect(screen.getByTestId("chosen")).toHaveTextContent("second.txt");
    expect(screen.getByTestId("sendable")).toHaveTextContent("true");
  });

  it("can't send the previous file while the next one is being read", async () => {
    const user = userEvent.setup();
    render(<Host />);
    await user.upload(screen.getByLabelText("File"), new File(["a.example"], "first.txt"));
    await waitFor(() => expect(screen.getByTestId("sendable")).toHaveTextContent("true"), T);
    const b = slowFile("second.txt");
    await user.upload(screen.getByLabelText("File"), b.f);
    expect(screen.getByTestId("chosen")).toHaveTextContent("second.txt");
    expect(screen.getByTestId("sendable")).toHaveTextContent("false");
    await act(async () => {
      b.release();
      await sleep(10);
    });
    expect(screen.getByTestId("sendable")).toHaveTextContent("true");
  });
});

describe("the reading note follows the latest choice", () => {
  it("keeps saying it reads while the latest file is still being read, and stops when the choice is cleared", async () => {
    const user = userEvent.setup();
    const gates: (() => void)[] = [];
    const slow = (name: string) => {
      const f = new File(["a.example"], name);
      const slice = f.slice.bind(f);
      let open!: () => void;
      const gate = new Promise<void>((r) => (open = r));
      gates.push(() => open());
      vi.spyOn(f, "slice").mockImplementation((...args) => {
        const b = slice(...args);
        const text = b.text.bind(b);
        vi.spyOn(b, "text").mockImplementation(async () => {
          await gate;
          return text();
        });
        return b;
      });
      return f;
    };
    function Host() {
      const [source, setSource] = React.useState(EMPTY_SOURCE);
      return <ImportSource value={source} onChange={setSource} />;
    }
    render(<Host />);
    await user.upload(screen.getByLabelText("File"), slow("first.txt"));
    await user.upload(screen.getByLabelText("File"), slow("second.txt"));
    await act(async () => {
      gates[0]!();
      await sleep(10);
    });
    expect(screen.getByText("Reading the file…")).toBeInTheDocument();
    await act(async () => {
      gates[1]!();
      await sleep(10);
    });
    expect(screen.queryByText("Reading the file…")).toBeNull();
    await user.upload(screen.getByLabelText("File"), slow("third.txt"));
    expect(screen.getByText("Reading the file…")).toBeInTheDocument();
    await user.upload(screen.getByLabelText("File"), []);
    expect(screen.queryByText("Reading the file…")).toBeNull();
  });
});
