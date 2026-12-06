
import { describe, expect, it } from "vitest";
import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

describe("drafts survive tab switches, and a sheet asks before dropping one", () => {
  // A form with a draft asks before it is left. No object's form is a sheet any more: a new
  // bundle is a page (features/bundles/pages.test.tsx), as an upstream is (features/upstreams).

  it("a manual feed's unsaved text stays while another tab shows", async () => {
    const user = userEvent.setup();
    mockApi();
    renderApp("/feeds/manual-block");
    await screen.findByTestId("code-editor", undefined, T);
    const view = () => EditorView.findFromDOM(screen.getByTestId("code-editor").querySelector(".cm-editor") as HTMLElement)!;
    act(() => view().dispatch({ changes: { from: view().state.doc.length, insert: "||draft.example^\n" } }));
    const text = view().state.doc.toString();
    await user.click(screen.getByRole("tab", { name: "Updates" }));
    await screen.findByRole("table", { name: /updates/i }, T);
    await user.click(screen.getByRole("tab", { name: /^File/ }));
    expect(view().state.doc.toString()).toBe(text);
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });
});
