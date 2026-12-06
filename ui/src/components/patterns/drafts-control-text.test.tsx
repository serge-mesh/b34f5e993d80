// Text a form's controls hold that isn't in its value yet (unparsed JSON, a tag or map key typed
// but not added) is a draft too.
import * as React from "react";
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SchemaForm } from "@/components/schema-form/schema-form";
import { DraftScope, useDiscardGuard } from "@/components/common/drafts";
import { TooltipProvider } from "@/components/ui/tooltip";

const T = { timeout: 8000 };

describe("control text not yet in the form's value counts as a draft", () => {
  // A lookup provider's unparsed JSON across tabs and under a change saved elsewhere:
  // features/lookup-providers/pages.test.tsx.

  // A number field's text that is not a number (a bundle's shard size; an upstream's port in
  // features/upstreams): features/bundles/pages.test.tsx.

  /** A sheet's discard guard around a schema form (components/common/drafts.tsx). */
  function Sheet() {
    const [open, setOpen] = React.useState(true);
    const guard = useDiscardGuard(() => setOpen(false));
    const [value, setValue] = React.useState<unknown>({ extra: { a: 1 }, labels: {} });
    if (!open) return <p>Closed</p>;
    return (
      <TooltipProvider>
        <DraftScope onDirty={guard.onDirty}>
          <SchemaForm
            schema={{ type: "object", properties: { extra: { description: "Free-form JSON." }, labels: { type: "object", additionalProperties: { type: "string" } } } }}
            value={value}
            onChange={setValue}
            idPrefix="sheet"
          />
        </DraftScope>
        <button type="button" onClick={guard.requestClose}>
          Close
        </button>
        {guard.dialog}
      </TooltipProvider>
    );
  }

  const extra = () => document.getElementById("sheet-extra") as HTMLTextAreaElement;

  it("a sheet asks before dropping unparsed JSON or a map key typed but not added; closes at once when clean", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<Sheet />);
    fireEvent.change(extra(), { target: { value: '{"a": 2,' } });
    await user.click(screen.getByRole("button", { name: "Close" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Keep editing" }));
    expect(extra()).toHaveValue('{"a": 2,');
    unmount();
    render(<Sheet />);
    await user.type(screen.getByLabelText("New key"), "site");
    await user.click(screen.getByRole("button", { name: "Close" }));
    await user.click(within(await screen.findByRole("alertdialog", { name: "Discard your changes?" }, T)).getByRole("button", { name: "Keep editing" }));
    await user.clear(screen.getByLabelText("New key"));
    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(await screen.findByText("Closed")).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });
});
