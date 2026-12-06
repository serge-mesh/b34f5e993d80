// What a form's text fields hold: invalid JSON text blocks the form's submission, and a map's
// values are named by their key and field.
import * as React from "react";
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SchemaForm } from "@/components/schema-form/schema-form";
import { TooltipProvider } from "@/components/ui/tooltip";

describe("invalid JSON text blocks the form's submission", () => {
  function JsonForm({ onSubmit }: { onSubmit: (v: unknown) => void }) {
    const [value, setValue] = React.useState<unknown>({ a: 1 });
    return (
      <form
        aria-label="Config"
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit(value);
        }}
      >
        <SchemaForm schema={{ description: "The module's config as JSON." }} value={value} onChange={setValue} idPrefix="json" />
        <button type="submit">Save</button>
      </form>
    );
  }

  it("sends nothing while the text doesn't parse, then the parsed value", async () => {
    const user = userEvent.setup();
    const sent: unknown[] = [];
    render(<JsonForm onSubmit={(v) => sent.push(v)} />);
    const text = screen.getByRole("textbox");
    fireEvent.change(text, { target: { value: '{"a": 2,' } });
    expect(screen.getByText(/^Not valid JSON/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(sent).toEqual([]);
    fireEvent.change(text, { target: { value: '{"a": 2}' } });
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(sent).toEqual([{ a: 2 }]);
  });
});

describe("a map's values are named by their key and field", () => {
  it("each value control's name is its field's and its key", () => {
    const schema = {
      type: "object",
      properties: {
        headers: { type: "object", additionalProperties: { type: "string" } },
        thresholds: { type: "object", additionalProperties: { type: "integer" } },
      },
    };
    render(
      <TooltipProvider>
        <SchemaForm schema={schema} value={{ headers: { "X-Api-Key": "abc" }, thresholds: { edge_offline: 3 } }} onChange={() => {}} idPrefix="map" />
      </TooltipProvider>,
    );
    expect(screen.getByRole("textbox", { name: "Headers: X-Api-Key" })).toHaveValue("abc");
    expect(screen.getByRole("textbox", { name: "Thresholds: edge_offline" })).toHaveValue("3");
  });
});
