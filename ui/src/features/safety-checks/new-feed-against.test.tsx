// safety_check_against for a new feed.
import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { ApiError } from "@/api/errors";
import { ImportIssues } from "@/features/feeds/import";

// ---------------------------------------------------------------------------------------------

// F2: a plain list's rule policy and safety_check_against when importing a new manual feed (feeds.md §4):
// A plain list's rule handling and reference bundles at import: features/feeds/pages.test.tsx.
// What an export and a MISP list send at import: features/feeds/pages.test.tsx.

// F8: rule policy tooltips are core's descriptions:
// Rule handling is explained in place, not in a tooltip: features/feeds/pages.test.tsx.

describe("safety_check_against for a new feed", () => {
  // Choosing the reference bundles for an imported list: features/feeds/pages.test.tsx.

  it("shows a field's name once when core's message starts with it", () => {
    const err = new ApiError(422, "validation", "x", [
      { severity: "error", entity: "feed", id: "x", field: "category", code: "import_setting_conflict", message: "category: the export declares security and the query says privacy" },
      { severity: "error", entity: "feed", id: "x", field: "safety_check_against", code: "safety_check_against_not_warn", message: '"block-common" is a block bundle' },
    ]);
    render(<ImportIssues error={err} />);
    const list = screen.getByRole("list", { name: "Import issues" });
    expect(within(list).queryByText("Category:")).toBeNull();
    expect(within(list).getByText(/^category: the export declares/)).toBeInTheDocument();
    expect(within(list).getByText("Checked against:")).toBeInTheDocument();
  });
});
