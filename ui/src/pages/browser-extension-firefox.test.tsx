// The browser extension page's Firefox install steps (browser-extension.md §1, security.md §5).
import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";

const T = { timeout: 8000 };

// ---------------------------------------------------------------------------------------------

// UI5: a format or format_options edit warns and offers Export first (feeds.md §3):
// A format change says it replaces the entries and asks: features/feeds/pages.test.tsx.

// UI6c: Add to bundle… reads the bundle fresh and adds one at a time:
// Several feeds are added to a bundle with one save of it: features/feed-providers/pages.test.tsx.

describe("Firefox install steps", () => {
  it("describes the unsigned build, the editions and the pref, and the accepted risk", async () => {
    mockApi();
    renderApp("/browser-extension");
    expect(await screen.findByText(/ESR 128 or later, Developer Edition or Nightly/, undefined, T)).toBeInTheDocument();
    expect(screen.getByText(/Create a Firefox profile just for browsing with Picket .*only two add-ons in it: this extension and the content blocker that reads Picket.s browser lists/)).toBeInTheDocument();
    expect(screen.getByText(/In that profile only, .*xpinstall\.signatures\.required to false/)).toBeInTheDocument();
    expect(screen.getByText(/an unsigned \.xpi/)).toBeInTheDocument();
    expect(screen.getByText(/Install Add-on From File/)).toBeInTheDocument();
    expect(screen.getByText(/Accepted risk: .*every add-on in that Firefox profile.*this extension and the content blocker for Picket.s browser lists, nothing else/)).toBeInTheDocument();
    expect(screen.queryByText(/a signed \.xpi/)).toBeNull();
  });
});
