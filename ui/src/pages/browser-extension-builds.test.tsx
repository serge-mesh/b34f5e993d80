// The browser extension builds core offers (GET browser-extension).
import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { safePath } from "./browser-extension";

const T = { timeout: 8000 };

// Lookup providers (status, Test now, flush, presets, charts): features/lookup-providers/pages.test.tsx.

describe("browser extension builds (GET browser-extension)", () => {
  it("lists each build with its size and SHA-256, linking only core's own download path", async () => {
    const build = { browser: "firefox", version: "0.1.0", file: "picket-browser-extension-0.1.0-firefox.xpi", path: "/browser-extension/picket-browser-extension-0.1.0-firefox.xpi", size: 51234, sha256: "ab".repeat(32) };
    const odd = { ...build, browser: "brave", file: "picket-browser-extension-0.1.0-brave.zip", path: "https://elsewhere.example/x.zip" };
    mockApi([{ method: "GET", path: "/browser-extension", body: { items: [build, odd] } }]);
    renderApp("/browser-extension");
    expect(await screen.findAllByText("Version 0.1.0, 50.0 KiB", undefined, T)).toHaveLength(2);
    const links = screen.getAllByRole("link", { name: /Download/ });
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", build.path);
    expect(safePath("/browser-extension/a.zip", "a.zip")).toBe("/browser-extension/a.zip");
    expect(safePath("/browser-extension/../a.zip", "../a.zip")).toBeNull();
    expect(safePath("/browser-extension/b.zip", "a.zip")).toBeNull();
  });

  it("says when the package carries no builds (captured: none installed)", async () => {
    mockApi();
    renderApp("/browser-extension");
    expect(await screen.findByText("No builds in this core package.", undefined, T)).toBeInTheDocument();
  });
});
