
import { describe, expect, it } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { mockApi, reply } from "@/test/mock-api";
import { makeQueryClient } from "@/lib/query-client";
import { MetricPanel } from "@/components/charts/metric-panel";
import { TooltipProvider } from "@/components/ui/tooltip";

const T = { timeout: 8000 };

describe("a failed refresh keeps what was loaded", () => {
  it("a chart whose refresh fails keeps its lines and says the refresh failed, with Retry", async () => {
    const user = userEvent.setup();
    let fail = false;
    mockApi([
      {
        method: "GET",
        path: "/metrics",
        body: () => (fail ? reply(500, { error: { code: "internal", message: "metrics unreadable" } }) : { step_s: 60, series: [{ name: "queries", edge: null, labels: {}, points: [[1764000000, 5], [1764000060, 7]] }] }),
      },
    ]);
    const qc = makeQueryClient({ retry: false });
    render(
      <QueryClientProvider client={qc}>
        <TooltipProvider>
          <MetricPanel title="Queries" series={["queries"]} window="1h" edge="all" />
        </TooltipProvider>
      </QueryClientProvider>,
    );
    await screen.findByRole("img", { name: "Queries" }, T);
    fail = true;
    await act(() => qc.refetchQueries({ queryKey: ["metrics"] }));
    expect(await screen.findByText(/metrics unreadable/, undefined, T)).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Queries" })).toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole("button", { name: /Retry/ }));
    await waitFor(() => expect(screen.queryByText(/metrics unreadable/)).toBeNull(), T);
    expect(screen.getByRole("img", { name: "Queries" })).toBeInTheDocument();
  });

});
