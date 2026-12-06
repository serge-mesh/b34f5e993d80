import { render } from "@testing-library/react";
import { createMemoryHistory } from "@tanstack/react-router";
import { App } from "@/app";
import { createAppRouter } from "@/router";
import { makeQueryClient } from "@/lib/query-client";

/**
 * Renders the whole app (router, query client, providers) at a path. Queries don't retry unless
 * `retry` asks for the app's own rule (lib/query-client.ts).
 */
export function renderApp(path = "/", opts: { retry?: boolean } = {}) {
  const queryClient = makeQueryClient({ retry: opts.retry ?? false });
  const router = createAppRouter(queryClient, createMemoryHistory({ initialEntries: [path] }));
  rendered.routers.add(router);
  const utils = render(<App queryClient={queryClient} router={router} />);
  return { ...utils, router, queryClient };
}

/**
 * The routers this file's tests rendered: test/setup.ts lets them settle before the file's
 * environment goes, so a transition still pending (its 300 ms pending timer) never runs without
 * a window. Global, as setup.ts must not import the app (api/http.ts takes `Request` on import).
 */
const rendered = ((globalThis as { __picketTestRouters?: { routers: Set<{ state: { status: string } }> } }).__picketTestRouters ??= {
  routers: new Set(),
});
